use super::*;
use crate::control::{RemoteRequestAccess, validate_permissions};
use nestlink_identity::remote_password::{code_access_transcript, device_code_transcript};
use nestlink_protocol::api::{
    CodeAccessKind, RemoteCodeAccessSubmission, RemoteDeviceCodeSubmission, RemoteRequest,
};

pub(crate) struct CodePasswordApproval {
    pub(crate) paths: PathSet,
    pub(crate) revision: u64,
    pub(crate) controller_key: [u8; 32],
}

struct CodeTarget {
    request: RemoteRequest,
    password_revision: u64,
    host_key_digest: Vec<u8>,
}

struct CodeAttempt {
    stamp: Stamp,
    code: u32,
    controller: String,
    controller_key: [u8; 32],
    target: Option<CodeTarget>,
    started: u64,
    deadline: u64,
}

pub struct DeviceCodePasswordSnapshot {
    attempt: CodeAttempt,
    password: Secret,
    encoded: String,
}

pub struct DeviceCodePasswordVerification {
    attempt: CodeAttempt,
    encoded: String,
    matched: bool,
}

impl DeviceCodePasswordSnapshot {
    pub fn verify(self) -> DeviceCodePasswordVerification {
        let matched = verify_password(self.password.expose(), &self.encoded).is_ok();
        DeviceCodePasswordVerification {
            attempt: self.attempt,
            encoded: self.encoded,
            matched,
        }
    }
}

impl Store {
    fn device_for_connection_code(&self, code: u32) -> Result<Option<String>, StorageError> {
        Ok(self.connection.query_row(
            "SELECT c.device_id FROM device_connection_codes c JOIN devices d ON d.id=c.device_id
             WHERE c.code=?1 AND d.revoked=0 AND d.expires_at IS NULL",
            [code],
            |row| row.get(0),
        ).optional()?)
    }

    /// A failed trust probe must neither create a pending request nor identify
    /// an untrusted host. Only an explicit, separately signed Confirm can ring it.
    pub fn request_code_access(
        &mut self,
        actor: &Principal,
        body: RemoteCodeAccessSubmission,
        now: u64,
    ) -> Result<RemoteView, StorageError> {
        let choice = body.choice;
        require_id(&choice.id)?;
        validate_permissions(&choice.permissions)?;
        if !(100_000_000..=999_999_999).contains(&choice.code)
            || !matches!(
                choice.path_mode.as_str(),
                "direct_only" | "relay_only" | "direct_preferred"
            )
        {
            return Err(StorageError::Invalid("invalid device-code connection"));
        }
        let tx = self.connection.unchecked_transaction()?;
        self.password_stamp(actor, now)?;
        let controller = self.device_record_at(&choice.controller_device_id, now)?;
        if controller.account != actor.account_id
            || !controller.capabilities.iter().any(|c| c == "controller")
        {
            return Err(StorageError::Forbidden);
        }
        let key = self.password_key(&choice.controller_device_id, now)?;
        let challenge = self.password_challenge(actor, &body.challenge_id, now)?;
        let proof =
            code_access_transcript(&challenge, &actor.account_id, &actor.session_id, &choice)?;
        verify_device_action(&proof, &key, &decode(&body.signature)?)?;
        reserve_account_attempt(&tx, &actor.account_id, unix_ms(now)?)?;
        if tx.execute(
            "UPDATE enrollment_challenges SET consumed=1 WHERE id=?1 AND account_id=?2 AND consumed=0 AND expires>?3",
            params![challenge.id, actor.account_id, now],
        )? != 1 {
            return Err(StorageError::Unauthorized);
        }
        // Spend the challenge and the account budget even on a miss or denial.
        tx.commit()?;
        let tx = self.connection.unchecked_transaction()?;
        let host = self
            .device_for_connection_code(choice.code)?
            .filter(|host| *host != choice.controller_device_id)
            .ok_or(StorageError::Forbidden)?;
        let access = match choice.kind {
            CodeAccessKind::Trusted => RemoteRequestAccess::Trusted,
            CodeAccessKind::Confirm => {
                let waiting: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM remote_requests WHERE host_device_id=?1
                     AND controller_account_id=?2 AND status='pending' AND expires>?3)",
                    params![host, actor.account_id, now],
                    |row| row.get(0),
                )?;
                if waiting {
                    return Err(StorageError::RateLimited);
                }
                RemoteRequestAccess::Approval
            }
        };
        let request = RemoteRequest {
            id: choice.id,
            controller_device_id: choice.controller_device_id,
            host_device_id: host,
            permissions: choice.permissions,
            path_mode: choice.path_mode,
        };
        let view = self
            .create_remote_in_transaction(&tx, actor, request, now, access, false)
            .map_err(|err| match err {
                StorageError::Invalid(_) | StorageError::Proof(_) => StorageError::Forbidden,
                other => other,
            })?;
        tx.commit()?;
        Ok(view)
    }

    pub fn prepare_device_code_password(
        &mut self,
        actor: &Principal,
        mut body: RemoteDeviceCodeSubmission,
        dummy_hash: &str,
        now: u64,
    ) -> Result<DeviceCodePasswordSnapshot, StorageError> {
        let choice = &mut body.choice;
        if !(100_000_000..=999_999_999).contains(&choice.code)
            || !(12..=1024).contains(&choice.password.len())
            || !matches!(
                choice.path_mode.as_str(),
                "direct_preferred" | "direct_only" | "relay_only"
            )
        {
            return Err(StorageError::Invalid("invalid device-code connection"));
        }
        require_id(&choice.id)?;
        validate_permissions(&choice.permissions)?;
        let tx = self.connection.unchecked_transaction()?;
        let stamp = self.password_stamp(actor, now)?;
        let controller = self.device_record_at(&choice.controller_device_id, now)?;
        if controller.account != actor.account_id
            || !controller
                .capabilities
                .iter()
                .any(|capability| capability == "controller")
        {
            return Err(StorageError::Forbidden);
        }
        let controller_key = self.password_key(&choice.controller_device_id, now)?;
        let challenge = self.password_challenge(actor, &body.challenge_id, now)?;
        let proof =
            device_code_transcript(&challenge, &actor.account_id, &actor.session_id, choice)?;
        verify_device_action(&proof, &controller_key, &decode(&body.signature)?)?;
        let time = unix_ms(now)?;
        reserve_account_attempt(&tx, &actor.account_id, time)?;
        if tx.execute(
            "UPDATE enrollment_challenges SET consumed=1 WHERE id=?1 AND account_id=?2 AND consumed=0 AND expires>?3",
            params![challenge.id, actor.account_id, now],
        )? != 1 {
            return Err(StorageError::Unauthorized);
        }
        let mut target = None;
        let mut encoded = dummy_hash.to_owned();
        if let Some(host) = self.device_for_connection_code(choice.code)?
            && host != choice.controller_device_id
        {
            match self.active_password(&host, now) {
                Ok(row) => match reserve(row.window_start, row.window_count, time, 5) {
                    Ok((start, count)) => {
                        tx.execute(
                                "UPDATE remote_passwords SET window_start=?1,window_count=?2 WHERE host_device_id=?3",
                                params![start, count, host],
                            )?;
                        encoded = row.encoded.ok_or(StorageError::Forbidden)?;
                        target = Some(CodeTarget {
                            request: RemoteRequest {
                                id: std::mem::take(&mut choice.id),
                                controller_device_id: choice.controller_device_id.clone(),
                                host_device_id: host,
                                permissions: std::mem::take(&mut choice.permissions),
                                path_mode: std::mem::take(&mut choice.path_mode),
                            },
                            password_revision: row.revision,
                            host_key_digest: row.key,
                        });
                    }
                    Err(StorageError::RateLimited) => {}
                    Err(error) => return Err(error),
                },
                Err(StorageError::Forbidden) => {}
                Err(error) => return Err(error),
            }
        }
        audit(
            &tx,
            "remote_device_code_attempted",
            &challenge.id,
            crate::auditing::device(actor, &choice.controller_device_id),
        )?;
        tx.commit()?;
        Ok(DeviceCodePasswordSnapshot {
            attempt: CodeAttempt {
                stamp,
                code: choice.code,
                controller: std::mem::take(&mut choice.controller_device_id),
                controller_key,
                target,
                started: time,
                deadline: challenge.expires_at_unix_ms,
            },
            password: Secret::from_text(std::mem::take(&mut choice.password)),
            encoded,
        })
    }

    pub fn complete_device_code_password(
        &mut self,
        verified: DeviceCodePasswordVerification,
        now: u64,
    ) -> Result<RemoteView, StorageError> {
        let attempt = verified.attempt;
        let tx = self.connection.unchecked_transaction()?;
        self.recheck_password_stamp(&attempt.stamp, now)?;
        let time = unix_ms(now)?;
        let target = attempt
            .target
            .filter(|_| verified.matched)
            .ok_or(StorageError::Unauthorized)?;
        let host = &target.request.host_device_id;
        if time < attempt.started
            || time >= attempt.deadline
            || self.device_for_connection_code(attempt.code)?.as_ref() != Some(host)
            || self.password_key(&attempt.controller, now)? != attempt.controller_key
        {
            return Err(StorageError::Unauthorized);
        }
        let row = self.active_password(host, now)?;
        if row.revision != target.password_revision
            || row.key != target.host_key_digest
            || row.encoded.as_ref() != Some(&verified.encoded)
            || target
                .request
                .permissions
                .iter()
                .any(|permission| !row.permissions.contains(permission))
        {
            return Err(StorageError::Unauthorized);
        }
        let actor = &attempt.stamp.actor;
        check_password_session_capacity(&tx, &actor.account_id, host, now)?;
        let approval = CodePasswordApproval {
            paths: PathSet::from_wire(&row.paths)?,
            revision: row.revision,
            controller_key: attempt.controller_key,
        };
        let view = self.create_remote_in_transaction(
            &tx,
            actor,
            target.request,
            now,
            RemoteRequestAccess::Password(&approval),
            false,
        )?;
        tx.commit()?;
        Ok(view)
    }
}
