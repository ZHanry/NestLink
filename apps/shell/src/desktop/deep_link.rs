use nestlink_app_core::Snapshot;
use nestlink_platform_security::{read_private, replace_private_metadata};
use nestlink_ui_model::{Problem, device_code};
use std::{
    io,
    path::Path,
    time::{Duration, Instant},
};

const HANDOFF: &str = "shell-connection-link";
const MAX_AGE: Duration = Duration::from_secs(90);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Target(String);

impl Target {
    pub(super) fn parse(url: &str) -> Result<Self, &'static str> {
        let host = url
            .strip_prefix("nestlink://connect/")
            .or_else(|| url.strip_prefix("nestlink-rc://connect/"))
            .ok_or("Invalid NestLink connection link")?;
        if nestlink_protocol::valid_id(host) || short_code(host).is_some() {
            Ok(Self(host.into()))
        } else {
            Err("Invalid device code in the NestLink connection link")
        }
    }

    pub(super) fn resolve(&self, snapshot: &Snapshot) -> Result<String, Problem> {
        let directory = snapshot
            .devices
            .data
            .as_deref()
            .ok_or(Problem::DevicesUnavailable)?;
        let code = short_code(&self.0);
        let mut matching = directory.iter().filter(|device| {
            !device.revoked
                && (device.device.id == self.0
                    || code.is_some_and(|code| device_code(&device.device.id) == Some(code)))
        });
        let device = matching.next().ok_or(Problem::DeviceUnavailable)?;
        if matching.next().is_some() {
            return Err(Problem::DeviceUnavailable);
        }
        Ok(device.device.id.clone())
    }

    pub(super) fn post(&self, directory: &Path) -> io::Result<()> {
        let url = format!("nestlink://connect/{}", self.0);
        replace_private_metadata(&directory.join(HANDOFF), url.as_bytes())?;
        Ok(())
    }
}

pub(super) struct Pending {
    pub(super) target: Target,
    expires: Instant,
}

impl Pending {
    pub(super) fn new(target: Target) -> Self {
        Self {
            target,
            expires: Instant::now() + MAX_AGE,
        }
    }

    pub(super) fn take(directory: &Path) -> Option<Self> {
        let claimed = directory.join("shell-connection-link-claimed");
        // Only the process with the desktop instance lock consumes requests.
        // Renaming claims one file without deleting a newer arrival.
        match std::fs::remove_file(&claimed) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return None,
            _ => (),
        }
        std::fs::rename(directory.join(HANDOFF), &claimed).ok()?;
        let target = (|| {
            let age = std::fs::symlink_metadata(&claimed)
                .ok()?
                .modified()
                .ok()?
                .elapsed()
                .ok()?;
            let expires = Instant::now() + MAX_AGE.checked_sub(age)?;
            let bytes = read_private(&claimed, 64).ok()?;
            let target = Target::parse(std::str::from_utf8(&bytes).ok()?).ok()?;
            Some(Self { target, expires })
        })();
        let _ = std::fs::remove_file(&claimed);
        target
    }

    pub(super) fn expired(&self) -> bool {
        Instant::now() >= self.expires
    }
}

fn short_code(value: &str) -> Option<u32> {
    (value.len() == 9 && value.bytes().all(|digit| digit.is_ascii_digit()))
        .then(|| value.parse::<u32>().ok())
        .flatten()
        .filter(|code| *code >= 100_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_a_device_id_or_nine_digit_code_in_the_connection_path() {
        for scheme in ["nestlink", "nestlink-rc"] {
            for target in ["123456789", "5047a125-e1a6-45f3-901c-371d256870a3"] {
                assert_eq!(
                    Target::parse(&format!("{scheme}://connect/{target}")),
                    Ok(Target(target.into()))
                );
            }
        }
        for url in [
            "https://connect/123456789",
            "nestlink://connect:42/123456789",
            "nestlink://user@connect/123456789",
            "nestlink://connect/023456789",
            "nestlink://connect/123456789?password=other",
            "nestlink://connect/123456789#other",
            "nestlink://connect/123456789/",
            "nestlink://connect/123%20456%20789",
        ] {
            assert!(Target::parse(url).is_err());
        }
    }
}
