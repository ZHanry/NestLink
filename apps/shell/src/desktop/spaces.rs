//! Desktop projection of the account actor. A WebView never supplies an
//! installation id, membership epoch or local selection token for a join.
use super::pages::{load_state, local_device};
use nestlink_app_core::{Action, Snapshot, SpaceAction};
use nestlink_protocol::spaces::SpaceDeviceJoin;
use nestlink_ui_model::{
    Choice, DesktopAction, LoadState, LocalDeviceState, PageView, Problem, SpaceOverview,
};

pub(super) fn page(snapshot: &Snapshot) -> PageView {
    let spaces = snapshot
        .spaces
        .data
        .iter()
        .flat_map(|rows| rows.iter())
        .filter(|space| !space.archived)
        .map(|space| Choice {
            id: space.space_id.clone(),
            name: space.name.clone(),
        })
        .collect();
    let selected = snapshot
        .selected_space
        .data
        .as_deref()
        .filter(|details| !details.space.archived)
        .map(|details| {
            let local = snapshot.installation.as_ref().and_then(|local| {
                details
                    .devices
                    .iter()
                    .find(|row| row.installation_id == local.device_id)
            });
            let local_joined = local.is_some_and(|row| row.active);
            SpaceOverview {
                id: details.space.space_id.clone(),
                name: details.space.name.clone(),
                revision: details.space.revision,
                devices: details
                    .devices
                    .iter()
                    .filter(|row| row.active)
                    .map(|row| Choice {
                        id: row.installation_id.clone(),
                        name: row.name.clone(),
                    })
                    .collect(),
                more_devices: details.next_device.is_some(),
                local_joined,
                can_join: !local_joined
                    && (local.is_some() || details.next_device.is_none())
                    && load_state(&snapshot.selected_space) == LoadState::Ready
                    && local_device(snapshot).state == LocalDeviceState::Registered,
            }
        });
    PageView::Spaces {
        state: load_state(&snapshot.spaces),
        spaces,
        selected,
    }
}

pub(super) fn command(
    snapshot: &Snapshot,
    operation: DesktopAction,
) -> Result<(u32, Action), Problem> {
    let (attempt, action) = match operation {
        DesktopAction::CreateSpace { name, attempt } => {
            let name = name.trim();
            if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
                return Err(Problem::InvalidDeviceName);
            }
            (
                attempt,
                SpaceAction::Create {
                    name: name.to_owned(),
                },
            )
        }
        DesktopAction::ReadSpace { id, attempt } => {
            if !snapshot.spaces.data.as_ref().is_some_and(|rows| {
                rows.iter()
                    .any(|space| space.space_id == id && !space.archived)
            }) {
                return Err(Problem::StaleView);
            }
            (
                attempt,
                SpaceAction::Read {
                    space_id: id,
                    cursor: Default::default(),
                },
            )
        }
        DesktopAction::JoinLocalSpace {
            id,
            revision,
            attempt,
        } => {
            let details = snapshot
                .selected_space
                .data
                .as_deref()
                .ok_or(Problem::StaleView)?;
            if details.space.space_id != id
                || details.space.revision != revision
                || details.space.archived
                || load_state(&snapshot.selected_space) != LoadState::Ready
                || local_device(snapshot).state != LocalDeviceState::Registered
            {
                return Err(Problem::StaleView);
            }
            let installation_id = snapshot
                .installation
                .as_ref()
                .ok_or(Problem::RegisterDeviceFirst)?
                .device_id
                .clone();
            let local = details
                .devices
                .iter()
                .find(|row| row.installation_id == installation_id);
            if local.is_some_and(|row| row.active)
                || (local.is_none() && details.next_device.is_some())
            {
                return Err(Problem::StaleView);
            }
            (
                attempt,
                SpaceAction::JoinDevice {
                    space_id: id,
                    request: SpaceDeviceJoin {
                        expected_revision: revision,
                        expected_membership_epoch: local.map_or(0, |row| row.membership_epoch),
                        installation_id,
                    },
                },
            )
        }
        _ => return Err(Problem::AccessDenied),
    };
    let context = if action.selects_space() {
        nestlink_auth::random_id()
    } else {
        snapshot.space_context.clone()
    };
    Ok((attempt, Action::Space { context, action }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_snapshot_cannot_select_or_join_an_arbitrary_space() {
        let snapshot = Snapshot::default();
        for action in [
            DesktopAction::ReadSpace {
                id: "other".into(),
                attempt: 1,
            },
            DesktopAction::JoinLocalSpace {
                id: "other".into(),
                revision: 1,
                attempt: 2,
            },
        ] {
            assert!(matches!(
                command(&snapshot, action),
                Err(Problem::StaleView)
            ));
        }
        assert!(matches!(
            command(
                &snapshot,
                DesktopAction::CreateSpace {
                    name: "   ".into(),
                    attempt: 3
                }
            ),
            Err(Problem::InvalidDeviceName)
        ));
    }
}
