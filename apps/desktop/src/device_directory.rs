use nestlink_app_core::Snapshot;
use nestlink_protocol::api::DeviceView;

pub(super) fn number(device: &DeviceView) -> Option<&str> {
    device.display_id.as_deref().filter(|number| {
        number.len() == 6
            && !number.starts_with('0')
            && number.bytes().all(|digit| digit.is_ascii_digit())
    })
}

pub(super) fn matches(device: &DeviceView, query: &str) -> bool {
    device.device.name.to_lowercase().contains(query)
        || number(device).is_some_and(|number| number.contains(query))
}

pub(super) fn lookup<'a>(snapshot: &'a Snapshot, id: &str) -> Option<&'a DeviceView> {
    snapshot
        .devices
        .data
        .as_deref()?
        .iter()
        .find(|view| view.device.id == id)
}

pub(super) fn label(device: &DeviceView) -> String {
    match number(device) {
        Some(number) if !device.device.name.is_empty() => {
            format!("{} · {number}", device.device.name)
        }
        Some(number) => number.to_owned(),
        None => device.device.name.clone(),
    }
}

pub(super) fn peer(snapshot: &Snapshot, id: &str) -> String {
    lookup(snapshot, id)
        .map(label)
        .unwrap_or_else(|| "—".into())
}
