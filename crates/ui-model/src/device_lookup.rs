//! Keep the target of the quick-connect form unambiguous on all controllers.
use crate::parse_device_code;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceMatch {
    Empty,
    Missing,
    Ambiguous,
    ThisDevice,
    Unavailable,
    Directory(usize),
    External(u32),
}

/// Each row contains the stable id, display name, short code and whether it is
/// a remote host. Offline hosts still count: never silently substitute another
/// computer just because it is reachable or supports a different session mode.
pub fn resolve_device<'a>(
    input: &str,
    local_code: Option<u32>,
    devices: impl IntoIterator<Item = (&'a str, &'a str, Option<u32>, bool)>,
) -> DeviceMatch {
    let term = input.trim().to_lowercase();
    if term.is_empty() {
        return DeviceMatch::Empty;
    }
    let code = parse_device_code(&term);
    if code.is_some() && code == local_code {
        return DeviceMatch::ThisDevice;
    }
    let mut result = code.map_or(DeviceMatch::Missing, DeviceMatch::External);
    let mut rank = 0;
    for (index, (id, name, alias, host)) in devices.into_iter().enumerate() {
        let score = if code.is_some() {
            if code != alias {
                continue;
            }
            3
        } else if !host {
            continue;
        } else if id.eq_ignore_ascii_case(&term) {
            3
        } else {
            let name = name.to_lowercase();
            if name == term {
                2
            } else if name.contains(&term) {
                1
            } else {
                continue;
            }
        };
        if score > rank {
            rank = score;
            result = if host {
                DeviceMatch::Directory(index)
            } else {
                DeviceMatch::Unavailable
            };
        } else if score == rank {
            result = DeviceMatch::Ambiguous;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{DeviceMatch::*, resolve_device};
    const DEVICES: [(&str, &str, Option<u32>, bool); 5] = [
        ("abc", "Office PC", Some(123456789), true),
        ("def", "Office", Some(987654321), true),
        ("ghi", "office", Some(987654321), true),
        ("jkl", "456789123", None, true),
        ("mno", "phone", Some(111111111), false),
    ];
    #[test]
    fn ranks_unique_ids_and_names_without_guessing() {
        let find = |q| resolve_device(q, None, DEVICES);
        assert_eq!(find("  "), Empty);
        assert_eq!(find("ABC"), Directory(0));
        assert_eq!(find("  pc "), Directory(0));
        assert_eq!(find("office"), Ambiguous);
        assert_eq!(find("OFF"), Ambiguous);
        assert_eq!(find("unknown"), Missing);
        assert_eq!(
            resolve_device("office", None, DEVICES[..2].iter().copied()),
            Directory(1)
        );
    }
    #[test]
    fn codes_never_fall_back_to_name_or_bypass_a_collision() {
        let find = |q| resolve_device(q, None, DEVICES);
        assert_eq!(find("123 456 789"), Directory(0));
        assert_eq!(find("987654321"), Ambiguous);
        assert_eq!(find("111111111"), Unavailable);
        assert_eq!(find("456789123"), External(456789123));
        assert_eq!(
            resolve_device("123456789", Some(123456789), DEVICES),
            ThisDevice
        );
    }
}
