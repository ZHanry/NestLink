//! Shared native/browser input envelope. Layout bounds are checked by the host.
use crate::{
    ContractError, ErrorCode, INPUT_BYTES, InputCommand, NativeInputLayout, SCHEMA_VERSION,
    input_command::Action,
};
use prost::Message;

/// Shortcuts delivered through the regular, authorized remote keyboard channel.
pub const SESSION_SHORTCUTS: [(&str, &[u16]); 4] = [
    ("Win", &[0xe3]),
    ("Alt+Tab", &[0xe2, 0x2b]),
    ("Win+R", &[0xe3, 0x15]),
    ("Ctrl+Shift+Esc", &[0xe0, 0xe1, 0x29]),
];

pub fn key_chord(keys: &[u16]) -> impl Iterator<Item = (u16, bool)> + '_ {
    keys.iter()
        .copied()
        .map(|usage| (usage, true))
        .chain(keys.iter().rev().copied().map(|usage| (usage, false)))
}

/// Bounded relative wheel motion, independent of display coordinates.
pub fn valid_scroll(x: i32, y: i32) -> bool {
    (-12000..=12000).contains(&x) && (-12000..=12000).contains(&y) && (x != 0 || y != 0)
}
impl InputCommand {
    pub fn validate(&self) -> Result<(), ContractError> {
        let invalid = |reason| ContractError::new(ErrorCode::InvalidMessage, reason);
        if self.schema_version != SCHEMA_VERSION {
            return Err(ContractError::new(
                ErrorCode::ProtocolMismatch,
                "unsupported input schema",
            ));
        }
        if self.encoded_len() > INPUT_BYTES as usize {
            return Err(ContractError::new(
                ErrorCode::CapacityExceeded,
                "input envelope exceeds budget",
            ));
        }
        if [
            self.input_epoch,
            self.layout_epoch,
            self.connection_generation,
            self.sequence,
        ]
        .iter()
        .any(|n| *n == 0 || *n > i64::MAX as u64)
        {
            return Err(invalid("invalid input epoch or sequence"));
        }
        match self.action.as_ref() {
            Some(Action::ReleaseAll(true)) => Ok(()),
            Some(Action::Scroll(s)) if valid_scroll(s.x, s.y) => Ok(()),
            Some(Action::Key(key)) if (4..=0xe7).contains(&key.hid_usage) => Ok(()),
            Some(Action::Pointer(pointer))
                if pointer.button.is_none_or(|b| (1..=5).contains(&b))
                    && (pointer.button.is_some() || !pointer.down) =>
            {
                Ok(())
            }
            Some(Action::Text(text))
                if !text.is_empty()
                    && !text
                        .chars()
                        .any(|c| c.is_control() && c != '\n' && c != '\t') =>
            {
                Ok(())
            }
            _ => Err(invalid("unknown mandatory or invalid input action")),
        }
    }
}

impl NativeInputLayout {
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ContractError::new(
                ErrorCode::ProtocolMismatch,
                "unsupported input layout schema",
            ));
        }
        if self.encoded_len() > INPUT_BYTES as usize
            || [
                self.connection_generation,
                self.input_epoch,
                self.layout_epoch,
            ]
            .iter()
            .any(|n| *n == 0 || *n > i64::MAX as u64)
            || self.width == 0
            || self.height == 0
            || self.width > 32768
            || self.height > 32768
            || self.left.checked_add_unsigned(self.width).is_none()
            || self.top.checked_add_unsigned(self.height).is_none()
        {
            return Err(ContractError::new(
                ErrorCode::InvalidMessage,
                "invalid native input layout",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shortcut_releases_keys_in_reverse_order() {
        assert_eq!(
            key_chord(SESSION_SHORTCUTS[3].1).collect::<Vec<_>>(),
            [
                (0xe0, true),
                (0xe1, true),
                (0x29, true),
                (0x29, false),
                (0xe1, false),
                (0xe0, false)
            ]
        );
    }
}
