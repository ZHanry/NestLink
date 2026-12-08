//! Shared presentation for the browser and the Windows shell.

mod device_card;
mod reference;
mod sign_in;
pub use device_card::DeviceCard;
pub use reference::{Glyph, Icon, ScreenArt};
pub use sign_in::{SignInPage, SignInState};

pub type Translate = fn(&'static str, &'static str) -> &'static str;
