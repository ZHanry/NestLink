//! Windows display preferences are local policy, never a remote command or a
//! grant. Both capture paths filter *before* requesting display authorization.
use nestlink_platform_capture::{
    HostObservationSink, WindowsCapture, WindowsCaptureSource, WindowsHostCapture,
};
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::{Path, PathBuf},
};

const FILE: &str = "host-screen-v1.json";
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostScreen {
    Standard,
    Virtual,
    Private,
}

fn unavailable() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "requested display mode unavailable or changed",
    )
}

fn unique_virtual<T>(mut matches: impl Iterator<Item = T>) -> io::Result<T> {
    let first = matches.next().ok_or_else(unavailable)?;
    if matches.next().is_some() {
        return Err(unavailable());
    }
    Ok(first)
}

/// Inspects topology, not pixels. Never infer a virtual adapter from its label.
pub fn virtual_display() -> io::Result<WindowsCaptureSource> {
    unique_virtual(
        WindowsCapture::enumerate()?
            .into_iter()
            .filter(WindowsCaptureSource::is_independent_virtual),
    )
}

impl HostScreen {
    pub fn read(directory: &Path) -> io::Result<Self> {
        match nestlink_platform_security::read_private(&directory.join(FILE), 64) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::Standard),
            Err(e) => Err(e),
        }
    }
    /// Only the local desktop instance owns the settings writer. Recheck
    /// availability here; discovery in an open dialog can be out of date.
    pub fn save(self, directory: &Path) -> io::Result<()> {
        if self != Self::Standard {
            let display = virtual_display()?;
            if self == Self::Private && !display.supports_privacy() {
                return Err(unavailable());
            }
        }
        nestlink_platform_security::replace_private_metadata(
            &directory.join(FILE),
            &serde_json::to_vec(&self)?,
        )?;
        Ok(())
    }
    pub fn label(self) -> Option<&'static str> {
        match self {
            Self::Standard => None,
            Self::Virtual => Some("Virtual display"),
            Self::Private => Some("Privacy display"),
        }
    }
}

/// Frozen for just one offer. Revalidate local policy at activation, even if a
/// browser's proof arrived a long time after the host approved this offer.
pub struct ScreenOffer {
    directory: PathBuf,
    mode: HostScreen,
}
impl ScreenOffer {
    pub fn prepare(directory: PathBuf) -> io::Result<(Self, Vec<WindowsCaptureSource>)> {
        let mode = HostScreen::read(&directory)?;
        let sources = match mode {
            HostScreen::Standard => WindowsCapture::enumerate()?,
            HostScreen::Virtual | HostScreen::Private => {
                let source = virtual_display()?;
                if mode == HostScreen::Private && !source.supports_privacy() {
                    return Err(unavailable());
                }
                vec![source]
            }
        };
        Ok((Self { directory, mode }, sources))
    }
    pub fn mode(&self) -> HostScreen {
        self.mode
    }
    pub fn check(&self) -> io::Result<()> {
        if HostScreen::read(&self.directory)? != self.mode {
            return Err(unavailable());
        }
        Ok(())
    }
    pub fn open(
        self,
        mut sources: Vec<WindowsCaptureSource>,
        sink: Option<HostObservationSink>,
    ) -> io::Result<WindowsHostCapture> {
        self.check()?;
        let capture = match self.mode {
            HostScreen::Standard => WindowsHostCapture::open_with_observer(sources, sink)?,
            HostScreen::Virtual | HostScreen::Private if sources.len() == 1 => {
                WindowsHostCapture::open_virtual(
                    sources.remove(0),
                    self.mode == HostScreen::Private,
                    sink,
                )?
            }
            _ => return Err(unavailable()),
        };
        self.check()?;
        Ok(capture)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_substitute_a_physical_or_ambiguous_source() -> io::Result<()> {
        assert!(unique_virtual(std::iter::empty::<u32>()).is_err());
        assert!(unique_virtual([2, 3].into_iter()).is_err());
        assert_eq!(unique_virtual([2].into_iter())?, 2);
        Ok(())
    }
    #[test]
    fn changing_or_corrupt_local_policy_fails_closed() -> io::Result<()> {
        let directory = std::env::temp_dir().join(format!("nl-screen-{}", uuid::Uuid::new_v4()));
        nestlink_platform_security::new_private_directory(&directory)?;
        assert_eq!(HostScreen::read(&directory)?, HostScreen::Standard);
        let offer = ScreenOffer {
            directory: directory.clone(),
            mode: HostScreen::Standard,
        };
        let file = directory.join(FILE);
        for mode in [HostScreen::Virtual, HostScreen::Private] {
            nestlink_platform_security::replace_private_metadata(
                &file,
                &serde_json::to_vec(&mode)?,
            )?;
            assert_eq!(HostScreen::read(&directory)?, mode);
            assert!(offer.check().is_err());
        }
        nestlink_platform_security::replace_private_metadata(&file, b"unknown")?;
        assert!(HostScreen::read(&directory).is_err());
        assert!(ScreenOffer::prepare(directory.clone()).is_err());
        HostScreen::Standard.save(&directory)?;
        offer.check()?;
        std::fs::remove_file(file)?;
        std::fs::remove_dir(directory)
    }
    #[test]
    #[ignore = "interactive Windows session; enumerates displays only"]
    fn inspect_local_topology() -> io::Result<()> {
        let sources = WindowsCapture::enumerate()?;
        let independent = sources
            .iter()
            .filter(|s| s.is_independent_virtual())
            .count();
        println!(
            "active sources: {}; independent virtual: {independent}",
            sources.len()
        );
        assert_eq!(virtual_display().is_ok(), independent == 1);
        Ok(())
    }
}
