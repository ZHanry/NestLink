use nestlink_media_codec::VideoConfig;
use nestlink_protocol::resolution::Resolution;
use nestlink_protocol::{
    media_format::{Codec, FormatSet, VideoFormat},
    native_quality::{RATES, TIERS},
    webrtc::quality::{VideoQuality, VideoSettings},
};

#[derive(Default)]
pub(super) struct ManualVideoSettings {
    pub choices: Vec<(VideoSettings, Option<VideoFormat>)>,
    maximum_kbps: u32,
    pub awaiting_frame: Option<(u64, VideoFormat)>,
    pub signed_ceiling: Option<VideoFormat>,
    pub resolution: Resolution,
    pub can_resize: bool,
}

impl ManualVideoSettings {
    pub fn for_source(
        config: VideoConfig,
        source: (u32, u32),
        maximum_fps: u32,
        approved: Option<&FormatSet>,
        current: Option<VideoFormat>,
    ) -> Self {
        let mut result = Self {
            maximum_kbps: config.bitrate_kbps,
            ..Default::default()
        };
        // A fixed source cannot honor a resize. Advertise the switch only when
        // a smaller compatible, independently signed output really exists.
        if let (Some(approved), Some(current)) = (approved, current) {
            result.can_resize = nestlink_media_session::select_h264_viewport_budget(
                approved,
                current,
                source,
                maximum_fps,
                config.bitrate_kbps,
                Resolution::Controller {
                    width: 1,
                    height: 1,
                },
            )
            .is_ok_and(|small| (small.width, small.height) != (current.width, current.height));
        }
        for quality in TIERS {
            for fps in RATES {
                if u32::from(fps) > maximum_fps {
                    continue;
                }
                let settings = VideoSettings { quality, fps };
                let target = if let Some(approved) = approved {
                    let Some(current) = current.filter(|format| format.codec == Codec::H264) else {
                        continue;
                    };
                    let budget = result.bitrate(quality);
                    let Ok(target) = nestlink_media_session::select_h264_display_budget(
                        approved,
                        current,
                        source,
                        u32::from(fps),
                        budget,
                    ) else {
                        continue;
                    };
                    // The selector may fall back to the smallest signed mode
                    // even when it exceeds a requested budget. Never offer it
                    // as a matching preset or alias the same sealed encoder.
                    if target.frame_rate.numerator != u32::from(fps)
                        || target.frame_rate.denominator != 1
                        || target.max_kbps > budget
                        || result
                            .choices
                            .iter()
                            .any(|(_, known)| known.as_ref() == Some(&target))
                    {
                        continue;
                    }
                    Some(target)
                } else {
                    None
                };
                result.choices.push((settings, target));
            }
        }
        result
    }
    // A budget below every probed mode can select a signed fallback above
    // the last manual limit. Use the same clamp for scheduling and the ACK.
    pub fn within_ceiling(&self, candidate: VideoFormat) -> VideoFormat {
        self.signed_ceiling
            .filter(|limit| {
                candidate.frame_rate.numerator > limit.frame_rate.numerator
                    || candidate.max_kbps > limit.max_kbps
            })
            .unwrap_or(candidate)
    }
    pub fn bitrate(&self, quality: VideoQuality) -> u32 {
        (match quality {
            VideoQuality::Low => self.maximum_kbps / 3,
            VideoQuality::Balanced => self.maximum_kbps.saturating_mul(2) / 3,
            VideoQuality::High => self.maximum_kbps,
        })
        .max(64)
    }
    pub fn target(&self, settings: VideoSettings) -> Option<Option<VideoFormat>> {
        self.choices
            .iter()
            .find(|(offered, _)| *offered == settings)
            .map(|(_, target)| *target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nestlink_protocol::media_format::FrameRate;
    #[test]
    fn only_distinct_executable_signed_modes_are_offered() -> std::io::Result<()> {
        let config = VideoConfig {
            width: 320,
            height: 240,
            fps: 60,
            bitrate_kbps: 4500,
        };
        let high = VideoFormat::legacy_h264(
            31,
            320,
            240,
            FrameRate::new(60, 1).map_err(std::io::Error::other)?,
            4500,
        )
        .map_err(std::io::Error::other)?;
        let low = VideoFormat::legacy_h264(
            31,
            320,
            240,
            FrameRate::new(30, 1).map_err(std::io::Error::other)?,
            1500,
        )
        .map_err(std::io::Error::other)?;
        let approved = FormatSet::new(vec![low, high]).map_err(std::io::Error::other)?;
        let mut controls =
            ManualVideoSettings::for_source(config, (320, 240), 60, Some(&approved), Some(high));
        assert_eq!(controls.within_ceiling(high), high);
        controls.signed_ceiling = Some(low);
        assert_eq!(controls.within_ceiling(high), low);
        assert_eq!(controls.within_ceiling(low), low);
        assert_eq!(controls.choices.len(), 2);
        assert_eq!(
            controls.target(VideoSettings {
                quality: VideoQuality::Low,
                fps: 30
            }),
            Some(Some(low))
        );
        assert_eq!(
            controls.target(VideoSettings {
                quality: VideoQuality::High,
                fps: 60
            }),
            Some(Some(high))
        );
        assert_eq!(
            controls.target(VideoSettings {
                quality: VideoQuality::Low,
                fps: 15
            }),
            None
        );
        let legacy = ManualVideoSettings::for_source(config, (320, 240), 30, None, None);
        assert_eq!(legacy.choices.len(), 6);
        assert_eq!(
            legacy.target(VideoSettings {
                quality: VideoQuality::High,
                fps: 60
            }),
            None
        );
        Ok(())
    }
}
