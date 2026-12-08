use super::*;
use image::{ExtendedColorType, codecs::jpeg::JpegEncoder};
use nestlink_protocol::api::{
    DEVICE_THUMBNAIL_HEIGHT as HEIGHT, DEVICE_THUMBNAIL_MAX_BYTES, DEVICE_THUMBNAIL_WIDTH as WIDTH,
};
use zeroize::{Zeroize, Zeroizing};

struct ScreenDc(HDC);

impl Drop for ScreenDc {
    fn drop(&mut self) {
        // SAFETY: releases the desktop DC obtained by this thread.
        unsafe { ReleaseDC(null_mut(), self.0) };
    }
}

struct ThumbnailSurface(Surface);

impl Drop for ThumbnailSurface {
    fn drop(&mut self) {
        // SAFETY: GDI work has finished and the private DIB remains selected and owned here.
        unsafe {
            GdiFlush();
            std::slice::from_raw_parts_mut(self.0.bits, self.0.bytes).zeroize();
        }
    }
}

/// Capture the primary monitor only while the interactive Windows session is
/// unlocked. This is invoked on a blocking worker after explicit local opt-in.
pub fn capture_device_thumbnail(cancelled: &AtomicBool) -> io::Result<Zeroizing<Vec<u8>>> {
    let _dpi = DpiScope::enter()?;
    let invalidated = Arc::new(AtomicBool::new(false));
    let observer = WindowsSessionObserver::open(invalidated.clone(), true)?;
    let initial = context()?;
    let check_session = || {
        observer.pump();
        if cancelled.load(Ordering::Acquire)
            || invalidated.load(Ordering::Acquire)
            || context()? != initial
        {
            return Err(denied("thumbnail capture session changed"));
        }
        Ok(())
    };
    let monitor = initial
        .monitors
        .iter()
        .find(|monitor| monitor.primary)
        .ok_or_else(|| denied("primary thumbnail monitor unavailable"))?;
    let source = monitor.display(1).logical;
    frame_bytes(source.width, source.height)?;
    let surface = ThumbnailSurface(Surface::new(Display {
        source: 1,
        logical: InputLayout {
            left: 0,
            top: 0,
            width: WIDTH,
            height: HEIGHT,
        },
    })?);
    let width = (source.width * HEIGHT / source.height).clamp(1, WIDTH);
    let height = (source.height * WIDTH / source.width).clamp(1, HEIGHT);
    // SAFETY: the null HWND selects a desktop DC for the current thread.
    let screen = ScreenDc(unsafe { GetDC(null_mut()) });
    if screen.0.is_null() {
        return Err(io::Error::last_os_error());
    }
    check_session()?;
    // SAFETY: both DCs and the bounded destination bitmap are live on this thread.
    let copied = unsafe {
        PatBlt(
            surface.0.memory,
            0,
            0,
            WIDTH as i32,
            HEIGHT as i32,
            BLACKNESS,
        ) != 0
            && SetStretchBltMode(surface.0.memory, HALFTONE) != 0
            && SetBrushOrgEx(surface.0.memory, 0, 0, null_mut()) != 0
            && StretchBlt(
                surface.0.memory,
                ((WIDTH - width) / 2) as i32,
                ((HEIGHT - height) / 2) as i32,
                width as i32,
                height as i32,
                screen.0,
                source.left,
                source.top,
                source.width as i32,
                source.height as i32,
                SRCCOPY,
            ) != 0
            && GdiFlush() != 0
    };
    if !copied {
        return Err(io::Error::last_os_error());
    }
    check_session()?;
    // SAFETY: GDI is flushed and the private bitmap is still owned by this thread.
    let pixels = unsafe { std::slice::from_raw_parts(surface.0.bits, surface.0.bytes) };
    let jpeg = encode(pixels)?;
    check_session()?;
    Ok(jpeg)
}

fn encode(bgra: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut rgb = Zeroizing::new(Vec::with_capacity(bgra.len() / 4 * 3));
    for pixel in bgra.chunks_exact(4) {
        rgb.extend_from_slice(&[pixel[2], pixel[1], pixel[0]]);
    }
    for quality in [45, 28, 12, 4] {
        let mut jpeg = Zeroizing::new(Vec::new());
        JpegEncoder::new_with_quality(&mut *jpeg, quality)
            .encode(&rgb, WIDTH, HEIGHT, ExtendedColorType::Rgb8)
            .map_err(io::Error::other)?;
        if jpeg.len() <= DEVICE_THUMBNAIL_MAX_BYTES {
            return Ok(jpeg);
        }
    }
    Err(io::Error::other("thumbnail exceeds its byte budget"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_bgra_produces_a_bounded_jpeg_with_the_correct_channels() -> io::Result<()> {
        let pixels: Vec<u8> = [10, 40, 220, 0].repeat((WIDTH * HEIGHT) as usize);
        let bytes = encode(&pixels)?;
        let jpeg = image::load_from_memory_with_format(&bytes, image::ImageFormat::Jpeg)
            .map_err(io::Error::other)?
            .into_rgb8();
        assert_eq!(jpeg.dimensions(), (WIDTH, HEIGHT));
        assert!(bytes.len() <= DEVICE_THUMBNAIL_MAX_BYTES);
        let [r, g, b] = jpeg.get_pixel(30, 30).0;
        assert!(r > 200 && g < 60 && b < 30);
        Ok(())
    }
}
