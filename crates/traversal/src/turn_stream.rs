//! STUN and ChannelData framing on a TURN client-to-server TCP or TLS stream.
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

const MAX_TURN_FRAME: usize = 65_560;

pub async fn read_frame<R>(reader: &mut R, buffer: &mut [u8]) -> io::Result<usize>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    let frame_type = header[0] & 0xc0;
    let content_len = usize::from(u16::from_be_bytes([header[2], header[3]]));
    let frame_len = match frame_type {
        0x00 => {
            if content_len % 4 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid STUN stream frame length",
                ));
            }
            20usize.checked_add(content_len)
        }
        0x40 => 4usize.checked_add(align4(content_len)),
        _ => None,
    }
    .filter(|length| *length <= MAX_TURN_FRAME && *length <= buffer.len())
    .ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "TURN stream frame exceeds limit",
        )
    })?;

    buffer[..4].copy_from_slice(&header);
    reader.read_exact(&mut buffer[4..frame_len]).await?;
    Ok(frame_len)
}

fn align4(length: usize) -> usize {
    length.saturating_add(3) & !3
}
