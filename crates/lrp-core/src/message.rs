//! Message framing for the rangeproof payload (task 4.2).
//!
//! Rewinding a rangeproof always returns a zero-padded buffer of the full message
//! capacity, so a payload must be self-describing. The frame written at message
//! offset 64 (immediately after the 64 bytes Elements reserves for the asset id and
//! asset blinding factor) is:
//!
//! ```text
//! magic "LRPM" (4B) | version u8 | len u16 LE | payload (len B) | crc32 u32 LE
//! ```

use anyhow::{bail, ensure, Result};

pub const MAGIC: &[u8; 4] = b"LRPM";
pub const VERSION: u8 = 1;

/// Bytes of frame overhead around the payload: magic + version + len + crc32.
pub const FRAME_OVERHEAD: usize = 4 + 1 + 2 + 4;

/// Wrap `payload` in a frame.
pub fn encode_frame(payload: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        payload.len() <= u16::MAX as usize,
        "payload of {} bytes exceeds the u16 length field",
        payload.len()
    );

    let mut out = Vec::with_capacity(FRAME_OVERHEAD + payload.len());
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32fast::hash(payload).to_le_bytes());
    Ok(out)
}

/// Recover a payload from the start of `buf`, which may have arbitrary trailing
/// padding. Returns `Ok(None)` when `buf` carries no frame at all (the common case:
/// an ordinary output, whose message tail is all zeros), and `Err` when a frame is
/// present but malformed.
pub fn decode_frame(buf: &[u8]) -> Result<Option<Vec<u8>>> {
    if buf.len() < FRAME_OVERHEAD || &buf[..4] != MAGIC {
        return Ok(None);
    }

    let version = buf[4];
    if version != VERSION {
        bail!("unsupported frame version {version} (this build understands {VERSION})");
    }

    let len = u16::from_le_bytes([buf[5], buf[6]]) as usize;
    let end = FRAME_OVERHEAD + len;
    ensure!(
        end <= buf.len(),
        "frame claims a {len}-byte payload but only {} bytes remain",
        buf.len() - FRAME_OVERHEAD + 4
    );

    let payload = &buf[7..7 + len];
    let expected = u32::from_le_bytes([buf[end - 4], buf[end - 3], buf[end - 2], buf[end - 1]]);
    let actual = crc32fast::hash(payload);
    ensure!(
        actual == expected,
        "frame checksum mismatch: expected {expected:08x}, computed {actual:08x}"
    );

    Ok(Some(payload.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(payload: &[u8]) {
        let frame = encode_frame(payload).unwrap();
        assert_eq!(frame.len(), FRAME_OVERHEAD + payload.len());
        assert_eq!(decode_frame(&frame).unwrap().as_deref(), Some(payload));
    }

    #[test]
    fn round_trips() {
        round_trip(b"");
        round_trip(b"hello liquid");
        round_trip(&[0u8; 1024]);
        round_trip(&(0..=255u8).cycle().take(3000).collect::<Vec<_>>());
    }

    #[test]
    fn tolerates_trailing_padding() {
        // Exactly what a rewind returns: the frame followed by zero padding.
        let mut buf = encode_frame(b"padded").unwrap();
        buf.resize(3200, 0);
        assert_eq!(decode_frame(&buf).unwrap().as_deref(), Some(&b"padded"[..]));
    }

    #[test]
    fn all_zero_padding_is_not_a_frame() {
        assert!(decode_frame(&[0u8; 3200]).unwrap().is_none());
    }

    #[test]
    fn short_and_foreign_buffers_are_not_frames() {
        assert!(decode_frame(&[]).unwrap().is_none());
        assert!(decode_frame(b"LRP").unwrap().is_none());
        assert!(decode_frame(b"NOPE and then some padding").unwrap().is_none());
    }

    #[test]
    fn rejects_corrupt_payload() {
        let mut frame = encode_frame(b"tamper with me").unwrap();
        frame[8] ^= 0xff;
        assert!(decode_frame(&frame).is_err());
    }

    #[test]
    fn rejects_length_past_the_buffer() {
        let mut frame = encode_frame(b"short").unwrap();
        frame[5] = 0xff;
        frame[6] = 0x00;
        assert!(decode_frame(&frame).is_err());
    }

    #[test]
    fn rejects_unknown_version() {
        let mut frame = encode_frame(b"from the future").unwrap();
        frame[4] = 99;
        assert!(decode_frame(&frame).is_err());
    }
}
