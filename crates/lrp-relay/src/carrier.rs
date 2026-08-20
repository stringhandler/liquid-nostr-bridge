//! The carrier payload model: the embedded payload *is* a signed nostr event.
//!
//! The sender of the Liquid transaction builds and signs the event, so authorship
//! stays with them and this service is only a transport. It follows that the bridge
//! must verify everything it ingests and can never mint an event of its own — a
//! subscriber's trust rests on the signature, not on us.

use anyhow::{Context, Result};
use nostr::{Event, JsonUtil};

/// Bytes of JSON overhead around the content of a minimal signed text note: id,
/// pubkey, signature, kind, timestamp and the JSON structure itself. Measured, and
/// used only to report the remaining content budget to operators.
pub const TYPICAL_EVENT_OVERHEAD: usize = 342;

/// How much content fits in one output, for a minimal untagged event.
pub fn content_budget() -> usize {
    lrp_core::MAX_PAYLOAD.saturating_sub(TYPICAL_EVENT_OVERHEAD)
}

/// Parse a payload as a signed nostr event, rejecting anything that does not verify.
pub fn parse(payload: &[u8]) -> Result<Event> {
    let json = std::str::from_utf8(payload)
        .context("payload is not UTF-8, so it is not a nostr event")?;
    let event = Event::from_json(json).context("payload is not a valid nostr event")?;

    // Checks the event id and the signature. An event failing either is discarded:
    // forwarding it would let anyone put words in someone else's mouth.
    event
        .verify()
        .map_err(|e| anyhow::anyhow!("event failed verification, discarding: {e}"))?;

    Ok(event)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::prelude::*;

    fn signed(content: &str) -> (Event, Vec<u8>) {
        let keys = Keys::generate();
        let event = EventBuilder::text_note(content).sign_with_keys(&keys).unwrap();
        let bytes = event.as_json().into_bytes();
        (event, bytes)
    }

    #[test]
    fn accepts_a_properly_signed_event() {
        let (event, bytes) = signed("hello from liquid");
        let parsed = parse(&bytes).unwrap();
        assert_eq!(parsed.id, event.id);
        assert_eq!(parsed.pubkey, event.pubkey);
    }

    #[test]
    fn rejects_a_tampered_event() {
        let (_, bytes) = signed("original");
        let json = String::from_utf8(bytes).unwrap().replace("original", "tampered");
        assert!(parse(json.as_bytes()).is_err());
    }

    #[test]
    fn rejects_non_events() {
        assert!(parse(b"not json at all").is_err());
        assert!(parse(b"{\"valid\":\"json but not an event\"}").is_err());
        assert!(parse(&[0xff, 0xfe, 0xfd]).is_err());
    }

    /// A realistic event has to fit in one output, or the carrier model does not work.
    #[test]
    fn a_signed_event_fits_in_one_output() {
        let (_, bytes) = signed("hello from liquid");
        assert!(
            bytes.len() < lrp_core::MAX_PAYLOAD,
            "a minimal signed event is {} bytes, budget is {}",
            bytes.len(),
            lrp_core::MAX_PAYLOAD
        );
        // And the advertised content budget must actually be achievable.
        let (_, big) = signed(&"x".repeat(content_budget()));
        assert!(
            big.len() <= lrp_core::MAX_PAYLOAD,
            "content_budget() overpromises: {} bytes exceeds {}",
            big.len(),
            lrp_core::MAX_PAYLOAD
        );
    }
}
