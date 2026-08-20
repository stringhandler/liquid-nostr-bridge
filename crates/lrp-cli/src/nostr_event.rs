//! Authoring carrier events.
//!
//! In the carrier model the sender builds and signs the nostr event, and the bridge
//! only transports it. That makes this the authoring end: the secret key never leaves
//! here, and the bridge can never forge an event on this author's behalf.

use anyhow::{Context, Result};
use nostr::prelude::*;

/// Build a signed event and return it as the bytes to embed.
///
/// `secret` is an `nsec…` or hex secret key; without one an ephemeral key is
/// generated and returned so the caller can report it.
pub fn build(content: &str, secret: Option<&str>) -> Result<(Vec<u8>, Keys)> {
    let keys = match secret {
        Some(s) => Keys::parse(s).context("could not parse the nostr secret key")?,
        None => Keys::generate(),
    };

    let event = EventBuilder::text_note(content)
        .sign_with_keys(&keys)
        .context("could not sign the event")?;

    // Refuse to build something that cannot possibly be embedded, with a message that
    // says how much room the content actually has.
    let bytes = event.as_json().into_bytes();
    anyhow::ensure!(
        bytes.len() <= lrp_core::MAX_PAYLOAD,
        "the signed event is {} bytes but only {} fit in a rangeproof; \
         the content is {} bytes and the signing overhead is {}",
        bytes.len(),
        lrp_core::MAX_PAYLOAD,
        content.len(),
        bytes.len() - content.len()
    );

    Ok((bytes, keys))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_a_verifiable_event() {
        let (bytes, keys) = build("hello", None).unwrap();
        let event = Event::from_json(String::from_utf8(bytes).unwrap()).unwrap();
        event.verify().expect("the bridge will reject anything that does not verify");
        assert_eq!(event.pubkey, keys.public_key());
        assert_eq!(event.content, "hello");
    }

    #[test]
    fn honours_a_supplied_key() {
        let keys = Keys::generate();
        let secret = keys.secret_key().to_secret_hex();
        let (bytes, used) = build("same author", Some(&secret)).unwrap();
        assert_eq!(used.public_key(), keys.public_key());
        let event = Event::from_json(String::from_utf8(bytes).unwrap()).unwrap();
        assert_eq!(event.pubkey, keys.public_key());
    }

    #[test]
    fn refuses_content_that_cannot_fit() {
        let err = build(&"x".repeat(lrp_core::MAX_PAYLOAD), None).unwrap_err();
        assert!(err.to_string().contains("fit in a rangeproof"));
    }
}

/// If a payload is a signed nostr event, render it for a human; otherwise `None`.
pub fn describe(payload: &[u8]) -> Option<String> {
    let json = std::str::from_utf8(payload).ok()?;
    let event = Event::from_json(json).ok()?;
    let verified = event.verify().is_ok();
    Some(format!(
        "nostr event {}\n  author:   {}\n  kind:     {}\n  created:  {}\n  verified: {}\n\n{}",
        event.id,
        event.pubkey,
        event.kind.as_u16(),
        event.created_at.as_secs(),
        if verified { "yes" } else { "NO — a relay will reject this" },
        event.content,
    ))
}
