//! Embedding and reading custom messages inside Liquid (Elements) rangeproofs.
//!
//! This crate is deliberately free of wallet and network concerns: it deals only in
//! `elements` types, so both the writer (a wallet that builds transactions) and the
//! reader (a watch-only service) can depend on it without inheriting each other's
//! dependencies.
//!
//! The message format is the contract between those two, and it lives here so it
//! cannot fork between them. See `message` for the frame layout and `embed` for the
//! capacity constants.

use std::sync::LazyLock;

use elements::secp256k1_zkp::{All, Secp256k1};

pub mod embed;
pub mod message;
pub mod pset;

/// Shared secp256k1 context. Building one is expensive, so callers share this.
pub static EC: LazyLock<Secp256k1<All>> = LazyLock::new(Secp256k1::new);

pub use embed::{extract_message, MAX_PAYLOAD, MESSAGE_CAPACITY, PREFIX_LEN};
pub use message::{decode_frame, encode_frame};
pub use pset::{embed_message_in_pset, EmbedReport};
