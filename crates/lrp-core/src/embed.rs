//! Rangeproof message embedding and extraction (tasks 4.1, 4.3, 5, 6).
//!
//! Elements signs every confidential output's rangeproof with a fixed set of
//! parameters and uses only the first 64 bytes of the proof's message field for the
//! asset id and asset blinding factor. The remaining capacity is unused, is recovered
//! verbatim by a rewind, and costs nothing in proof size. That is the space this
//! module writes into.

use anyhow::{bail, ensure, Context, Result};
use elements::confidential::{Asset, Nonce, Value};
use elements::secp256k1_zkp::{
    Generator, PedersenCommitment, RangeProof, Secp256k1, SecretKey, Signing, Tweak, Verification,
};
use elements::{Script, TxOut};

use crate::message::{decode_frame, encode_frame, FRAME_OVERHEAD};

/// Parameters Elements uses for every confidential output rangeproof. Mirrored from
/// `elements::TxOut::RANGEPROOF_*`; a rebuilt proof must match them exactly or it
/// will not be interchangeable with the one LWK generated.
pub const MIN_VALUE: u64 = TxOut::RANGEPROOF_MIN_VALUE;
pub const EXP_SHIFT: i32 = TxOut::RANGEPROOF_EXP_SHIFT;
pub const MIN_PRIV_BITS: u8 = TxOut::RANGEPROOF_MIN_PRIV_BITS;

/// Bytes Elements reserves at the front of the message: 32-byte asset id followed by
/// the 32-byte asset blinding factor.
pub const PREFIX_LEN: usize = 64;

/// Total rangeproof message capacity, in bytes.
///
/// `secp256k1_rangeproof_sign` rejects any message longer than `128 * (rings - 1)`
/// (`rangeproof_impl.h:238`). With `MIN_PRIV_BITS = 52` the mantissa is forced to 52,
/// giving `rings = (52 + 1) >> 1 = 26`, so the cap is `128 * 25`. Asserted empirically
/// by `capacity_is_exactly_as_derived`.
pub const MESSAGE_CAPACITY: usize = 3200;

/// Bytes available to a caller's payload, after the Elements prefix and our framing.
pub const MAX_PAYLOAD: usize = MESSAGE_CAPACITY - PREFIX_LEN - FRAME_OVERHEAD;

/// Everything needed to rebuild an output's rangeproof, recovered by rewinding the
/// proof that is already there.
pub struct Reproof {
    pub value: u64,
    pub value_commitment: PedersenCommitment,
    pub value_blinding: Tweak,
    pub asset_generator: Generator,
    /// The 64 bytes Elements put at the front of the message: asset id ‖ asset bf.
    pub prefix: [u8; PREFIX_LEN],
    /// Whatever followed the prefix in the existing proof, padding included.
    pub tail: Vec<u8>,
}

/// Rewind an existing rangeproof, recovering both the secrets needed to rebuild it and
/// any message already riding along in it.
pub fn rewind<C: Verification>(
    secp: &Secp256k1<C>,
    proof: &RangeProof,
    value_commitment: PedersenCommitment,
    asset_generator: Generator,
    script_pubkey: &Script,
    shared_secret: SecretKey,
) -> Result<Reproof> {
    let (opening, _range) = proof
        .rewind(
            secp,
            value_commitment,
            shared_secret,
            script_pubkey.as_bytes(),
            asset_generator,
        )
        .map_err(|e| anyhow::anyhow!("rangeproof rewind failed: {e}"))?;

    ensure!(
        opening.message.len() >= PREFIX_LEN,
        "rewound message is {} bytes, too short to hold the Elements prefix",
        opening.message.len()
    );

    let mut prefix = [0u8; PREFIX_LEN];
    prefix.copy_from_slice(&opening.message[..PREFIX_LEN]);

    Ok(Reproof {
        value: opening.value,
        value_commitment,
        value_blinding: opening.blinding_factor,
        asset_generator,
        prefix,
        tail: opening.message[PREFIX_LEN..].to_vec(),
    })
}

/// Build a replacement rangeproof that commits to the same value, asset and script as
/// the original, but carries `payload` after the Elements prefix.
pub fn build_proof_with_payload<C: Signing>(
    secp: &Secp256k1<C>,
    reproof: &Reproof,
    script_pubkey: &Script,
    shared_secret: SecretKey,
    payload: &[u8],
) -> Result<RangeProof> {
    ensure!(
        payload.len() <= MAX_PAYLOAD,
        "payload is {} bytes but only {MAX_PAYLOAD} fit in a rangeproof \
         ({MESSAGE_CAPACITY} byte capacity, less {PREFIX_LEN} reserved by Elements \
         and {FRAME_OVERHEAD} of framing)",
        payload.len()
    );

    let mut message = Vec::with_capacity(MESSAGE_CAPACITY);
    message.extend_from_slice(&reproof.prefix);
    message.extend_from_slice(&encode_frame(payload)?);

    RangeProof::new(
        secp,
        MIN_VALUE,
        reproof.value_commitment,
        reproof.value,
        reproof.value_blinding,
        &message,
        script_pubkey.as_bytes(),
        shared_secret,
        EXP_SHIFT,
        MIN_PRIV_BITS,
        reproof.asset_generator,
    )
    .map_err(|e| anyhow::anyhow!("could not build replacement rangeproof: {e}"))
}

/// Pull the confidential commitments out of a `TxOut`, erroring clearly when the
/// output is not a blinded one (a fee output, say).
pub fn confidential_parts(txout: &TxOut) -> Result<(PedersenCommitment, Generator, &RangeProof)> {
    let value_commitment = match txout.value {
        Value::Confidential(c) => c,
        _ => bail!("output value is not confidential"),
    };
    let asset_generator = match txout.asset {
        Asset::Confidential(g) => g,
        _ => bail!("output asset is not confidential"),
    };
    let proof = txout
        .witness
        .rangeproof
        .as_deref()
        .context("output has no rangeproof")?;
    Ok((value_commitment, asset_generator, proof))
}

/// The ECDH shared secret between the sender's ephemeral key (recorded in the output's
/// nonce) and our blinding key. This is what both blinding and rewinding key off.
pub fn shared_secret(nonce: &Nonce, blinding_sk: &SecretKey) -> Result<SecretKey> {
    nonce
        .shared_secret(blinding_sk)
        .context("output has no ECDH nonce, so no shared secret can be derived")
}

/// Read an embedded message out of a confidential output, given its blinding key.
/// `Ok(None)` means the output rewound cleanly but carries no message.
pub fn extract_message<C: Verification>(
    secp: &Secp256k1<C>,
    txout: &TxOut,
    blinding_sk: &SecretKey,
) -> Result<Option<Vec<u8>>> {
    let (value_commitment, asset_generator, proof) = confidential_parts(txout)?;
    let secret = shared_secret(&txout.nonce, blinding_sk)?;
    let reproof = rewind(
        secp,
        proof,
        value_commitment,
        asset_generator,
        &txout.script_pubkey,
        secret,
    )?;
    decode_frame(&reproof.tail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements::secp256k1_zkp::Tag;

    struct Fixture {
        secp: Secp256k1<elements::secp256k1_zkp::All>,
        commitment: PedersenCommitment,
        generator: Generator,
        value: u64,
        vbf: Tweak,
        nonce: SecretKey,
        spk: Script,
    }

    fn fixture(value: u64) -> Fixture {
        let secp = Secp256k1::new();
        let generator = Generator::new_blinded(&secp, Tag::from([7u8; 32]), Tweak::from_inner([3u8; 32]).unwrap());
        let vbf = Tweak::from_inner([5u8; 32]).unwrap();
        let commitment = PedersenCommitment::new(&secp, value, vbf, generator);
        Fixture {
            secp,
            commitment,
            generator,
            value,
            vbf,
            nonce: SecretKey::from_slice(&[9u8; 32]).unwrap(),
            spk: Script::from(vec![0x00, 0x14, 0xab]),
        }
    }

    fn sign(f: &Fixture, message: &[u8]) -> Result<RangeProof, elements::secp256k1_zkp::Error> {
        RangeProof::new(
            &f.secp,
            MIN_VALUE,
            f.commitment,
            f.value,
            f.vbf,
            message,
            f.spk.as_bytes(),
            f.nonce,
            EXP_SHIFT,
            MIN_PRIV_BITS,
            f.generator,
        )
    }

    /// Task 4.1: the capacity constant is a measured fact, not a reading of the C source.
    #[test]
    fn capacity_is_exactly_as_derived() {
        let f = fixture(100_000);
        assert!(sign(&f, &vec![0xab; MESSAGE_CAPACITY]).is_ok());
        assert!(sign(&f, &vec![0xab; MESSAGE_CAPACITY + 1]).is_err());
    }

    /// Task 4.1: embedding must be free, or the fee and CT discount would shift.
    #[test]
    fn message_length_does_not_change_proof_size() {
        let f = fixture(100_000);
        let bare = sign(&f, &[0u8; PREFIX_LEN]).unwrap();
        let full = sign(&f, &vec![0xcd; MESSAGE_CAPACITY]).unwrap();
        assert_eq!(bare.len(), full.len());
        assert_eq!(bare.serialize().len(), full.serialize().len());
    }

    /// Task 7.5: capacity must not depend on the amount, or a small-value output
    /// would silently truncate.
    #[test]
    fn capacity_is_independent_of_value() {
        for value in [1u64, 1_000, 21_000_000 * 100_000_000] {
            let f = fixture(value);
            assert!(
                sign(&f, &vec![0xab; MESSAGE_CAPACITY]).is_ok(),
                "value {value} did not accept a full-capacity message"
            );
        }
    }

    /// Task 4.3: full round trip with no wallet involved.
    #[test]
    fn round_trips_a_payload_through_a_proof() {
        let f = fixture(123_456);
        let prefix = [0xa5u8; PREFIX_LEN];
        let payload = b"the quick brown fox jumps over the lazy dog".to_vec();

        let mut message = prefix.to_vec();
        message.extend_from_slice(&encode_frame(&payload).unwrap());
        let proof = sign(&f, &message).unwrap();

        // Still a valid proof of the same commitment.
        proof
            .verify(&f.secp, f.commitment, f.spk.as_bytes(), f.generator)
            .expect("replacement proof must verify");

        let reproof = rewind(&f.secp, &proof, f.commitment, f.generator, &f.spk, f.nonce).unwrap();
        assert_eq!(reproof.value, f.value);
        assert_eq!(reproof.prefix, prefix);
        assert_eq!(decode_frame(&reproof.tail).unwrap(), Some(payload));
    }

    /// Task 7.4: the boundary holds end to end, not just in the framing layer.
    #[test]
    fn max_payload_round_trips_and_one_more_is_refused() {
        let f = fixture(50_000);
        let reproof = {
            let proof = sign(&f, &[0u8; PREFIX_LEN]).unwrap();
            rewind(&f.secp, &proof, f.commitment, f.generator, &f.spk, f.nonce).unwrap()
        };

        let payload = vec![0x5au8; MAX_PAYLOAD];
        let proof =
            build_proof_with_payload(&f.secp, &reproof, &f.spk, f.nonce, &payload).unwrap();
        let back = rewind(&f.secp, &proof, f.commitment, f.generator, &f.spk, f.nonce).unwrap();
        assert_eq!(decode_frame(&back.tail).unwrap(), Some(payload));

        let too_big = vec![0u8; MAX_PAYLOAD + 1];
        assert!(build_proof_with_payload(&f.secp, &reproof, &f.spk, f.nonce, &too_big).is_err());
    }

    /// An ordinary Elements proof carries no frame, so scanning must not false-positive.
    #[test]
    fn plain_elements_proof_yields_no_message() {
        let f = fixture(777);
        let proof = sign(&f, &[0u8; PREFIX_LEN]).unwrap();
        let reproof = rewind(&f.secp, &proof, f.commitment, f.generator, &f.spk, f.nonce).unwrap();
        assert_eq!(decode_frame(&reproof.tail).unwrap(), None);
    }

    /// Task 7.1: the message is gated on the blinding key.
    #[test]
    fn wrong_key_cannot_rewind() {
        let f = fixture(4_242);
        let mut message = [0u8; PREFIX_LEN].to_vec();
        message.extend_from_slice(&encode_frame(b"secret").unwrap());
        let proof = sign(&f, &message).unwrap();

        let wrong = SecretKey::from_slice(&[11u8; 32]).unwrap();
        assert!(rewind(&f.secp, &proof, f.commitment, f.generator, &f.spk, wrong).is_err());
    }
}
