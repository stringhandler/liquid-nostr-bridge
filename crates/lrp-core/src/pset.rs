//! Embedding a message into a blinded PSET, and reading it back (tasks 5 and 6).

use anyhow::{ensure, Context, Result};
use elements::pset::PartiallySignedTransaction;
use elements::secp256k1_zkp::SecretKey;
use elements::{Script, TxOut};
use crate::EC;

use crate::embed::{
    build_proof_with_payload, confidential_parts, extract_message, rewind, shared_secret,
};

/// What the embedding step did, for reporting and for the size assertion that backs
/// success criterion 4.
pub struct EmbedReport {
    pub vout: usize,
    pub payload_len: usize,
    pub proof_len: usize,
    pub value: u64,
}

/// Replace one output's rangeproof with an equivalent proof that also carries
/// `payload`.
///
/// The replacement commits to the same value, asset generator and script pubkey, so it
/// verifies against the untouched commitments; only the proof bytes change, and they
/// change to the same length.
pub fn embed_message_in_pset(
    pset: &mut PartiallySignedTransaction,
    script_pubkey: &Script,
    blinding_sk: &SecretKey,
    payload: &[u8],
) -> Result<EmbedReport> {
    // Task 5.8: the swap must happen before signing. Elements' optional
    // SIGHASH_RANGEPROOF commits to rangeproofs, so a later swap could silently
    // invalidate signatures. Refuse rather than rely on the caller's ordering.
    ensure!(
        pset.inputs().iter().all(|i| i.partial_sigs.is_empty()
            && i.final_script_witness.is_none()
            && i.final_script_sig.is_none()),
        "the PSET is already signed; the rangeproof must be replaced before signing"
    );

    // Task 5.1: exactly one output may pay to the script we are embedding into.
    let matches: Vec<usize> = pset
        .outputs()
        .iter()
        .enumerate()
        .filter(|(_, o)| &o.script_pubkey == script_pubkey)
        .map(|(i, _)| i)
        .collect();
    let vout = match matches.as_slice() {
        [i] => *i,
        [] => anyhow::bail!("no output pays to {script_pubkey}"),
        many => anyhow::bail!(
            "{} outputs pay to {script_pubkey} (indices {many:?}); cannot tell which to use",
            many.len()
        ),
    };

    let txout = pset.outputs()[vout].to_txout();
    let (value_commitment, asset_generator, old_proof) = confidential_parts(&txout)
        .with_context(|| format!("output {vout} is not a blinded output"))?;
    let old_len = old_proof.serialize().len();

    let secret = shared_secret(&txout.nonce, blinding_sk)?;

    // Task 5.4: recover the secrets LWK used, including the 64-byte prefix we must
    // preserve so ordinary unblinding keeps working.
    let reproof = rewind(
        &EC,
        old_proof,
        value_commitment,
        asset_generator,
        script_pubkey,
        secret,
    )
    .context("could not rewind the rangeproof LWK generated; is this output ours?")?;

    let before = txout
        .unblind(&EC, *blinding_sk)
        .context("could not unblind the output before the swap")?;

    let new_proof = build_proof_with_payload(&EC, &reproof, script_pubkey, secret, payload)?;

    // Task 5.6: identical length, or the fee and CT discount computed by the builder
    // would no longer match the transaction.
    let new_len = new_proof.serialize().len();
    ensure!(
        new_len == old_len,
        "replacement rangeproof is {new_len} bytes but the original was {old_len}; \
         the fee would no longer be correct"
    );

    pset.outputs_mut()[vout].value_rangeproof = Some(Box::new(new_proof));

    // Task 5.7: the swapped output must still verify and still unblind to the same
    // secrets, so that ordinary wallets are unaffected.
    verify_output(pset, vout, blinding_sk, &before)?;

    Ok(EmbedReport {
        vout,
        payload_len: payload.len(),
        proof_len: new_len,
        value: reproof.value,
    })
}

/// Confirm the patched output is indistinguishable from an ordinary one to anything
/// that is not looking for the message.
fn verify_output(
    pset: &PartiallySignedTransaction,
    vout: usize,
    blinding_sk: &SecretKey,
    before: &elements::TxOutSecrets,
) -> Result<()> {
    let txout = pset.outputs()[vout].to_txout();
    let (value_commitment, asset_generator, proof) = confidential_parts(&txout)?;

    proof
        .verify(
            &EC,
            value_commitment,
            txout.script_pubkey.as_bytes(),
            asset_generator,
        )
        .map_err(|e| anyhow::anyhow!("replacement rangeproof does not verify: {e}"))?;

    let after = txout
        .unblind(&EC, *blinding_sk)
        .context("the patched output can no longer be unblinded")?;
    ensure!(
        after.value == before.value && after.asset == before.asset,
        "the patched output unblinds differently: {} of {} became {} of {}",
        before.value,
        before.asset,
        after.value,
        after.asset
    );
    Ok(())
}

/// Read an embedded message out of an output we own (task 6.1).
pub fn read_message(txout: &TxOut, blinding_sk: &SecretKey) -> Result<Option<Vec<u8>>> {
    extract_message(&EC, txout, blinding_sk)
}

/// Report on an output without touching it, so a baseline transaction can be measured
/// against an embedded one (success criterion 4).
pub fn describe_output(
    pset: &PartiallySignedTransaction,
    script_pubkey: &Script,
) -> Result<EmbedReport> {
    let vout = pset
        .outputs()
        .iter()
        .position(|o| &o.script_pubkey == script_pubkey)
        .with_context(|| format!("no output pays to {script_pubkey}"))?;
    let txout = pset.outputs()[vout].to_txout();
    let (_, _, proof) = confidential_parts(&txout)?;
    Ok(EmbedReport {
        vout,
        payload_len: 0,
        proof_len: proof.serialize().len(),
        value: 0,
    })
}
