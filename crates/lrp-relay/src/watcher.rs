//! Watches a Liquid descriptor and reports outputs carrying an embedded message.
//!
//! Everything here is watch-only: the descriptor supplies the blinding keys needed to
//! rewind rangeproofs, and nothing else. The service never holds spend authority.

use std::str::FromStr;

use anyhow::{Context, Result};
use elements::OutPoint;
use lwk_wollet::{ElectrumClient, ElectrumUrl, Wollet, WolletBuilder, WolletDescriptor};

use crate::config::Config;

/// An output found to carry a message.
#[derive(Debug, Clone)]
pub struct Found {
    pub outpoint: OutPoint,
    pub value: u64,
    pub height: u32,
    pub payload: Vec<u8>,
}

/// What a scan did, for logging and the health endpoint.
#[derive(Debug, Default, Clone, Copy)]
pub struct ScanStats {
    pub tip: u32,
    pub txs: usize,
    pub outputs: usize,
    pub too_shallow: usize,
    pub no_message: usize,
    pub failed: usize,
    pub found: usize,
}

pub struct Watcher {
    wollet: Wollet,
    client: ElectrumClient,
    confirmations: u32,
}

impl Watcher {
    pub fn new(config: &Config) -> Result<Self> {
        let descriptor = WolletDescriptor::from_str(&config.descriptor)
            .map_err(|e| anyhow::anyhow!("LRP_DESCRIPTOR is not a valid descriptor: {e}"))?;

        // A descriptor with no wildcard resolves to a single address; both forms are
        // watched the same way from here on.
        let single_address = !descriptor.has_wildcard();

        let wollet = WolletBuilder::new(config.network.to_lwk(), descriptor)
            .with_legacy_fs_store(config.data_dir.join("wollet"))
            .context("could not open the wallet cache; is LRP_DATA_DIR writable?")?
            .build()?;

        let url = ElectrumUrl::new(&config.electrum_url, config.electrum_tls, config.electrum_tls)
            .map_err(|e| anyhow::anyhow!("bad LRP_ELECTRUM_URL {}: {e}", config.electrum_url))?;
        let client = ElectrumClient::new(&url)
            .with_context(|| format!("could not connect to Electrum at {}", config.electrum_url))?;

        log::info!(
            "watching {} via {}",
            if single_address { "a single address" } else { "a wildcard descriptor" },
            config.electrum_url
        );

        Ok(Watcher {
            wollet,
            client,
            confirmations: config.confirmations,
        })
    }

    /// Sync and return every sufficiently-confirmed output carrying a message.
    ///
    /// This walks the wallet's transaction history rather than its UTXO set, because a
    /// message must stay discoverable after the output carrying it has been spent.
    /// The history also hands us the full transaction, so the rangeproofs are already
    /// here and no extra Electrum round trip is needed.
    ///
    /// The same outputs are reported on every scan; deduplication is the caller's job,
    /// so that "seen" is only recorded once an event has actually been published.
    pub fn scan(&mut self) -> Result<(Vec<Found>, ScanStats)> {
        lwk_wollet::full_scan_with_electrum_client(&mut self.wollet, &mut self.client)
            .context("chain sync failed")?;

        let tip = self.wollet.tip().height();
        let txs = self.wollet.transactions()?;
        let descriptor = self.wollet.descriptor()?;

        let mut stats = ScanStats {
            tip,
            txs: txs.len(),
            ..Default::default()
        };
        let mut found = Vec::new();

        for wtx in &txs {
            // Publishing is irreversible, so wait until a reorg is unlikely to strand
            // an event we have already sent.
            let Some(height) = wtx.height else {
                stats.too_shallow += 1;
                continue;
            };
            if tip.saturating_sub(height) + 1 < self.confirmations {
                stats.too_shallow += 1;
                continue;
            }

            for (vout, owned) in wtx.outputs.iter().enumerate() {
                // `None` means the output belongs to someone else; we hold no blinding
                // key for it and could not read it anyway.
                if owned.is_none() {
                    continue;
                }
                let Some(txout) = wtx.tx.output.get(vout) else {
                    continue;
                };
                stats.outputs += 1;

                let outpoint = OutPoint::new(wtx.txid, vout as u32);
                let Some(blinding_sk) =
                    lwk_common::derive_blinding_key(descriptor, &txout.script_pubkey)
                else {
                    log::warn!("{outpoint}: no blinding key for this script");
                    stats.failed += 1;
                    continue;
                };

                match lrp_core::extract_message(&lrp_core::EC, txout, &blinding_sk) {
                    Ok(Some(payload)) => {
                        stats.found += 1;
                        found.push(Found {
                            outpoint,
                            value: owned.as_ref().map(|o| o.unblinded.value).unwrap_or(0),
                            height,
                            payload,
                        });
                    }
                    Ok(None) => stats.no_message += 1,
                    // A corrupt frame or an output we cannot rewind is normal traffic,
                    // not a fault: log it and carry on.
                    Err(e) => {
                        stats.failed += 1;
                        log::debug!("{outpoint}: no readable message: {e}");
                    }
                }
            }
        }

        Ok((found, stats))
    }
}
