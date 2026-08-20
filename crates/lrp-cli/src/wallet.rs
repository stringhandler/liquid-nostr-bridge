//! Wallet lifecycle: persistence, loading, and chain access (task 2).

use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{bail, Context, Result};
use lwk_common::{singlesig_desc, DescriptorBlindingKey, Network, Singlesig};
use lwk_signer::SwSigner;
use lwk_wollet::elements::secp256k1_zkp::SecretKey;
use lwk_wollet::elements::Script;
use lwk_wollet::{ElectrumClient, ElectrumUrl, Wollet, WolletBuilder, WolletDescriptor};
use serde::{Deserialize, Serialize};

/// Which chain to talk to. Kept separate from `lwk_common::Network` so it can be
/// parsed from the command line and serialised to the wallet file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
#[clap(rename_all = "lowercase")]
pub enum NetworkArg {
    Testnet,
    Mainnet,
    Regtest,
}

impl NetworkArg {
    pub fn to_lwk(self) -> Network {
        match self {
            NetworkArg::Testnet => Network::TestnetLiquid,
            NetworkArg::Mainnet => Network::Liquid,
            NetworkArg::Regtest => Network::default_regtest(),
        }
    }

    pub fn is_mainnet(self) -> bool {
        self == NetworkArg::Mainnet
    }

    /// Default Electrum socket, overridable with `--electrum-url`.
    pub fn default_electrum(self) -> Result<&'static str> {
        match self {
            NetworkArg::Testnet => Ok(lwk_common::electrum_ssl::LIQUID_TESTNET_SOCKET),
            NetworkArg::Mainnet => Ok(lwk_common::electrum_ssl::LIQUID_SOCKET),
            NetworkArg::Regtest => {
                bail!("regtest has no default Electrum server, pass --electrum-url")
            }
        }
    }

    pub fn uses_tls(self) -> bool {
        self != NetworkArg::Regtest
    }
}

/// What `init` writes to disk.
///
/// The mnemonic is stored in plaintext. That is acceptable for a testnet proof of
/// concept and is called out in the README; it is not suitable for mainnet funds.
#[derive(Debug, Serialize, Deserialize)]
pub struct WalletFile {
    pub mnemonic: String,
    pub descriptor: String,
    pub network: NetworkArg,
}

impl WalletFile {
    fn path(datadir: &Path) -> PathBuf {
        datadir.join("wallet.json")
    }

    pub fn create(datadir: &Path, network: NetworkArg, force: bool) -> Result<Self> {
        std::fs::create_dir_all(datadir)
            .with_context(|| format!("could not create datadir {}", datadir.display()))?;

        let path = Self::path(datadir);
        if path.exists() && !force {
            bail!(
                "{} already exists; pass --force to overwrite it (this discards the \
                 existing wallet and any funds in it)",
                path.display()
            );
        }

        let (signer, mnemonic) = SwSigner::random(network.is_mainnet())
            .map_err(|e| anyhow::anyhow!("could not generate a wallet: {e}"))?;
        let descriptor = singlesig_desc(
            &signer,
            Singlesig::Wpkh,
            DescriptorBlindingKey::Slip77,
        )
        .map_err(|e| anyhow::anyhow!("could not build the descriptor: {e}"))?;

        let file = WalletFile {
            mnemonic: mnemonic.to_string(),
            descriptor,
            network,
        };
        std::fs::write(&path, serde_json::to_string_pretty(&file)?)
            .with_context(|| format!("could not write {}", path.display()))?;
        Ok(file)
    }

    pub fn load(datadir: &Path) -> Result<Self> {
        let path = Self::path(datadir);
        let raw = std::fs::read_to_string(&path).with_context(|| {
            format!("could not read {}; run `init` first", path.display())
        })?;
        serde_json::from_str(&raw).with_context(|| format!("could not parse {}", path.display()))
    }
}

/// A loaded wallet: the signer, the LWK wallet, and the bits needed to blind.
pub struct Wallet {
    pub signer: SwSigner,
    pub wollet: Wollet,
    pub network: NetworkArg,
}

impl Wallet {
    pub fn load(datadir: &Path) -> Result<Self> {
        let file = WalletFile::load(datadir)?;
        let signer = SwSigner::new(&file.mnemonic, file.network.is_mainnet())
            .map_err(|e| anyhow::anyhow!("could not load the signer: {e}"))?;
        let descriptor = WolletDescriptor::from_str(&file.descriptor)
            .map_err(|e| anyhow::anyhow!("could not parse the stored descriptor: {e}"))?;
        let wollet = WolletBuilder::new(file.network.to_lwk(), descriptor)
            .with_legacy_fs_store(datadir.join("cache"))?
            .build()?;
        Ok(Wallet {
            signer,
            wollet,
            network: file.network,
        })
    }

    /// The blinding secret key for one of our own script pubkeys. This is what lets us
    /// recover the ECDH shared secret of an output paying to ourselves, and so both
    /// embed into and read from its rangeproof.
    pub fn blinding_key(&self, script_pubkey: &Script) -> Result<SecretKey> {
        let descriptor = self.wollet.descriptor()?;
        lwk_common::derive_blinding_key(descriptor, script_pubkey).with_context(|| {
            format!("no blinding key for script pubkey {script_pubkey}; is it ours?")
        })
    }
}

/// Connect to Electrum, defaulting the socket from the network.
pub fn electrum_client(network: NetworkArg, url: Option<&str>) -> Result<ElectrumClient> {
    let socket = match url {
        Some(u) => u,
        None => network.default_electrum()?,
    };
    let tls = network.uses_tls() && url.is_none();
    let electrum_url = ElectrumUrl::new(socket, tls, tls)
        .map_err(|e| anyhow::anyhow!("bad Electrum url {socket}: {e}"))?;
    ElectrumClient::new(&electrum_url)
        .with_context(|| format!("could not connect to Electrum at {socket}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use lwk_wollet::elements::secp256k1_zkp::Secp256k1;

    /// A descriptor alone is enough to unblind — no mnemonic, no signer.
    ///
    /// `ct(slip77(<key>),elwpkh(<xpub>))` already carries the master blinding key, so a
    /// watch-only holder of the descriptor can derive the per-output blinding secret
    /// key and therefore rewind rangeproofs. This is what makes a read-only service
    /// possible.
    #[test]
    fn descriptor_alone_can_derive_blinding_keys() {
        let (signer, _mnemonic) = SwSigner::random(false).unwrap();
        let desc = singlesig_desc(&signer, Singlesig::Wpkh, DescriptorBlindingKey::Slip77).unwrap();

        // Rebuild from the descriptor string alone, as a service would.
        let descriptor = WolletDescriptor::from_str(&desc).unwrap();
        let watch_only = WolletBuilder::new(Network::TestnetLiquid, descriptor)
            .build()
            .unwrap();

        let address = watch_only.address(Some(0)).unwrap();
        let spk = address.address().script_pubkey();
        let blinding_sk = lwk_common::derive_blinding_key(watch_only.descriptor().unwrap(), &spk)
            .expect("a view-capable descriptor must yield a blinding key");

        // The derived secret must match the blinding key the address publishes.
        let secp = Secp256k1::new();
        assert_eq!(
            blinding_sk.public_key(&secp),
            address.address().blinding_pubkey.unwrap(),
            "derived blinding key does not match the address"
        );
    }
}
