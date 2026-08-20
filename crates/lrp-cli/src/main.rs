//! A proof of concept for embedding and reading a custom message inside a Liquid
//! UTXO's value rangeproof, using LWK. See the README at the repository root.

mod nostr_event;
mod wallet;

use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use lwk_common::Signer;
use lwk_wollet::clients::blocking::BlockchainBackend;
use lwk_wollet::elements::Txid;
use lwk_wollet::full_scan_with_electrum_client;

use lrp_core::pset as lrp_pset;
use lrp_core::{MAX_PAYLOAD, MESSAGE_CAPACITY};
use crate::wallet::{NetworkArg, Wallet, WalletFile};

#[derive(Parser)]
#[command(
    name = "liquidrangeproof",
    about = "Embed and read a custom message inside a Liquid UTXO rangeproof",
    version
)]
struct Cli {
    /// Where the wallet file and sync cache live.
    #[arg(long, global = true, default_value = "./data")]
    datadir: PathBuf,

    /// Electrum server socket, e.g. "localhost:50002". Defaults per network.
    #[arg(long, global = true)]
    electrum_url: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new wallet and write it to the datadir.
    Init {
        #[arg(long, value_enum, default_value_t = NetworkArg::Testnet)]
        network: NetworkArg,

        /// Overwrite an existing wallet. This discards any funds it holds.
        #[arg(long)]
        force: bool,
    },

    /// Show a receive address to fund.
    Address,

    /// Scan the chain and update the local state.
    Sync,

    /// Show the wallet balance and UTXOs.
    Balance,

    /// Send a transaction to ourselves with a message embedded in the rangeproof.
    Send {
        /// The message to embed.
        #[arg(long, conflicts_with = "message_file", required_unless_present = "message_file")]
        message: Option<String>,

        /// Read the message from a file instead.
        #[arg(long)]
        message_file: Option<PathBuf>,

        /// Amount in satoshi to send to ourselves.
        #[arg(long, default_value_t = 1000)]
        amount: u64,

        /// Build and check the transaction but do not broadcast it.
        #[arg(long)]
        dry_run: bool,

        /// Skip the embedding entirely, to measure the baseline transaction size.
        #[arg(long)]
        no_embed: bool,

        /// Wrap the message in a signed nostr event, the form the bridge expects.
        #[arg(long)]
        nostr: bool,

        /// Sign with this nostr secret key (nsec or hex). Ephemeral if omitted.
        #[arg(long, requires = "nostr")]
        nostr_key: Option<String>,
    },

    /// Read the message embedded in a specific output.
    Read {
        #[arg(long)]
        txid: Txid,

        #[arg(long)]
        vout: u32,
    },

    /// Rewind every wallet UTXO and report those carrying a message.
    Scan,
}

fn main() -> Result<()> {
    env_logger::init();
    let cli = Cli::parse();

    match cli.command {
        Command::Init { network, force } => cmd_init(&cli.datadir, network, force),
        Command::Address => cmd_address(&cli.datadir),
        Command::Sync => cmd_sync(&cli.datadir, cli.electrum_url.as_deref()),
        Command::Balance => cmd_balance(&cli.datadir),
        Command::Send {
            message,
            message_file,
            amount,
            dry_run,
            no_embed,
            nostr,
            nostr_key,
        } => {
            let payload = match (message, message_file) {
                (Some(m), _) => m.into_bytes(),
                (None, Some(p)) => std::fs::read(&p)
                    .with_context(|| format!("could not read {}", p.display()))?,
                (None, None) => unreachable!("clap enforces one of the two"),
            };
            let payload = if nostr {
                let content = String::from_utf8(payload)
                    .context("a nostr event's content must be valid UTF-8")?;
                let (bytes, keys) = nostr_event::build(&content, nostr_key.as_deref())?;
                println!("nostr author: {}", keys.public_key());
                if nostr_key.is_none() {
                    println!("ephemeral key: {}", keys.secret_key().to_secret_hex());
                }
                bytes
            } else {
                payload
            };
            cmd_send(
                &cli.datadir,
                cli.electrum_url.as_deref(),
                &payload,
                amount,
                dry_run,
                no_embed,
            )
        }
        Command::Read { txid, vout } => {
            cmd_read(&cli.datadir, cli.electrum_url.as_deref(), txid, vout)
        }
        Command::Scan => cmd_scan(&cli.datadir, cli.electrum_url.as_deref()),
    }
}

fn cmd_init(datadir: &std::path::Path, network: NetworkArg, force: bool) -> Result<()> {
    let file = WalletFile::create(datadir, network, force)?;
    println!("Created a {:?} wallet in {}", network, datadir.display());
    println!("  descriptor: {}", file.descriptor);
    println!();
    println!("The mnemonic is stored in plaintext in wallet.json. Testnet only.");
    println!("Next: `address` to get somewhere to send funds.");
    Ok(())
}

fn cmd_address(datadir: &std::path::Path) -> Result<()> {
    let wallet = Wallet::load(datadir)?;
    let address = wallet.wollet.address(None)?;
    println!("address: {}", address.address());
    println!("index:   {}", address.index());
    println!("script:  {}", address.address().script_pubkey());
    Ok(())
}

fn cmd_sync(datadir: &std::path::Path, url: Option<&str>) -> Result<()> {
    let mut wallet = Wallet::load(datadir)?;
    let mut client = wallet::electrum_client(wallet.network, url)?;
    full_scan_with_electrum_client(&mut wallet.wollet, &mut client)?;
    let tip = wallet.wollet.tip();
    println!("synced to height {}", tip.height());
    print_balance(&wallet)?;
    Ok(())
}

fn cmd_balance(datadir: &std::path::Path) -> Result<()> {
    let wallet = Wallet::load(datadir)?;
    print_balance(&wallet)
}

fn print_balance(wallet: &Wallet) -> Result<()> {
    let balance = wallet.wollet.balance()?;
    let funded: Vec<_> = balance.iter().filter(|(_, v)| **v > 0).collect();
    if funded.is_empty() {
        println!("balance: empty (fund the address, then `sync`)");
    } else {
        println!("balance:");
        for (asset, value) in funded {
            println!("  {asset}: {value}");
        }
    }

    let utxos = wallet.wollet.utxos()?;
    if !utxos.is_empty() {
        println!("utxos:");
        for u in &utxos {
            let height = u
                .height
                .map(|h| h.to_string())
                .unwrap_or_else(|| "unconfirmed".to_string());
            println!(
                "  {} {} sat  ({})",
                u.outpoint, u.unblinded.value, height
            );
        }
    }
    Ok(())
}

fn cmd_send(
    datadir: &std::path::Path,
    url: Option<&str>,
    payload: &[u8],
    amount: u64,
    dry_run: bool,
    no_embed: bool,
) -> Result<()> {
    anyhow::ensure!(
        payload.len() <= MAX_PAYLOAD,
        "message is {} bytes; the limit is {MAX_PAYLOAD}",
        payload.len()
    );

    let mut wallet = Wallet::load(datadir)?;
    let mut client = wallet::electrum_client(wallet.network, url)?;

    // Sync first so the builder sees current UTXOs.
    full_scan_with_electrum_client(&mut wallet.wollet, &mut client)?;

    // Send to ourselves, to a fresh address whose blinding key we hold.
    let address = wallet.wollet.address(None)?;
    let script_pubkey = address.address().script_pubkey();

    let mut pset = wallet
        .wollet
        .tx_builder()
        .add_lbtc_recipient(address.address(), amount)?
        .finish()
        .context("could not build the transaction; is the wallet funded?")?;

    let report = if no_embed {
        lrp_pset::describe_output(&pset, &script_pubkey)?
    } else {
        let blinding_sk = wallet.blinding_key(&script_pubkey)?;
        lrp_pset::embed_message_in_pset(&mut pset, &script_pubkey, &blinding_sk, payload)?
    };

    // Only now sign: the rangeproof swap must precede signing.
    let signatures = wallet
        .signer
        .sign(&mut pset)
        .map_err(|e| anyhow::anyhow!("signing failed: {e}"))?;
    anyhow::ensure!(signatures > 0, "the signer added no signatures");

    let tx = wallet.wollet.finalize(&mut pset)?;
    let txid = tx.txid();

    println!("output:       {}:{}", txid, report.vout);
    println!("value:        {} sat", report.value);
    if no_embed {
        println!("message:      none (baseline)");
    } else {
        println!("message:      {} bytes", report.payload_len);
    }
    println!("rangeproof:   {} bytes (unchanged by the message)", report.proof_len);
    if !no_embed {
        println!("spare room:   {} bytes still free", MAX_PAYLOAD - report.payload_len);
    }
    println!("tx size:      {} bytes", tx.size());

    if dry_run {
        println!();
        println!("dry run: not broadcast");
        return Ok(());
    }

    let broadcast = client.broadcast(&tx).context("broadcast failed")?;
    println!();
    println!("broadcast {broadcast}");
    println!("next: `sync`, then `read --txid {txid} --vout {}`", report.vout);
    Ok(())
}

fn cmd_read(
    datadir: &std::path::Path,
    url: Option<&str>,
    txid: Txid,
    vout: u32,
) -> Result<()> {
    let wallet = Wallet::load(datadir)?;
    let client = wallet::electrum_client(wallet.network, url)?;

    // Fetch from the network, not from local state: the point is to prove the message
    // survived the round trip through the chain.
    let txs = client
        .get_transactions(&[txid])
        .with_context(|| format!("could not fetch {txid}"))?;
    let tx = txs
        .into_iter()
        .next()
        .with_context(|| format!("{txid} not found on the chain"))?;
    let txout = tx
        .output
        .get(vout as usize)
        .with_context(|| format!("{txid} has no output {vout}"))?;

    let blinding_sk = wallet.blinding_key(&txout.script_pubkey)?;
    let secrets = txout
        .unblind(&lrp_core::EC, blinding_sk)
        .context("could not unblind the output")?;

    println!("output: {txid}:{vout}");
    println!("value:  {} sat", secrets.value);
    println!("asset:  {}", secrets.asset);

    match lrp_pset::read_message(txout, &blinding_sk)? {
        Some(payload) => {
            println!("message ({} bytes):", payload.len());
            println!();
            // A carrier payload is a signed nostr event; show it as one when it is.
            match nostr_event::describe(&payload) {
                Some(description) => println!("{description}"),
                None => match String::from_utf8(payload.clone()) {
                    Ok(text) => println!("{text}"),
                    Err(_) => println!("{}", hex::encode(&payload)),
                },
            }
        }
        None => println!("no message embedded in this output's rangeproof"),
    }
    Ok(())
}

fn cmd_scan(datadir: &std::path::Path, url: Option<&str>) -> Result<()> {
    let mut wallet = Wallet::load(datadir)?;
    let mut client = wallet::electrum_client(wallet.network, url)?;
    full_scan_with_electrum_client(&mut wallet.wollet, &mut client)?;

    let utxos = wallet.wollet.utxos()?;
    if utxos.is_empty() {
        println!("no utxos to scan");
        return Ok(());
    }

    // Rangeproofs are not kept in the wallet state, so fetch the funding transactions.
    let txids: Vec<Txid> = {
        let mut seen = Vec::new();
        for u in &utxos {
            if !seen.contains(&u.outpoint.txid) {
                seen.push(u.outpoint.txid);
            }
        }
        seen
    };
    let txs: HashMap<Txid, _> = client
        .get_transactions(&txids)?
        .into_iter()
        .map(|tx| (tx.txid(), tx))
        .collect();

    println!("scanning {} utxo(s), capacity {MESSAGE_CAPACITY} bytes each:", utxos.len());
    let mut found = 0;
    for u in &utxos {
        let Some(tx) = txs.get(&u.outpoint.txid) else {
            println!("  {} — funding tx not retrievable", u.outpoint);
            continue;
        };
        let Some(txout) = tx.output.get(u.outpoint.vout as usize) else {
            continue;
        };
        let blinding_sk = wallet.blinding_key(&txout.script_pubkey)?;
        match lrp_pset::read_message(txout, &blinding_sk) {
            Ok(Some(payload)) => {
                found += 1;
                let preview = String::from_utf8(payload.clone())
                    .unwrap_or_else(|_| hex::encode(&payload));
                println!(
                    "  {} — {} sat — message ({} bytes): {preview}",
                    u.outpoint, u.unblinded.value, payload.len()
                );
            }
            Ok(None) => println!(
                "  {} — {} sat — no message",
                u.outpoint, u.unblinded.value
            ),
            Err(e) => println!("  {} — could not rewind: {e}", u.outpoint),
        }
    }
    println!();
    println!("{found} of {} utxo(s) carry a message", utxos.len());
    Ok(())
}
