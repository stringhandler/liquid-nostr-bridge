# liquid-nostr-bridge

Hide messages inside Liquid confidential transactions, then republish them as nostr
events.

A Liquid rangeproof carries an author-supplied message that only the holder of the
output's blinding key can recover. Elements uses 64 bytes of it and leaves the rest
unused — so **≈3125 bytes per output are free**, at **no cost in transaction size or
fees**. This repo writes to that space, and bridges what it finds to nostr.

## How it works

Elements rangeproofs carry an author-supplied message that is XOR-folded into the ring
signature and recovered verbatim by a rewind. Elements uses only the first 64 bytes of
it (asset id ‖ asset blinding factor) and discards the rest. With the parameters
Elements always signs with (`min_bits = 52`), the message field holds **3200 bytes**,
so ~3136 are simply unused — and because the message occupies bytes that would
otherwise be pseudorandom, using them does not change the proof's size.

[LWK](https://github.com/Blockstream/lwk) offers no hook for this (the 64-byte
convention lives in `rust-elements`), so the writer lets LWK blind the transaction
normally and then **regenerates one output's rangeproof** with an extended message
before signing. The replacement commits to the same value, asset, and script, so it
verifies against untouched commitments.

## Crates

| Crate | What it is |
| --- | --- |
| `lrp-core` | The message format and the rangeproof embed/extract logic. Depends only on `elements` — no wallet, no network. |
| `lrp-cli` | The writer: a wallet CLI (`liquidrangeproof`) that embeds messages and reads them back. |
| `lrp-relay` | The reader: a service that watches a descriptor with a view key and publishes to nostr. |

The format lives in `lrp-core` precisely so the writer and reader cannot disagree about
it. A silent format fork — writer embeds, reader finds nothing, nothing errors — is the
failure mode this layout exists to prevent. Changing the frame is a breaking change to
both halves at once: bump `VERSION` rather than redefining v1.

## The trust model

The payload embedded on-chain **is a complete, signed nostr event**, built by whoever
sent the Liquid transaction. The bridge only transports it:

- It **verifies** every event's id and signature on ingest and discards anything that
  fails. It never mints or alters an event.
- It therefore **cannot forge** events, and subscribers do not have to trust it — they
  verify signatures themselves.
- It runs on a **view key**. `ct(slip77(<key>),elwpkh(<xpub>))` carries the master
  blinding key, which is enough to rewind rangeproofs and nothing else. It cannot
  spend. This is verified by test, not assumed.

## Running on Liquid testnet

Testnet needs no local node: the writer talks to Blockstream's public Electrum server
and coins come from a faucet. The wallet stores its mnemonic in **plaintext** — testnet
only, never point this at mainnet funds.

### 1. Write a message

```sh
cargo build --release
cli() { ./target/release/liquidrangeproof --datadir ./data-testnet "$@"; }

cli init --network testnet     # prints the descriptor — keep it, the reader needs it
cli address                    # fund this from https://liquidtestnet.com/faucet
cli sync                       # a full scan takes a minute or so
cli send --nostr --message "Hello nostr, from inside a rangeproof"
```

`--nostr` wraps the message in a nostr event signed with an ephemeral key; pass
`--nostr-key <nsec|hex>` to sign as a fixed identity instead. Without `--nostr` the
message is embedded as raw bytes, readable by `read` but ignored by the bridge.

Wait for a block (~1 minute on testnet), then read it back off the chain:

```sh
cli sync
cli scan                       # every wallet UTXO carrying a message
cli read --txid <TXID> --vout 0
```

### 2. Bridge it to nostr

The reader takes the descriptor `init` printed, and nothing else:

```sh
LRP_DESCRIPTOR="<put in descriptor>" \
LRP_NETWORK=testnet \
LRP_DATA_DIR=./data-testnet/relay \
LRP_SERVE_RELAY=true \
  ./target/release/lrp-relay
```

It scans, waits for `LRP_CONFIRMATIONS` (2 by default), verifies each event's id and
signature, and serves it on `ws://127.0.0.1:8080` for any nostr client to subscribe to.
State is kept in SQLite, so a restart republishes nothing.

Forwarding to public relays is **off unless you ask for it**, because publishing is
irreversible:

```sh
LRP_RELAYS=wss://relay.damus.io,wss://nos.lol ...
```

## Running the bridge in Docker

The reader is the half meant to run as a service. `docker compose` builds it from
source (about 90 seconds) and runs it against the descriptor in your `.env`:

```sh
cp .env.example .env      # fill in LRP_DESCRIPTOR — the one `init` printed
docker compose up --build
```

That gives you the local relay on `ws://localhost:8080` and a named volume `lrp-data`
holding the published-event state, so a `docker compose restart` does not re-emit
anything. `restart: unless-stopped` keeps it up across reboots.

To watch a chain of your own rather than Blockstream's testnet server, point it at your
Electrum host — from inside the container the host machine is `host.docker.internal`:

```sh
LRP_NETWORK=regtest
LRP_ELECTRUM_URL=host.docker.internal:60401
LRP_ELECTRUM_TLS=false
```

`docker compose logs -f` is the fastest way to see it working; `RUST_LOG=debug` adds the
per-scan detail.

Verified against Liquid testnet: the event reaches both a client subscribed to the local
websocket and an external relay, with the signature still verifying at the far end.

## Writer reference

```
liquidrangeproof [--datadir DIR] [--electrum-url HOST:PORT] <command>

  init [--network testnet|mainnet|regtest] [--force]
  address
  sync
  balance
  send --message TEXT | --message-file PATH [--amount SATS] [--dry-run] [--no-embed]
       [--nostr] [--nostr-key NSEC]
  read --txid TXID --vout N
  scan
```

`--datadir` defaults to `./data`; Electrum defaults to Blockstream's public servers on
testnet and mainnet. Against a regtest chain of your own — an `elementsd` node and an
`electrs` indexer — use `--network regtest` at `init` and point `--electrum-url` at the
indexer.

Real output from a regtest round trip:

```
$ liquidrangeproof send --message "Hello from inside a Liquid rangeproof!"
output:       7049bc39...9837:0
value:        100000 sat
message:      38 bytes
rangeproof:   4174 bytes (unchanged by the message)
spare room:   3087 bytes still free
tx size:      8942 bytes

broadcast 7049bc39...9837

$ liquidrangeproof scan
scanning 2 utxo(s), capacity 3200 bytes each:
  ...9837:1 — 49899974 sat — no message
  ...9837:0 — 100000 sat — message (38 bytes): Hello from inside a Liquid rangeproof!

1 of 2 utxo(s) carry a message
```

## Reader configuration

All via environment variables, so the container needs nothing else. A `.env` file in
the working directory is loaded at startup for the sake of running outside Docker; the
environment wins over it, so an exported variable overrides the file. A malformed
`.env` is a startup error rather than a silent partial load. There are no command-line
options — `lrp-relay --help` prints the same table.

| Variable | Default | Meaning |
| --- | --- | --- |
| `LRP_DESCRIPTOR` | *required* | Watch-only descriptor. With a wildcard it follows the whole wallet; without one it follows a single address. |
| `LRP_NETWORK` | `testnet` | `testnet`, `mainnet` or `regtest`. |
| `LRP_ELECTRUM_URL` | per network | Electrum socket. Defaults to Blockstream's server. |
| `LRP_ELECTRUM_TLS` | `false` when URL is set | TLS for an explicitly configured server. |
| `LRP_RELAYS` | empty | Comma-separated relays to forward to. Empty disables forwarding. |
| `LRP_SERVE_RELAY` | `true` | Serve the local websocket. |
| `LRP_LISTEN` | `0.0.0.0:8080` | Address for the local relay. |
| `LRP_POLL_INTERVAL_SECS` | `30` | How often to scan the chain. |
| `LRP_CONFIRMATIONS` | `2` | Depth required before publishing. Publishing is irreversible. |
| `LRP_DATA_DIR` | `/data` | SQLite state and the wallet cache. |

## Message format

Written at message offset 64, immediately after the bytes Elements reserves:

```
magic "LRPM" (4B) | version u8 | len u16 LE | payload (len B) | crc32 u32 LE
```

A rewind always returns a zero-padded buffer of the full capacity, so the magic and
length are what separate a payload from padding. An ordinary Elements output rewinds to
all zeros there and is correctly reported as carrying no message.

## Measured properties

Measured on a chain, not asserted:

| Property | Result |
| --- | --- |
| Message capacity | exactly 3200 bytes; 3201 is rejected by `rangeproof_sign` |
| Usable payload | 3125 bytes (3200 − 64 Elements prefix − 11 framing) |
| Transaction size, no message vs. 38 bytes vs. 3125 bytes | 9157 bytes in all three cases |
| Rangeproof size, likewise | 4174 bytes in all three cases |
| Capacity vs. output value | unchanged from 1 sat to 21M BTC (`min_bits` forces it) |
| Round trip | 3125 bytes recovered byte-for-byte from a confirmed transaction |
| Ordinary unblinding | unaffected; LWK sees the correct balance and UTXOs |
| Foreign wallet | cannot rewind — "failed to verify range proof" |

`cargo test` covers the framing, the capacity boundary, size invariance, and a
wallet-free proof round trip.

## Design notes

- **The reader scans transaction history, not the UTXO set.** A message stays readable
  after the output carrying it has been spent, so a UTXO scan loses history.
- **Discovery and forwarding are tracked separately.** An event that is stored and
  served locally but that no relay accepted stays queued and is retried, instead of
  being marked done and lost.
- **The watcher is blocking and lives on its own thread**, handing findings to the
  async side over a channel, so an Electrum stall cannot wedge the relay.
- **The chain is the source of truth.** SQLite records what has been published so a
  restart republishes nothing; the relay's query index is rebuilt from it at boot.

## Caveats

- **The mnemonic is stored in plaintext** in `<datadir>/wallet.json`. Testnet only.
- **The message is only as private as the blinding key.** Anyone holding it — including
  anyone given a view key later — can read the message. It is not encrypted beyond the
  implicit ECDH confidentiality.
- **Self-send only.** Recovering the shared secret from the output nonce needs the
  receiver's blinding *secret* key. Embedding for a third party requires blinding at
  generation time, which means a library fork.
- **Version-pinned.** This depends on `rust-elements` using exactly 64 message bytes and
  on LWK blinding via `blind_last`. Both are stable in practice but neither is a
  guaranteed API. Pinned to LWK 0.19 / elements 0.25.3.
- **The bridge cannot add provenance.** It cannot tag an event with the outpoint it came
  from without breaking the sender's signature, so the on-chain origin is not carried in
  the republished event.

## License

MIT — see [LICENSE](LICENSE).
