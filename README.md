# crypttrace

[![selftest](https://github.com/bobslayerX/crypttrace/actions/workflows/selftest.yml/badge.svg)](https://github.com/bobslayerX/crypttrace/actions/workflows/selftest.yml)
[![PyPI](https://img.shields.io/pypi/v/crypttrace)](https://pypi.org/project/crypttrace/)
[![Python](https://img.shields.io/pypi/pyversions/crypttrace)](https://pypi.org/project/crypttrace/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Open-source OSINT toolkit for crypto investigations. Give it a suspicious
address; it pulls the public on-chain history, labels known entities (exchanges,
mixers, sanctioned wallets), scores risk, and maps where the funds moved —
across Ethereum, Bitcoin, Tron, Solana, TON, Litecoin, Dogecoin and more.

Built for the investigation that actually happens: *someone's crypto was stolen,
here's the wallet — where did the money go, and where can it still be stopped?*

Works as a terminal tool **and** as a local web app with an interactive
fund-flow graph.

![crypttrace investigating the Ronin bridge exploiter in the web UI](https://raw.githubusercontent.com/bobslayerX/crypttrace/main/assets/web-ronin.png)

*Real case: the Ronin bridge exploiter (Lazarus, 2022). The graph shows the
stolen ETH leaving in three transfers of 23,500–33,600 ETH, every one to a
wallet on the US sanctions list. The side panel shows what is known about the
address and where it comes from: the OFAC listing behind the label, USDT and
USDC blacklisted by Tether and Circle, and the first funding of the wallet —
1.06 ETH from a Binance reserve wallet, an exchange that knows who withdrew it.*

---

## Install

```bash
pipx install "crypttrace[web]"     # or: pip install "crypttrace[web]"
```

`[web]` also installs Flask for the web UI and fpdf2 for PDF evidence packs; leave
it off for the terminal tool alone (`[pdf]` adds only the PDF part). Python 3.10 or newer. To work on the code instead:

```bash
git clone https://github.com/bobslayerX/crypttrace
cd crypttrace
pip install -e ".[web]"
python selftest.py                 # offline checks, no API keys needed
```

### API keys — what's actually required

| | Needed? | How to get it |
|---|---|---|
| **EVM chains** (Ethereum, BSC, Polygon, Arbitrum, Optimism, Base) | **Required** | Free key at [etherscan.io/myapikey](https://etherscan.io/myapikey) covers Ethereum, Polygon and Arbitrum. BSC, Optimism and Base need a paid Etherscan plan; on a free key crypttrace says so instead of showing an empty wallet. |
| **Bitcoin, Litecoin, Dogecoin, Tron, Solana, TON** | **Not required** | Work out of the box via public endpoints. Dogecoin reads BlockCypher's free tier, about 100 requests an hour, so it reads the latest 200 transactions of an address. |

```bash
export ETHERSCAN_API_KEY=xxxx           # required for EVM chains only
```

On Windows (PowerShell):

```powershell
$env:ETHERSCAN_API_KEY = "xxxx"                            # this window only
[Environment]::SetEnvironmentVariable("ETHERSCAN_API_KEY", "xxxx", "User")   # permanently
```

**About the keyless chains:** Bitcoin, Tron, Solana and TON work with no signup at
all, but their free public endpoints are **rate-limited**. crypttrace handles
this for you — it caches every response, spaces requests out, and retries with
backoff when a limit is hit. For deep traces you can raise the ceiling with your
own credentials (all optional):

```bash
export TRONGRID_API_KEY=xxxx            # optional: higher TronGrid quota
export CRYPTTRACE_SOLANA_RPC=https://…  # optional: your own Solana RPC — 1,000 txs of history instead of 50
export TONCENTER_API_KEY=xxxx          # optional: toncenter allows ~1 request/s without it
export TONAPI_KEY=xxxx                 # optional: faster tonapi name lookups on TON
export TRONSCAN_API_KEY=xxxx           # optional: Tron exchange and scam tags from Tronscan
```

(In PowerShell: `$env:TRONGRID_API_KEY = "xxxx"` and so on.)

**Keys in a `.env` file.** Instead of exporting each key, copy
[`.env.example`](.env.example) to `.env` and fill in the keys you have:

```bash
cp .env.example .env    # then edit: TRONSCAN_API_KEY=xxxx, ETHERSCAN_API_KEY=xxxx, …
```

crypttrace reads `.env` from the folder you run it in, and from
`~/.crypttrace/.env` so the keys apply wherever you run it. A variable already
set in your shell wins over the file. `.env` is in `.gitignore`; never commit it.
Set `CRYPTTRACE_DOTENV=0` to skip `.env` files.

**Solana history depth.** Solana has no "transfers of an address" call: every
transaction is a separate request, and the public endpoint sustains about one
a second. So on it crypttrace reads the latest **50** transactions of each
address (about a minute); with your own endpoint (a free Helius or QuickNode
key) it reads up to **1,000**, in parallel. `CRYPTTRACE_SOLANA_MAX_TXS` sets
the number either way.

## Look up a transfer by transaction hash

Run `crypttrace tx HASH --chain eth` or `crypttrace tx HASH --chain tron`.
Ethereum lookup uses an Etherscan key and shows the transaction's native ETH
value and transfer events for the ERC-20 contracts in the asset registry.
Tron lookup shows USDT from solidified receipts. The **Transaction lookup** tab
also opens a flow graph from a recipient for the same asset. The graph includes
available transfers strictly after the transaction's UTC timestamp.

## Supported chains

| Chain | `--chain` | Data source | Model |
|---|---|---|---|
| Ethereum, BSC, Polygon, Arbitrum, Optimism, Base | `eth` `bsc` `polygon` `arbitrum` `optimism` `base` | Etherscan v2 (BSC, Optimism, Base: paid plan) | account |
| Bitcoin | `btc` | mempool.space | UTXO |
| Litecoin | `ltc` | litecoinspace.org | UTXO |
| Dogecoin | `doge` | BlockCypher | UTXO |
| Tron (TRX + USDT-TRC20) | `tron` | TronGrid | account |
| Solana (SOL + SPL) | `sol` | public JSON-RPC | account |
| TON (TON + jettons, e.g. USDT) | `ton` | toncenter v3 | account |

Every network is normalized to the same transfer shape, so `profile`, `trace`,
`funder`, `report` and the web graph behave identically everywhere. Bitcoin
additionally unlocks `cluster`. Tron matters for everyday victim cases — most
romance / "pig butchering" scams move USDT-TRC20 because fees are near zero.
TON matters for the same reason: USDT on TON is built into Telegram's wallet,
so scams that start in a Telegram chat often end there. TON addresses are
accepted in any form (`UQ…`, `EQ…` or raw `0:…`) and shown as wallets show
them (`UQ…`); jetton transfers are reported between the owners' wallets.

![A Binance reserve wallet on Dogecoin: 2.12 billion DOGE, labelled from Binance's own proof-of-reserves list](https://raw.githubusercontent.com/bobslayerX/crypttrace/main/assets/web-dogecoin.png)

---

## Was my wallet drained?

```bash
crypttrace check YOUR_ADDRESS --chain ton
```

For someone who just found their wallet empty. `check` reads the wallet's
history and answers in plain language:

- **drained or not** — several signed transfers moving everything (tokens, NFTs,
  then the coin) to one new address within minutes, leaving the wallet empty:
  a program holding your key did that, not you;
- **a mass drain?** — whether the same address emptied other wallets in the same
  hour (leaked keys from a shared service or tool, not a scam aimed at you);
- **is the key still in use?** — money that arrived after the drain and was
  taken too;
- **where the money went next** — exchange deposits with the memo that names the
  account (see *Exchange deposits with a memo*);
- **what to do now** — what is still on the wallet worth moving (on TON: real
  jetton balances and NFTs from trusted collections, not airdropped spam), and
  who to report to.

It also names any payment the wallet made to an address on a phishing or
sanctions list (ScamSniffer's phishing blacklist and OFAC's, downloaded with
`crypttrace update-labels`). A fake site or a signed token approval takes money
in one transfer, so there is no burst to find, but the destination gives it
away:

![A payment to a listed phishing address, found by the drain check](https://raw.githubusercontent.com/bobslayerX/crypttrace/main/assets/web-check-phishing.png)

The web UI has the same check in its **Was I drained?** tab.

### An evidence pack for the exchange and the police

```bash
crypttrace evidence YOUR_ADDRESS --chain ton --lang en   # for the exchange
crypttrace evidence YOUR_ADDRESS --chain ton --lang ru   # for a police report (Russian)
```

Turns the check into a document to send: a summary of the theft, every
transfer out of the wallet with its explorer link, the path to the exchange
deposit and its memo with the hash of each hop, a precise request to the
exchange (freeze the account behind the memo, preserve KYC, login and
withdrawal records) and to the police (request them through the exchange's
law-enforcement channel), and how it was established — so anyone can check it.
Name, contact and signature are left blank to fill in. Saved as a printable
**PDF** (A4, every transaction a clickable link), plus HTML, Markdown and JSON;
the **Was I drained?** tab has PDF and HTML downloads in both languages.

The PDF needs the `pdf` extra (part of `web`): `pip install "crypttrace[pdf]"`.
It uses a system font with Cyrillic — Arial or Segoe UI on Windows and macOS,
DejaVu, Liberation or Noto Sans on Linux — or the `.ttf` named by
`CRYPTTRACE_PDF_FONT`. Without them the pack is still saved, as HTML to print.

## Web UI

```bash
crypttrace serve            # then open http://127.0.0.1:8000
```

Paste an address, pick a chain and direction, and get an interactive fund-flow
graph: nodes coloured by what they are, arrows showing where value went, click a
node for its full profile, click a transfer line to open it on the block
explorer. A side panel shows the profile, first-funder chain, off-ramp check
and whether USDT/USDC at the address is frozen. Tabs add the assessment, the
timeline, the list of who sent funds here, and address poisoning (look-alikes
planted in the wallet's history, and payments lured by this address). **Case
file** downloads the same one-page HTML report `crypttrace report` writes;
**Gephi**, **GraphML** and **CSV** download the graph for Gephi (with its
layout and colours), yEd or Cytoscape, and Maltego. The page's
address is a link to the investigation
(`/?address=…&chain=…&direction=…&depth=…&tab=check`), ready to bookmark or
send. Everything runs on your machine — nothing is uploaded anywhere.

This exists so non-technical victims can use the tool at all: a form and a
picture, instead of command-line flags.

**Both directions of the same investigation.** Forward — where the stolen money
went:

![Tracing stolen funds forward](https://raw.githubusercontent.com/bobslayerX/crypttrace/main/assets/graph-outflow.png)

Backward — how that wallet was funded in the first place, which is how you tie
an anonymous wallet to something identifiable:

![Tracing a wallet's funding backward](https://raw.githubusercontent.com/bobslayerX/crypttrace/main/assets/graph-inflow.png)

## If your crypto was stolen — start here

```bash
crypttrace investigate 0xADDRESS_THE_FUNDS_WENT_TO
```

One command. It follows the money, works out where it ended up, saves a case
file you can send to an exchange or attach to a police report, and then explains
**in plain language what to do next** — which exchange to contact, where to file,
how to keep watching the money, and how to avoid the "recovery services" that
target victims a second time.

It is also honest with you: most stolen crypto is not recovered, and what
matters is speed and whether the funds touch a regulated exchange. The tool
gives you evidence and timing — it cannot move funds or name a person by itself.

**Stolen USDT or USDC?** Check at once whether it is still sitting at the
thief's address — Tether and Circle can freeze it there, and only there:
`crypttrace freeze THEIR_ADDRESS --chain tron`. `investigate` does this too
and puts it first.

**Sent money to an address that looked right?** That is usually address
poisoning — see below. Check your own wallet with
`crypttrace poisoning YOUR_ADDRESS`.

## Commands

```bash
# The one-command investigation (recommended starting point)
crypttrace investigate 0xADDRESS --chain eth

# What is this address? (local label DB, works offline)
crypttrace label 0x28c6c06298d514db089934071355e5743bf21d60

# Balance, activity window, risk, top counterparties — on any chain
crypttrace profile 0xADDRESS --chain eth
crypttrace profile bc1qADDRESS --chain btc

# Follow the money, hop by hop, as a coloured tree
crypttrace trace 0xADDRESS --depth 4 --branching 3

# Trace backwards instead: where did this wallet's funds come FROM?
crypttrace trace 0xADDRESS --direction in

# Trace a token rather than the native coin (most thefts are stablecoins)
crypttrace trace 0xADDRESS --asset usdt --depth 4

# Save the traced graph: Gephi (with its layout and colours), yEd / Cytoscape, Maltego / Neo4j
crypttrace trace 0xADDRESS --depth 4 --export case.gexf
crypttrace trace 0xADDRESS --depth 4 --export case.graphml
crypttrace trace 0xADDRESS --depth 4 --export case.csv
```

In Gephi's import dialog untick **Auto-scale** (under *More options*): it
stretches the positions without the node sizes, and the addresses shrink to
dots under their own edges. Don't run a layout either — the file already has
one.

```bash
# Token holdings, valued in USD
crypttrace tokens 0xADDRESS

# Who bootstrapped this wallet's first gas? Follow it toward a KYC point
crypttrace funder 0xADDRESS --hops 6

# Is the USDT/USDC at this address frozen by Tether/Circle — and who can freeze it?
crypttrace freeze TADDRESS --chain tron

# Address poisoning: look-alike addresses planted in a wallet's history
crypttrace poisoning TADDRESS --chain tron

# Is this an exchange deposit address (i.e. the cash-out point)?
crypttrace offramp 0xADDRESS

# Bitcoin only: find other wallets owned by the same person
crypttrace cluster bc1qADDRESS

# Who fed this wallet? In a mass theft, that's the victim list → CSV
crypttrace victims bc1qADDRESS --chain btc --depth 1 -o victims.csv

# When did the money move? Spots automated sweeps vs ordinary use
crypttrace timeline bc1qADDRESS --chain btc

# Follow funds across bridges into other chains
crypttrace crosschain 0xADDRESS --window 48

# Watch addresses; alert loudly the moment funds head for an exchange
crypttrace watch add TADDRESS --chain tron --note "my stolen USDT"
crypttrace watch run --interval 300     # or --once for cron / Task Scheduler

# Full investigation as a case file to send: one HTML page (plus Markdown + JSON)
crypttrace report 0xADDRESS --depth 3

# Refresh label lists (OFAC sanctions, …)
crypttrace update-labels

# …and add OKX's ~300k signed deposit addresses (downloads ~80 MB once)
crypttrace update-labels --okx

# Launch the web UI / list chains
crypttrace serve
crypttrace chains
```

Example trace output:

```
🔴 0x098B716B…3E2f96  [Ronin Bridge Exploiter (Lazarus)]
├── ──33568.15 ETH (1 tx) ≈$63.8M──▶ 🔴 0x35fb6f6d…26d4b1  [OFAC SDN (sanctioned)]
│   └── ↳ trail ends here (identifiable entity — subpoena / off-chain)
└── ──25127.51 ETH (1 tx) ≈$47.7M──▶ ⚪ 0xf7b31119…5cf1be
    └── ──4100.00 ETH (41 tx) ≈$7.8M──▶ 🟣 Tornado Cash: 0.1 ETH
        └── ↳ trail ends here (identifiable entity — subpoena / off-chain)
```

Legend: 🟢 exchange · 🟣 mixer · 🔴 sanctioned/scam · 🌉 bridge · ⚪ unknown

---

## Capabilities in depth

### Tracing (forward and backward)

`trace` follows the largest transfers recursively and stops at identifiable
entities — that's the OSINT handoff point. `--direction out` (default) answers
"where did the money go"; `--direction in` answers "where did this wallet's
money come from", which is how you vet a suspicious address or find a victim's
source of funds.

### Cases — an investigation kept as a file

An investigation rarely fits one address. `case` keeps the addresses (any
chain, each with a role: victim, suspect, intermediary, exchange, mixer, bridge
or other), a log of notes, and the last snapshot of each address. `refresh`
reads them all again and says what changed: a balance that went down, new
activity since the last look.

```bash
crypttrace case new ronin --note "Ronin bridge exploit, March 2022"
crypttrace case add ronin 0x098b…2f96 --chain eth --role suspect --note "exploiter"
crypttrace case note ronin "asked Binance for KYC on the first-gas withdrawal"
crypttrace case refresh ronin        # what moved since the last refresh
crypttrace case show ronin           # addresses, current labels, last snapshot, the log
crypttrace case common-recipients ronin --chain eth
```

A case is one JSON file in `~/.crypttrace/cases/`. Every `case` command also
takes a path to a `.json` file, so handing a case to a colleague is sending the
file.

**Common recipients** compares all case addresses on the selected network, regardless of role.
It reads up to 200 recent native and 200 recent token transfer rows per wallet, subject to
provider limits. Each match shows the distinct senders, individual amounts and assets, UTC
times, explorer links and any known recipient label. A shared exchange wallet can receive
unrelated deposits. On UTXO networks, input shares are estimates and outputs can be change.
In the web app, open **Common recipients** and select **New case…**. Choose a network,
name the case and paste at least two wallet addresses, one per line. **Create case and
find recipients** saves the case to the local case library and searches it immediately.
You can reopen the case in the same tab or with `crypttrace case show NAME`.

### Watch & alerts — catching the cash-out

The only window to freeze stolen funds is the moment they reach an exchange
deposit. Victims can't monitor a chain 24/7. `watch` keeps a list of addresses,
detects new activity and raises a **loud HIGH alert** the instant funds move
toward an exchange (directly, or to a detected deposit address); quieter notices
for other movement. It only alerts on activity *after* an address is added, and
never double-alerts.

It works on every supported chain and watches the native coin **and the
stablecoins** (USDT, USDC) — on Tron, stolen money is almost always USDT.
Counterfeit "USDT" and zero/dust transfers from address poisoners do not
alert; they are summed up in one line per address with a warning never to copy
those senders. Each check reads fresh data.

```bash
crypttrace watch add TADDRESS --chain tron --note "victim funds"
crypttrace watch list
crypttrace watch run --interval 300     # continuous
crypttrace watch run --once             # single check, for scheduled tasks
```

Optional Telegram alerts: set `CRYPTTRACE_TG_TOKEN` and `CRYPTTRACE_TG_CHAT`,
then pass `--telegram`. Each alert carries the chain, amount, asset and a link
to the transaction.

### Stablecoin freezes

Tether and Circle can freeze USDT and USDC at any address. For a victim of a
stablecoin theft that is the one lever that actually stops the money — while it
is still there. `crypttrace freeze` reads the issuers' own contracts (USDT's
`isBlackListed`, USDC's `isBlacklisted`, balances; token-account state on
Solana) on Ethereum, Tron and Solana, and answers three things: how much is
there, whether it is already frozen, and if not, who can freeze it:

- **Tether** freezes USDT at the request of law enforcement, often before a
  court case — so the route is the police, quickly
  ([policy](https://tether.to/en/legal/?tab=law-enforcement-requests)).
- **Circle** freezes USDC only on a legal order such as a court order
  ([terms](https://www.circle.com/legal/usdc-terms)), which takes longer.

No API key is needed: Ethereum is read through a public node (set
`CRYPTTRACE_ETH_RPC` to use your own). `investigate` runs the check on the
address the money went to and makes it the first step; the web UI shows it in
the side panel; a freeze also counts in the assessment. A check that fails is
reported as unknown, never as "not frozen". Other chains carry bridged or
third-party versions of these tokens that the issuers cannot freeze in the same
way, so they are not checked.

### Address poisoning

Wallets show addresses shortened — `TDDD34…rCr9Ps`. A poisoner generates an
address with the same first and last characters and plants it in the victim's
history with a zero-value transfer, a speck of dust or a counterfeit token. The
next time the victim copies "the address I paid last time", they copy the
attacker's. It is common on Tron and Ethereum, and it needs no hacking at all.

`crypttrace poisoning` looks at it from both ends:

- **Your wallet:** pairs of addresses in your history that share their visible
  characters, which one arrived later with bait, and — the part that matters —
  whether you then sent real money to it.
- **The address your money went to:** who paid it real money right after it
  lured them, and which address it was imitating, read from the payer's own
  history. `investigate` and the assessment run this automatically.

Tested on a documented Tron case from August 2026: from the victim's wallet it
finds the 2,527,862 USDT sent to `TDDDHi…rCr9Ps`, a look-alike of
`TDDD34…rCr9Ps`, an address the wallet had paid 8.4M USDT in all. From the
attacker's side it finds the same payment and two more victims of $2.4M and
$2.0M, each lured by a look-alike created three to twelve minutes earlier, and
for all three it names the address that was imitated.

Look-alikes come in three strengths. Matching several characters at both ends is
reported on sight. So is one that copies only the ending, as long as the shared
ending is long enough to be no accident (6 characters on Tron and Solana, 7 on
bech32 Bitcoin, 8 on hex) — one of the three victims above was caught that way,
by `…E1doqb`. Cheap look-alikes that match one or two characters at each end
happen by chance, so they are reported only when they arrived as bait after the
real address was in use.

### Off-ramp detection

Laundered funds reaching an exchange land on a per-user *deposit address* —
there are millions, so none appear in any label list. `offramp` spots them by
behaviour: an address forwarding most of its outgoing value to a labelled
exchange is almost certainly a deposit address, i.e. the cash-out point where
that exchange holds the depositor's KYC. `trace` applies the same heuristic
automatically, turning an anonymous intermediary into "→ Binance deposit (KYC
point)". It works on every supported chain; on Tron and Solana, where deposits
are usually swept as stablecoins, it checks USDT and USDC as well as the native
coin.

### First-funder (deanonymization)

`funder` follows a wallet's funding link backward: whoever sent its first gas,
then whoever funded that funder. A fresh laundering wallet must be bootstrapped
from somewhere, and the chain frequently terminates at an exchange withdrawal —
an identification point. A core primitive for tying "unrelated" wallets to one
controller. On EVM chains, Tron and TON the history is read from its start, so
the first funding of a years-old, busy wallet is found too; Bitcoin and Solana
explorers list newest first, so there it is the earliest of the latest 200
transfers. On EVM chains a first funding sent by a contract (a mixer or bridge
withdrawal, an internal transaction) counts and is flagged.

![funder on the Ronin exploiter, and verify on a Dogecoin wallet](https://raw.githubusercontent.com/bobslayerX/crypttrace/main/assets/cli-funder-verify.png)

*Above: the Ronin exploiter's first gas came from a Binance reserve wallet. Below:
`verify` re-derives a Dogecoin wallet's totals and matches them with the chain.*

### Victim lists and timing analysis

Two things a graph shows but can't hand you as evidence.

`victims` walks the money backwards from a consolidation wallet and lists every
address that fed it — amounts, transaction counts, first/last seen, explorer
links — and writes it to **CSV**. After a mass drain that list *is* the set of
victims, in the form an exchange's compliance team or a police report can
actually use.

`timeline` answers *when*. It buckets activity into a histogram and finds the
tightest window containing most of the transfers. This separates a theft from
ordinary wallet use: hundreds of transfers inside minutes is an automated tool
spending keys it already holds, whereas a real owner's activity is spread over
months. The tool says so in plain language rather than leaving you to eyeball it.

```
crypttrace victims  bc1qADDRESS --chain btc --depth 2 -o victims.csv
crypttrace timeline bc1qADDRESS --chain btc --buckets 24
```

![The victim list for one branch of the Coldcard sweep in the web UI](https://raw.githubusercontent.com/bobslayerX/crypttrace/main/assets/web-victims.jpg)

A worked example — 1,169 swept addresses, 1,082.58 BTC, with the commands to
reproduce it — is in [`cases/coldcard-2026`](cases/coldcard-2026). A TON one — 200
wallets emptied after a seed leak, followed to a KuCoin deposit memo — is in
[`cases/fragment-api-ton-2026`](cases/fragment-api-ton-2026).

**Dust is filtered by default.** Addresses that become publicly known get spammed
with tiny transfers, which otherwise bury the transactions that matter and can
flip the timing verdict entirely. Each chain has a dust threshold; override with
`--min-value`, or keep everything with `--include-dust`. Bitcoin history is
paged rather than read one page deep, so an old sweep isn't hidden behind recent
spam.

**On TON, only payments count.** A drainer's collector also receives notes
people send the attacker, dust from look-alike addresses, and gas refunds and
notices from jetton wallets and NFT items. None of those senders are victims,
and `victims` leaves them out. It also counts the NFTs (Telegram usernames,
numbers, domains) each wallet lost — a victim who lost only NFTs is listed too,
with an `nfts` column in the CSV. Failed (aborted) NFT transfers are not counted.

### Bitcoin clustering (common-input-ownership)

Bitcoin's UTXO model (Litecoin's and Dogecoin's too) enables the strongest clustering heuristic in blockchain
forensics: if several addresses sign the inputs of one transaction, one party
almost certainly controls all of them. `cluster` surfaces those co-signers,
turning a single address into a set of wallets belonging to the same owner. A
strong lead, not proof.

### EVM clustering (gas funding)

```bash
crypttrace cluster 0xADDRESS            # Ethereum; --chain bsc / polygon / … for others
```

A new EVM wallet can't send anything until someone gives it coin for gas, so its
first funder is whoever set it up. `cluster` lists the wallets that share this
one's first funder (*siblings*) and the wallets this one funded first
(*children*). Siblings funded the same day with similar amounts — what a script
spinning up wallets looks like — make a strong link. A first funding from an
exchange, mixer, bridge or any contract (an internal transaction) links
nothing: those fund countless unrelated wallets, and the tool says so instead
of listing strangers.

On the Ronin bridge exploiter this finds the 18 laundering wallets it set up
with 1,000–3,300 ETH each in April 2022; from any one of them, its 17 siblings.

### Cross-chain tracing (bridges)

When funds cross a bridge the trail ends at the bridge contract and reappears on
another chain, with no free deterministic link between the two. `crosschain`
uses a behavioural heuristic that catches many real cases: launderers frequently
bridge to the *same address* they control on the destination chain, so after a
transfer into a known bridge the tool searches every other supported chain for
an inbound transfer to that address of a similar amount (bridges take a fee)
within a time window. Matches are reported with amount and delay — a strong
**lead, not proof**. Recognised bridges: Wormhole, the canonical Optimism /
Arbitrum / Base bridges, Across, Synapse and Celer cBridge (extend the
`"bridge"` entries in `labels/known.json`).

### Assets & USD values

The tracer follows the chain's native coin by default. `--asset` switches to a
token — most thefts and scams move stablecoins, so this is usually what you
want:

```bash
crypttrace trace 0xADDRESS --asset usdt                   # USDT on Ethereum
crypttrace trace TADDRESS  --chain tron --asset usdt      # USDT-TRC20 on Tron
crypttrace trace UQADDRESS --chain ton  --asset usdt      # USDT on TON
crypttrace tokens TADDRESS --chain tron
```

Token contracts differ per chain, so the registry is chain-aware: `usdt` on Tron
resolves to `TR7NHqje…jLj6t`, on Ethereum to `0xdac17f95…31ec7`. Known symbols
are `usdt`, `usdc`, `dai`, `weth`, `wbtc` on EVM, `usdt`, `usdc` on
Tron/Solana and `usdt` on TON; you can also pass any contract address directly.

Matching is by **exact contract**, which matters: attackers routinely airdrop
fake tokens named "USDT" to poison wallets, and those are ignored rather than
traced. Native coins and tokens are also kept strictly separate — summing TRX
with USDT would be meaningless.

Amounts carry approximate USD values (stablecoins pinned to $1, others priced
via CoinGecko). If pricing is unavailable, USD shows as `—` rather than a guess.
Only the real stablecoin contract gets the $1 — a token anyone minted and called
"USDT" is worth nothing.

`tokens` hides spam and counterfeit tokens and leaves them out of the total: a
"USDT" or "TON" that is not the real contract, a name that is a phishing link
("GRAM AT GRAMEVENT.ORG", "USDT - usdtunloсk.соm" with Cyrillic letters in the
domain), and on TON anything the indexer flags as a scam. `--all` lists them
with the reason.

### Labels

Ships a curated seed set (major exchanges, Tornado Cash, bridges, notable
hacks). `update-labels` pulls public lists and merges them into the local DB
in `~/.crypttrace/`:

- **ScamSniffer's phishing blacklist** — about 2,500 EVM addresses of
  phishing sites and wallet drainers, kept by a security team whose lists
  wallets such as Rabby and Phantom use. Updated daily, published with a
  7-day delay. Labelled `scam`.
- **The OFAC SDN list** — sanctioned addresses. Labelled `sanctioned`; it wins
  where both lists name an address.

Each download replaces that list's previous copy, so an address taken off a
list loses its label too. The lists are fetched on your machine rather than
shipped with crypttrace (ScamSniffer's is GPL-licensed, and both change
daily); run `update-labels` now and then. The curated seed wins on conflicts,
so richer names survive. Add sources in `labels/labels.py` → `SOURCES`.

With the phishing list in place, `check` also names any payment the wallet
made to a listed address. A fake site or a signed token approval takes money
in a single transfer, so there is no burst for the drain check to find.

On Bitcoin, Tron and Solana the labels cover the reserve wallets of Binance,
OKX and HTX — each taken from the address list the exchange publishes itself
for proof-of-reserves; on TON and the EVM chains (Ethereum, BNB Chain,
Arbitrum, Polygon, Base, Optimism), Binance's reserve wallets. Bybit's (274)
and MEXC's reserve wallets are covered on every one of these chains, from the
"verified wallets" table of their monthly Hacken proof-of-reserves audits.
That is what lets `offramp` flag deposit addresses on those chains. Funds sent to an exchange not on that
list still show as `unknown`. Every label records where it came from — see
`crypttrace labels audit`.

**TON: names from tonapi.** On TON, addresses the curated set does not know are
looked up on tonapi, which names exchange hot wallets ("Bybit 7", "Kucoin 1"),
DEX contracts (STON.fi, DeDust) and services (Fragment), and flags scam
accounts. These become labels of kind `explorer-tag`, cached for a week. A
`.ton` name an owner chose for himself — "crypto-exch-io.ton", or an impostor's
"kucoin-1.ton" — is not taken as a label. A trace stops at a DEX: the funds
come back to the sender in another token.

**Tron: tags from Tronscan.** With a free Tronscan API key (`TRONSCAN_API_KEY`,
created in a Tronscan account), Tron addresses the curated set does not know
get Tronscan's tags: exchange wallets ("Binance-Cold 1", "Okex 1") become
exchange labels and a red tag (scam, phishing) makes the address a scam — both
as `explorer-tag` labels naming Tronscan as the source, cached for a week.
Without a key nothing is fetched.

**Exchange deposits with a memo.** A TON exchange takes all customers' deposits
into one hot wallet and tells them apart by the transfer comment, the *memo*.
The memo is the lead: it names one account at the exchange, which holds that
customer's KYC. `trace`, `profile`, the web UI and the HTML report show every
deposit an address made to an exchange with its memo:

```
├── ──1280.0000 TON (1 tx)──▶ 🟢 UQCA1BI4QR…la6Yug  [KuCoin hot wallet (memo required)]
│   └── ↳ deposit memo 2093842166 — names one account at KuCoin, which holds its KYC
```

In the fragment-api case this found the attacker's KuCoin account directly, and
the account of the exchange service he cashed out through (its relay deposits
under one memo every time).

**Deposit addresses, labelled outright.** OKX signs every address that holds
customer funds — over 300,000, nearly all of them per-customer deposit addresses
— and publishes the list with its proof of reserves. `crypttrace update-labels
--okx` downloads the latest one into `~/.crypttrace/` (about 18 MB once
imported). With it, funds landing on an OKX deposit address are identified the
moment they arrive, before OKX sweeps them onward — which is when a freeze
request still has something to freeze. Without it, `offramp` only recognises a
deposit address after it has forwarded the money. Rows without OKX's signature
are ignored, and every address is checked before it is stored.

### Reports

`report` runs the full analysis and writes a **case file** to
`~/crypttrace-reports/` (override with `--out`); `investigate` saves the same
file with the victim's next steps in it. The case file is one HTML page, made
for whoever receives it — an exchange's compliance team, the police, a lawyer:

- the conclusion in plain words, and what to do now: stablecoins still at the
  address and who can freeze them, the exchanges the money reached, address
  poisoning;
- the fund-flow graph, each address linking to a block explorer;
- every transfer along the trace with its transaction hashes — the first thing
  an exchange asks for;
- where each label comes from, how the tool checked its own arithmetic, and
  what the method cannot tell you.

It has no scripts and loads nothing from the internet, so it opens in any
browser or mail client, prints (or saves as PDF) cleanly, and opening it tells
no one. The raw data is embedded for analysts and written next to it as JSON,
with its SHA-256 printed on the page; a Markdown version is written too.

### Self-verification

A forensics tool that quietly miscounts is worse than no tool: the output looks
authoritative and ends up in reports. `verify` re-derives the totals from what
the tool parsed and compares them against the figures the chain index reports
independently.

```
crypttrace verify bc1qADDRESS --chain btc
```

It reports one of:

| Status | Meaning |
|---|---|
| **verified** | Gross totals match the chain independently. |
| **consistent** | Balance reconciles, but this chain publishes no independent gross totals, so attribution is only partly checked. |
| **partial** | Only part of the address's history was read — totals are a floor, not the whole picture. |
| **mismatch** | Computed totals disagree with the chain. Don't rely on the output until it's explained. |

`victims` runs this automatically, because that list is the output most likely
to be quoted as evidence; the web UI shows the same status as a badge.

This exists because the tool *did* once miscount — attributing a whole
multi-input Bitcoin transaction to its first input address, crediting one
wallet with 89 BTC it never handled. That was caught by hand against a block
explorer; the check now catches it automatically.

### Caching & rate limits

Every API response is cached in SQLite under `~/.crypttrace/`, so re-running a
trace — or revisiting an address within one trace — costs no requests. Non-EVM
fetchers additionally throttle per host and retry with exponential backoff on
HTTP 429, so free endpoints degrade gracefully instead of erroring out.

---

## Honest limitations

Read this before relying on the tool — and before promising anything to a
victim.

- **Pseudonymity.** You see that funds landed on `0xABC`, not who owns it. The
  tool brings a trail to a *point of identification* (usually an exchange with
  KYC). The name comes from a legal request to that exchange, not from the chain.
- **Mixers break the trail.** Tornado Cash and privacy pools sever the on-chain
  link. Anything past them is heuristic and not guaranteed.
- **Heuristics are leads, not proof.** Off-ramp detection, cross-chain matching
  and Bitcoin clustering are strong signals that can coincide by chance. Verify
  before acting on them.
- **Labels are only as good as the database.** Unlabelled ≠ innocent.
- **Recovery depends on others.** crypttrace can tell you *when* and *where* to
  act; freezing funds depends on exchanges and law enforcement responding.

## Layout

```
src/crypttrace/
  cli.py           # Typer CLI — every command
  chains.py        # unified multi-chain adapter (one transfer shape for all)
  config.py        # chains, keys, paths
  fetchers/
    etherscan.py   # EVM (Etherscan v2) + SQLite cache
    bitcoin.py     # Bitcoin UTXO (mempool.space) + clustering
    tron.py        # Tron / TRC20 (TronGrid) + base58 conversion
    solana.py      # Solana JSON-RPC
    ton.py         # TON + jettons (toncenter v3)
    http.py        # shared cache, throttling, 429 backoff
  labels/
    known.json     # curated label DB, one source per claim
    partial.json   # addresses known only in truncated form
    labels.py      # lookup, risk scoring, source imports
    audit.py       # checksum + provenance audit of the label DB
  addresses.py     # per-chain address validation (checksums)
  store.py         # local SQLite store of every transfer read
  trace.py         # fund-flow tree + graph builder
  investigate.py   # one-command victim workflow
  analysis.py      # victim lists, timeline, burst detection
  assess.py        # reasoned assessment with evidence and confidence
  verify.py        # reconcile computed totals against the chain
  funder.py        # first-funder heuristic
  offramp.py       # exchange-deposit detection
  bridges.py       # cross-chain matching
  watch.py         # watchlist + alerts
  case.py          # investigations as files: addresses, roles, notes, snapshots
  report.py        # Markdown + JSON reports
  pdf.py           # PDF page setup and font discovery (evidence packs)
  export.py        # traced graph as GEXF (Gephi), GraphML (yEd) and edge-list CSV (Maltego)
  prices.py        # USD valuation
  render.py        # rich terminal rendering
  webapp.py        # Flask backend for the web UI
  web/index.html   # single-page frontend (interactive graph)
selftest.py        # offline end-to-end checks, run by CI
tools/refresh_por.py  # maintainer: refresh exchange reserve-wallet labels
cases/             # worked investigations with their data
```

## Roadmap

- More exchanges on Bitcoin, Tron, Solana (now: Binance, OKX, HTX, Bybit, MEXC),
  TON and the EVM chains (now: Binance, HTX, Bybit, MEXC)
- More label sources: Chainabuse (needs an API key), more exchange
  deposit-address sets (OKX's is in). CryptoScamDB is gone (its API has been
  down since 2023); ScamSniffer's list took its place.

## Contributing

Label data is the highest-leverage contribution: exchange wallets, known scam
and drainer addresses, bridges. Add them to `labels/known.json` with a `chain`,
a `source` a reader can check and a `source_kind` (`self-published`,
`official-list`, `explorer-tag`, `research`, `community`), then run
`crypttrace labels audit` and `python selftest.py` before opening a PR.
Accuracy matters more than volume — a wrong label is worse than no label.

Exchanges republish their reserve-wallet lists (Binance continuously, HTX and
MEXC monthly). `python tools/refresh_por.py binance htx` shows what changed
since the labels were taken; `--write` adds the newly listed wallets and marks
the ones no longer listed as possibly retired (their labels stay: old funds
still lead there). For MEXC, download the latest Hacken audit PDF from
mexc.com/proof-of-reserve/audit-report and pass it with `--mexc FILE`; for
Bybit, the one from bybit.com/en/app/user/audit-report with `--bybit FILE`.

## Licence

MIT — see [LICENSE](LICENSE).

*Use responsibly. This is an investigative aid, not evidence of wrongdoing, and
not a substitute for law enforcement.*
