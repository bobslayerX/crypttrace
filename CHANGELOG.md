# Changelog

## 0.39.0

### Added
- Keep API keys in a `.env` file. Copy `.env.example` to `.env` and fill in
  `TRONSCAN_API_KEY`, `ETHERSCAN_API_KEY` or any other key. crypttrace reads
  `.env` from the current folder and from `~/.crypttrace/.env`. A variable
  already set in your shell wins. Set `CRYPTTRACE_DOTENV=0` to skip `.env` files.

## 0.38.0

### Added
- Look up a transaction hash with `crypttrace tx` or the **Transaction lookup**
  tab. See native ETH and registered ERC-20 transfers on Ethereum and
  solidified USDT transfers on Tron, with exact amounts and explorer links.
  Open the flow graph from a recipient to follow the same asset after the
  transaction timestamp.

## 0.37.0

### Added
- Create a case from the **Common recipients** tab in the local web app. Choose
  a network, name the case and paste two or more wallet addresses. The app
  validates the list before saving, counts duplicate wallets once and
  immediately searches for shared recipients. Reopen the saved case in the
  browser or with `crypttrace case show NAME`.

## 0.36.0

### Added
- Find direct recipients shared by two or more wallets in a case with
  `crypttrace case common-recipients NAME --chain eth` or the **Common recipients**
  tab in the local web app. Each match includes the sending wallets, amounts,
  assets, UTC times, transaction links and any known recipient label.
  The search compares up to 200 recent native and 200 recent token transfers
  per wallet on the selected network and reports provider errors alongside results.

## 0.35.1

### Added
- **GEXF export for Gephi** (`trace --export case.gexf`, and the web UI's
  **Gephi** button): Gephi's own format, where the layout, colours, sizes and
  edge thickness go in its `viz:` elements, which Gephi always applies. It is
  the format to use with Gephi; GraphML stays for yEd and Cytoscape. In
  Gephi's import dialog untick Auto-scale (More options), which stretches the
  positions but not the node sizes; the CLI and README say so.

### Fixed
- **GraphML opened in Gephi as a random scatter of black dots.** The file had
  the data but no picture, so Gephi placed every node at random, all grey,
  with nothing to tell what flows where. Each node now carries a position (the
  web UI's layout: one column per hop from the investigated address, money
  flowing left to right, each column ordered to keep crossings down), the web
  UI's colour for its kind and a size (root largest, exchanges and sanctioned
  addresses next). Each edge carries a weight by its value's order of
  magnitude. Gephi reads all of these on import. Traced backwards, the columns
  are mirrored so arrows still point the way the money went.

## 0.35.0

### Added
- **Evidence packs as PDF.** `crypttrace evidence` now saves a printable A4 PDF
  next to the HTML, Markdown and JSON, in English and in Russian. It has the
  same sections as the HTML: the victim fields to fill in, the summary, the
  transfers with clickable transaction links, the path to the exchange deposit
  and its memo, the requests to the exchange and the police (with the
  exchange's law-enforcement portal), how it was established, and a
  signature line. The web UI's **Was I drained?** tab downloads the PDF too
  (`/api/evidence-pack?…&format=pdf`).
- New optional extra `pdf` (fpdf2, pure Python), included in `web`. The PDF
  uses a system font with Cyrillic (Arial / Segoe UI, DejaVu / Liberation /
  Noto Sans), or `CRYPTTRACE_PDF_FONT`. Without fpdf2 or a font the pack is
  saved as before and the CLI says why there is no PDF.

## 0.34.0

### Added
- **A link to an investigation.** The web UI opens one from its address:
  `/?address=…&chain=…&direction=…&depth=…&asset=…&tab=check`. Every
  investigation rewrites the page's address to that link, so it can be
  bookmarked or sent.
- **New screenshots in the README**, taken from the running web UI and CLI:
  - the Ronin exploiter, with the OFAC-sourced label, the stablecoin freezes
    and a first funding from Binance;
  - a phishing payment caught by the drain check;
  - a Binance reserve wallet on Dogecoin;
  - `funder` and `verify` in the terminal.

### Fixed
- **Litecoin and Dogecoin in the web UI.** The page lower-cased their
  addresses before the side panel looked them up ("not a DOGE address") and
  linked them to an Etherscan-style explorer. They now keep their case, link
  to litecoinspace.org and Blockchair, and get their own placeholder.
- **The Ronin bridge exploiter's label now cites its source:** the OFAC SDN
  listing under Lazarus Group, which the downloaded SDN extract confirms. It
  carried no source before, so every view of it warned "inherited, not
  evidenced".

## 0.33.0

### Added
- **Cases: an investigation kept as a file.** `crypttrace case
  new|add|remove|note|show|refresh|list`. A case holds addresses on any chain,
  each with a role (victim, suspect, intermediary, exchange, mixer, bridge,
  other) and a note, plus a timestamped log. `refresh` reads every address
  again: native balance, and the latest transfer with tokens included. It
  compares them with the last refresh and says which addresses moved. An
  address that cannot be read keeps its last good snapshot.

  A case is one JSON file in `~/.crypttrace/cases/`, written atomically. Every
  command also takes a path, so a case can be handed to a colleague as a
  file. Addresses are validated for their chain, and adding one again updates
  it.

## 0.32.0

### Added
- **Graph export for link-analysis tools.** `trace --export FILE` saves the
  traced graph next to the tree:
  - `.graphml` opens in Gephi, yEd or Cytoscape. Nodes keep their label,
    kind, hop and explorer link; edges keep amount, USD value, transfer
    count and exchange memo, ready to colour and size a layout.
  - `.csv` is an edge list with both ends labelled, for Maltego's "Import
    Graph from Table", Neo4j or a spreadsheet.

  The web UI has the same two downloads (GraphML, CSV) next to "Case file",
  for the graph on screen.

## 0.31.0

### Added
- **Litecoin (`--chain ltc`) and Dogecoin (`--chain doge`).** Litecoin reads
  litecoinspace.org, which has the same API as mempool.space. Dogecoin reads
  BlockCypher, translated into the same shape. Its free tier allows about 100
  requests an hour, so the latest 200 transactions of an address are read.
  No key is needed for either. Tracing, profiles, `verify`, `check`, `cluster`
  (common-input ownership) and the web UI work on both. Addresses are
  validated with their checksums and version bytes, so a Litecoin address is
  refused on Dogecoin or Bitcoin.
- **72 Binance reserve wallets on these chains** (27 Litecoin, 45 Dogecoin)
  from Binance's proof-of-reserves feed. `tools/refresh_por.py` now keeps
  Litecoin and Dogecoin wallets from Binance's feed and Hacken audits instead
  of skipping them. Live: a Binance Dogecoin wallet holding 2.12 billion DOGE
  verifies against the chain.

### Fixed
- **Equal outputs to one recipient in one Bitcoin transaction were counted
  once.** Each output was its own row, and identical rows (same transaction,
  recipient and amount) collapsed into one in the local store. A payout split
  into equal parts was undercounted the second time it was read. One row per
  recipient now carries the sum. Stored Bitcoin history is read again once.
- **`verify` reported MISMATCH on any UTXO wallet that received change.**
  The chain's totals count change back to the address as received and as
  spent; crypttrace leaves it out of transfers, as it should. The comparison
  now adds it back: in full to received, and in the address's share of the
  inputs to sent. On a Litecoin wallet with 992.89 LTC of change, both totals
  now match the chain to the last digit.
- `verify` printed a traceback instead of "unavailable" when the chain could
  not be read.

## 0.30.0

### Added
- **74 Binance reserve wallets listed since 17 October** (Binance's
  proof-of-reserves feed, fetched 2026-11-07 with `tools/refresh_por.py`):
  41 EVM, 17 Bitcoin, 12 Tron, 2 Solana, 2 TON. None of the earlier
  wallets left the list. Sampled live: 61,858 ETH, 403,060 SOL and
  35.9M TON on single new wallets.

### Changed
- **Python 3.10 or newer.** Python 3.9 reached end of life in October 2025
  and GitHub's current runners no longer provide it. pip keeps installing
  0.29.0 on 3.9. CI now tests 3.10 to 3.14.

## 0.29.0

### Added
- **Bybit's current reserve wallets**: 274 addresses on Bitcoin, Ethereum,
  BNB Chain, Arbitrum, Base, Optimism, Polygon, Solana, Tron and TON, from
  the "verified wallets" table of Bybit's monthly Hacken proof-of-reserves
  audit (snapshot 2026-09-23, linked from Bybit's audit-report page). Bybit
  was covered only by 12 wallets from its December 2022 list. Of those, 8 are
  still listed and now cite the 2026 audit. The other 4 keep their label,
  marked as possibly retired. tonapi independently names four of the TON
  wallets "Bybit 7"–"Bybit 10". Live balances on single wallets: 38,194 BTC,
  340,000 SOL, 10,973 ETH.
- `tools/refresh_por.py --bybit FILE`: Hacken audits are read by one parser
  for MEXC and Bybit, and an EVM address listed for several networks becomes
  one label naming them all. An exchange's older list is renewed where the
  current one still has the wallet.

### Fixed
- **A TON label written as "EQ…" was never found.** Lookups use the
  canonical non-bounceable "UQ…" spelling, so a curated key in the
  bounceable form matched nothing. Keys are now normalised when the label
  set loads, and the refresh tool writes the canonical form. No shipped
  label was affected; Bybit's audit lists both spellings.
## 0.28.0

### Added
- **ScamSniffer's phishing blacklist in `update-labels`.** About 2,500 EVM
  addresses of phishing sites and wallet drainers (github.com/scamsniffer/
  scam-database, updated daily with a 7-day delay), labelled `scam`. It is
  downloaded on the user's machine, not shipped (the list is GPL-licensed).
  OFAC's sanctions label wins where both name an address.
- **`check` names payments to a listed phishing or sanctioned address**,
  in the CLI and the web UI, with advice to revoke token approvals. A
  phishing site or a signed approval takes money in one transfer, so the
  burst-based drain check saw nothing; on a real victim's wallet it now shows
  the 0.1 WETH sent to a ScamSniffer-listed drainer.

### Fixed
- **Downloaded lists never shrank.** An address taken off a list (a false
  positive corrected) kept its label forever. Each download now replaces that
  list's previous copy. An empty or failed download keeps the old copy, and
  a list that failed this time still outranks a lower one.
- **Downloaded labels carried no source**, so `assess` called even OFAC's
  sanctions label "inherited rather than evidenced". Each now records its
  list, its download date and its kind (`official-list`, `research`).

## 0.27.0

### Added
- **`tools/refresh_por.py`** — refreshes the exchange reserve-wallet labels
  as the exchanges republish their lists: Binance (its PoR feed), HTX (the
  monthly snapshot on its GitHub) and MEXC (the monthly Hacken audit PDF,
  read with a stdlib-only PDF reader; ligatures resolved by checksum). It
  reports newly listed and no-longer-listed wallets; `--write` adds the new
  ones with the same naming and sources, and marks the others "possibly
  retired" without dropping them. Run for this release:
  - Binance: 3 Bitcoin reserve wallets listed on 2026-10-22 (3,300–5,600 BTC
    each).
  - HTX, snapshot 2026-10-01: its first EVM wallets (3; a contract that holds
    reserves is left out — it is shared, not HTX's), and one Bitcoin wallet
    no longer listed.
  - MEXC: the 2026-10-09 audit reads back the same 41 wallets imported in
    0.26.0 — a cross-check of that import by a second parser.

## 0.26.0

### Added
- **MEXC's reserve wallets**: 41 addresses on Bitcoin, Ethereum, BNB Chain,
  Arbitrum, Base, Optimism, Polygon, Solana, Tron and TON, from the "verified
  wallets" table of MEXC's Hacken proof-of-reserves audit of 2026-10-09
  (ownership proven by a test transaction from each address), linked from
  MEXC's own audit-report page. Live balances match an exchange's: 1,000 BTC,
  10,000–15,000 ETH, 24,500 SOL, 6.2M TRX on single wallets.
- **MEXC's law-enforcement portal in evidence packs**: funds traced to MEXC
  now come with `mexc.com/support/ticket/submit/law-enforcement-requests`,
  as KuCoin's did.
## 0.25.0

### Fixed
- **`assess` called the Ronin bridge exploit "address poisoning".** The
  exploiter's own withdrawal call (a 0-ETH transaction to the bridge) counted
  as bait, and the 173,600 ETH the bridge paid out inside that call as a
  victim's lured payment. Money a contract sends (an internal transaction) and
  money that arrives in a transaction the address signed itself are no longer
  lured payments: a poisoning victim signs the payment themselves.
- **Its own wallets counted as poisoning victims.** A wallet the address set up
  (gas sent, then funds sent back) looked like a stranger lured by a "small
  transfer". A payer whose first funder is the address itself is now left out.
  The documented $9.4M Tron campaign is still found, with the imitated address.
- **"Repeated amounts" counted spam.** 0.0001-ETH dust sent 49 times to a
  well-known address read as batch processing, and one sender paying the same
  sum twice counted as two. Only amounts worth moving (100 times the chain's
  dust level) from distinct senders count now.
- `timeline` no longer calls activity without a burst "ordinary wallet use";
  it says there is no sign of an automated sweep, and nothing more.

## 0.24.0

### Fixed
- **BSC, Optimism and Base looked empty on a free Etherscan key.** Etherscan's
  free plan does not serve those chains and says so in an error, but the
  error passed for "no transactions": every wallet there showed a zero
  balance and no history, and the answer was cached for an hour. Any error
  Etherscan returns is now reported — for these chains with what is needed
  (a paid plan) — and never cached; errors cached by older versions are
  ignored. `crypttrace chains` and the README say which chains need the paid
  plan.
- A network failure talking to Etherscan is reported as such instead of
  surfacing as a raw `requests` exception.
- `crosschain` silently skipped every chain it could not read, so "no
  arrival found" also covered chains it never searched. It now lists them
  under "Not searched".

## 0.23.0

### Added
- **Binance's reserve wallets on the EVM chains**: 78 addresses from Binance's
  own proof-of-reserves list, on Ethereum, BNB Chain, Arbitrum, Polygon, Base
  and Optimism (11 custodied by Ceffu); each label names the networks
  Binance lists it for. Five long-known Binance hot wallets (Binance 14–18)
  now carry that list as their source instead of none. Before, EVM labels
  for Binance stopped at those five.
- Three Bitcoin reserve wallets Binance listed since the last import.

## 0.22.0

### Fixed
- **`funder` named a recent sender as a busy wallet's first funder.** It
  read the latest 200 transfers and took the oldest of those, so on any
  wallet with a longer history the "first funding" was simply the start of
  that window — on a Binance wallet on Tron, a payment from today instead of
  the real one from 2021. On EVM chains, Tron and TON the history is now read
  from its start (Etherscan `sort=asc`, TronGrid `order_by=block_timestamp,asc`,
  toncenter `sort=asc`), unless the stored history is already complete. The
  same goes for `cluster`, whose siblings and children rest on first fundings.
  Bitcoin and Solana explorers list newest first only; there it is still the
  earliest of the latest transfers.

## 0.21.0

### Added
- **Deeper Solana history.** Signatures are read page after page and failed
  transactions are skipped before they are fetched. The latest 50 transactions
  per address on the public endpoint (was 25), paced to its real limit of
  about one call a second instead of tripping into 10-second back-offs; up to
  1,000, fetched in parallel, with your own endpoint
  (`CRYPTTRACE_SOLANA_RPC`). `CRYPTTRACE_SOLANA_MAX_TXS` overrides.

### Fixed
- **Every Solana version-1 transaction was silently dropped**: they were
  requested with `maxSupportedTransactionVersion: 0`, the node refused, and
  the error was swallowed. Stored Solana history is read again once.
- **Failed Solana transactions were counted** as transfers that never
  happened.

## 0.20.0

### Added
- **EVM clustering by gas funding** — `crypttrace cluster 0x…` (Bitcoin keeps
  common-input ownership). Siblings: wallets whose first funding came from the
  same wallet; children: wallets this one funded first. Same-day funding with
  similar amounts, or many similar fundings, is a strong link. A first funding
  from an exchange, mixer, bridge or any contract links nothing, and the
  result says so. On the Ronin bridge exploiter: 18 laundering wallets.

### Fixed
- **The internal-transaction flag was lost in the local store**, so stored EVM
  history could not tell a contract's payout from a wallet's. It is kept now;
  EVM native history stored by 0.19 is read again once.
- **Etherscan calls are paced** (at most 5 a second, the free plan's limit) and
  a rate-limit reply is retried a few times instead of indefinitely.

## 0.19.0

### Added
- **EVM internal transactions.** ETH (and BNB, POL, …) that a contract sends —
  a withdrawal from a mixer or an exchange, ETH back from a DEX swap, a
  multisig payout — is now part of the native history, so `trace`, `funder`,
  `victims`, `check` and reports follow money through contracts. A wallet
  funded by a Tornado Cash withdrawal showed no funder before; now its funder
  is "Tornado Cash: 0.1 ETH".
- **Keys from the Windows user environment.** `ETHERSCAN_API_KEY` (and
  `TRONSCAN_API_KEY`) saved with `SetEnvironmentVariable(..., "User")` work in
  an already-open terminal.

### Fixed
- **Failed EVM transactions counted as transfers.** A call that reverted moved
  nothing, but its value was booked as sent.
- **Two Tornado Cash labels were wrong**, checked against their own payouts:
  `0x12d66f…b8fc` pays out 0.1 ETH per withdrawal (was labelled 1 ETH), and
  `0xd90e2f…f31b` pays out 0.1, 1 and 10 ETH withdrawals — a router, not the
  0.1 ETH pool.

EVM native history stored by earlier versions is read again once, to pick up
the internal transactions.

## 0.18.0

### Added
- **Tron labels from Tronscan.** With a free `TRONSCAN_API_KEY`, Tron addresses
  the curated set lacks get Tronscan's tags in traces, graphs, `check` and the
  evidence pack: exchange hot and cold wallets become exchange labels, a red
  tag (scam, phishing) makes the address a scam. Labels of kind
  `explorer-tag` with Tronscan as the source, cached for a week. No key, no
  requests. On an OKX reserve wallet's counterparties this names a 5M TRX
  sender "Okex 1".

## 0.17.0

### Added
- **`crypttrace evidence` — an evidence pack for the exchange and the police.**
  From a victim's own address: the theft (when, how much, to whom, a mass
  drain or not), every transfer with its explorer link, the path to each
  exchange deposit with its memo and the hash of every hop, the requests to
  the exchange (freeze the account behind the memo, preserve KYC, login and
  withdrawal records) and to the police (with the exchange's law-enforcement
  portal where known), and how it was established. English for exchanges,
  Russian for police reports (`--lang`). HTML for printing to PDF, Markdown,
  JSON; download buttons on the web UI's **Was I drained?** tab
  (`/api/evidence-pack`). The victim's details are left blank, never filled in.

## 0.16.0

### Added
- **`crypttrace check` — was this wallet drained?** For a victim's own address:
  finds the burst of signed transfers that emptied the wallet, whether the
  receiver swept many other wallets in the same hour (a mass drain from leaked
  keys), whether money that arrived later was taken too (the key is still in
  use), where the money went next (exchange deposits with their memo), and
  what to do now — including what is still on the wallet worth moving (on
  TON, real jetton balances and NFTs from collections tonapi trusts). Also a
  **Was I drained?** tab in the web UI and `/api/check`. On a fragment-api
  victim: drained, 175 other wallets within the hour, KuCoin memo 2093842166.

## 0.15.0

### Added
- **`victims` on TON lists victims only.** Notes sent to the address (a small
  transfer with a comment), gas refunds and arrival notices from jetton
  wallets and NFT items, and bounces are marked on TON rows and no longer
  count as sources — nor as counterparties in a trace or as a first funder.
  On the fragment-api collector this gives the 200 victims and 10,080.38 TON
  that took a separate script before.
- **NFTs taken, per victim (TON).** `victims` counts the NFTs each sender lost
  (Telegram usernames, numbers, domains), lists NFT-only victims, and adds an
  `nfts` column to the CSV and the web table data. Aborted NFT transfers are
  not counted.

### Fixed
- **TON balances reported MISMATCH over gas.** The net-vs-balance check
  allowed 0.01 TON in total; it now allows each outgoing transaction its fee.
- **Case fragment-api: 15 NFTs, not 19.** Four NFT transfers to the collector
  failed and the owners kept those NFTs; `build_victims.py` counted them.

## 0.14.0

### Added
- **Exchange deposits with a memo.** On TON, an exchange hot wallet tells its
  customers apart by the transfer comment, so a deposit's memo names one
  account at the exchange — the KYC lead. Transfer comments are now read (TON
  and jettons) and stored, and `trace`, `profile`, the web UI (sidebar card,
  graph edges) and the HTML/Markdown report show each deposit to an exchange
  with its memo. On the fragment-api case: the attacker's KuCoin memo
  2093842166, and memo 1922967762 for the exchange service he used.
- **TON labels from tonapi.** Exchange hot wallets (Bybit, KuCoin, …), DEX
  contracts (STON.fi, DeDust), services (Fragment) and scam flags, as
  `explorer-tag` labels cached for a week (`TONAPI_KEY` optional). Self-chosen
  `.ton` names are not trusted. New label types `dex` and `service`; a trace
  stops at a DEX.

### Fixed
- **A customer's deposit with a memo was called a deposit address.** The
  off-ramp check counted a wallet paying into its own exchange account as an
  exchange deposit address; such deposits are now reported by their memo.

## 0.13.0

### Added
- **`tokens` hides spam and counterfeit tokens.** A token that calls itself
  USDT, USDC or the chain's own coin but is not the registered contract, a
  name that is a link or a Telegram handle ("GRAM AT GRAMEVENT.ORG",
  "@BTC25"), a bait word ("claim", "unlock", "airdrop"), and on TON anything
  toncenter flags as a scam. Look-alike Cyrillic and Greek letters are undone
  first, so "usdtunloсk.соm" is caught. Hidden tokens never count towards the
  total; `--all` lists them with the reason. On the fragment-api attacker's
  wallet this hides 20 of 58 tokens.
- **TON jettons show their own names** instead of "JETTON".

### Fixed
- **A fake "USDT" was priced at $1.** Stablecoins were priced by symbol alone,
  so a counterfeit could put a made-up million dollars into `tokens` or a
  trace of that contract. On chains with a token registry only the real
  contract gets $1 now.

## 0.12.1

### Fixed
- **TON transfers were counted twice** once a history had been read from both
  ends. The sender and the receiver each have their own transaction for one
  transfer, with different hashes, so the local store kept both; `victims` on
  a drainer's collector doubled the wallets that had also been looked up
  (13,470 TON reported for 9,759 taken). Transfers are now keyed by the message
  hash, which both sides share, and TON data stored by 0.12.0 is dropped once
  and read again.

### Added
- **Case: fragment-api seed leak on TON** (`cases/fragment-api-ton-2026`): 200
  wallets, 10,080 TON and 29,494 USDT, traced to three exchange deposits and a
  direct KuCoin deposit with its memo.

## 0.12.0

### Added
- **TON.** `--chain ton` everywhere — `profile`, `trace`, `funder`,
  `poisoning`, `watch`, `report` and the web UI — for TON and jettons, with
  USDT known as `--asset usdt`. Data comes from toncenter's v3 indexer with no
  key (about one request per second; `TONCENTER_API_KEY` raises it). Addresses
  are accepted as `UQ…`, `EQ…` or raw `0:…`, checked against their CRC, and
  shown in the `UQ…` form wallets use; jetton transfers are reported between
  owner wallets. Labels include Binance's published TON reserve wallets. On
  live data the poisoning check finds a look-alike of Binance's hot wallet
  planted with 15 dust transfers.

### Fixed
- **`watch` and `--fresh` could read hour-old data.** Fresh reads skipped the
  transfer store but not the HTTP response cache, so a check within the hour
  saw nothing new. They now go to the network.
- **`funder` found nothing on Bitcoin, Tron and Solana.** It lower-cased
  addresses, which breaks case-sensitive ones; it also took dust for funding
  and labelled amounts ETH on every chain.
- **An exchange's own wallets were flagged** as a deposit address (off-ramp)
  and as a poisoner "luring" payments when they moved funds between each other.

## 0.11.0

### Fixed
- **Solana token transfers named token accounts instead of wallets.** An SPL
  transfer's source and destination are token accounts; they were stored as the
  sender and recipient, so a wallet never appeared in its own USDC/USDT history
  and token traces from a Solana wallet came back empty (0 of 20 transfers on a
  live Binance wallet; now 20 of 20). The wallets behind the accounts are read
  from the transaction's token balances.
- **Solana tokens are told apart by mint.** USDC, USDT and other SPL tokens were
  all "SPL"; each transfer now carries its mint, so `--asset usdc` traces USDC
  only, and USDC/USDT show by name.
- **Plain SPL `transfer` amounts** were stored in base units (25 USDC as
  25,000,000); they are now scaled by the mint's decimals, and skipped rather
  than guessed when the decimals are unknown.

## 0.10.0

### Added
- **Tron history beyond 200 transfers.** TronGrid was read one page deep, so a
  busy wallet's history stopped a few days back (and far fewer TRX transfers
  showed, since that endpoint mixes in every transaction type). It is now read
  page by page up to the limit asked for — 1,000 by default — for traces,
  poisoning checks, assessments and reports alike.
- **Look-alikes that copy only the ending.** A shared ending carrying 32 bits
  (6 base58, 7 bech32 or 8 hex characters) now counts as a strong look-alike
  even when the start differs. In the documented Tron campaign this names the
  imitated address for the third victim, who lost 2.43M USDT to `…E1doqb`.

## 0.9.0

### Added
- **`watch` on every chain, stablecoins included.** It used to read Etherscan
  only, and only the native coin — so it could not watch Tron at all, and missed
  USDT theft even on Ethereum. It now watches Bitcoin, Tron, Solana and the EVM
  chains, native coin plus USDT/USDC, reading fresh data on every check. A
  transfer into an exchange wallet or a detected deposit address raises HIGH.
- Counterfeit "USDT" and zero/dust transfers no longer alert; they are summed up
  per address as likely address poisoning. Telegram alerts carry the chain,
  asset and a transaction link.

### Fixed
- `watch add` lower-cased addresses, which broke Tron, Bitcoin and Solana ones;
  it now keeps their case and refuses an address that fails its checksum.
- A transfer in the same second as the last one seen was missed.

## 0.8.0

### Added
- **Web UI: Poisoning tab** — look-alike addresses planted in the wallet's
  history, money sent to one, and payments this address received right after
  luring the payer, with the imitated address.
- **Web UI: Case file button** — downloads the same one-page HTML case file as
  `crypttrace report`, built in memory (new `/api/report`, `/api/poisoning`).

## 0.7.0

### Added
- **HTML case file.** `report` and `investigate` now save one self-contained
  HTML page to send to an exchange or attach to a police report: the conclusion,
  what to do now (freeze, exchange, address poisoning), the fund-flow graph,
  every transfer along the trace with its transaction hashes, where each label
  comes from, and the method's limits. No scripts or external resources, so it
  opens anywhere and prints to PDF; the raw JSON is embedded and its SHA-256
  printed. Markdown and JSON are still written next to it.

### Fixed
- `report` failed with "unsupported chain" on Bitcoin, Tron and Solana, and so
  `investigate` could not save a case file there — including for the Tron USDT
  victims it is meant for. Reports now read through the shared chain layer.
- Tron approvals already stored by versions before 0.5.0 (as ~10^59-token
  transfers) are no longer served from the local store.
- `investigate`'s case file now uses the depth you asked for, not always 3.
- Freeze wording: an empty blacklisted address is described as blacklisted, not
  "0.00 frozen", and dust left at an address no longer triggers a freeze request.

## 0.6.0

### Added
- **Stablecoin freezes** — `crypttrace freeze ADDRESS`: how much USDT/USDC is at
  an address, whether Tether or Circle has already frozen it, and if not, what
  each issuer needs to freeze it. Read from the issuers' own contracts on
  Ethereum, Tron and Solana, with no API key. `investigate` makes it the first
  step when stablecoins are still movable, the web UI shows it in the side
  panel, and a freeze counts as a signal in the assessment.

## 0.5.0

### Added
- **Address poisoning** — `crypttrace poisoning ADDRESS`. On a wallet: look-alike
  addresses planted in its history and any money sent to one. On the address the
  money went to: payments made right after it lured the payer, and the address it
  imitates. Also part of `assess`, `investigate` and the web UI's assessment.
  Checked against a documented $9.4M Tron campaign, where it finds the victims
  and the imitated addresses.

### Fixed
- **Tron:** token history read `Approval` events as transfers, so an unlimited
  USDT approval showed up as a transfer of about 10^59 USDT and wrecked totals,
  traces and assessments for any address that had ever approved a contract.
- **Solana:** after a token query, SOL history served from the local store
  included SPL token rows, adding token amounts to SOL balances and flows. Stores
  already affected are read correctly too. Solana token history is now cached
  instead of re-fetched every time.

## 0.4.0

### Added
- `crypttrace update-labels --okx` downloads OKX's proof-of-reserves address
  list — over 300,000 addresses OKX signed, nearly all of them customer deposit
  addresses — and labels them directly. A deposit is recognised as soon as funds
  arrive, not only after OKX sweeps it. The set lives in SQLite under
  `~/.crypttrace/` (about 18 MB), is looked up per address, and never overrides
  a curated label. `--okx-file` imports a copy you downloaded yourself.
  `offramp` treats these as deposits, not exchange wallets, so a wallet that
  merely paid *into* one is not mistaken for a deposit address itself.
- `labels audit` lists downloaded sets; `labels why` explains their labels.

## 0.3.0

### Added
- **Exchange labels on Bitcoin, Tron and Solana beyond Binance:** 133 reserve
  wallets of OKX, HTX and Bybit, each from the address list the exchange
  publishes itself. OKX's are its largest wallets (each holding at least 0.5% of
  a coin's reserve on that chain) out of a signed list of ~310k addresses.
- `offramp` on Tron and Solana also checks USDT and USDC, which is how deposits
  there are usually swept; `trace` checks the asset being traced.

### Fixed
- `crypttrace trace` stopped with "unsupported chain" on Bitcoin, Tron and
  Solana as soon as it reached an unlabelled wallet: the off-ramp check read
  Etherscan directly. It now goes through the shared chain layer, so `offramp`,
  `investigate` and the web UI work on every chain.
- `investigate` told victims to contact "Binance reserve wallet" instead of
  "Binance".

## 0.2.0 — first release on PyPI

Everything built since the project started in July 2026, now installable with
`pipx install "crypttrace[web]"`.

### Added
- **Chains:** Ethereum and the EVM chains (BSC, Polygon, Arbitrum, Optimism,
  Base) through Etherscan v2; Bitcoin, Tron and Solana with no API key needed.
- **Tracing:** `trace` forward or backward (`--direction in`), for native coins
  or tokens (`--asset usdt`), stopping at identifiable entities.
- **`investigate`:** one command for victims — follows the money, saves a case
  file and explains what to do next in plain language.
- **Web UI** (`crypttrace serve`): interactive fund-flow graph, timeline,
  victim list with CSV download, assessment tab.
- **Analysis:** `funder` (first-funder chain), `offramp` (exchange deposit
  detection), `cluster` (Bitcoin common-input ownership), `crosschain` (bridge
  matching), `victims` (CSV of everyone who fed a wallet), `timeline` (burst
  detection), `assess` (reasoned conclusion with evidence and confidence).
- **Self-verification:** `verify` reconciles computed totals against the chain;
  `victims` runs it automatically.
- **Labels:** curated seed set with a recorded source per claim,
  `labels audit` / `labels why`, OFAC SDN import via `update-labels`, and
  Binance reserve wallets on Bitcoin, Tron and Solana from Binance's own
  proof-of-reserves list.
- **`watch`:** alerts when watched funds move, loudly when they head for an
  exchange; optional Telegram.
- **Local store:** every response cached in SQLite; `--offline` works from it.
- Case study: [`cases/coldcard-2026`](cases/coldcard-2026) — the victim list for
  the July 2026 Coldcard sweep.

### Fixed
- Timeline and assessment under-reported bursts: the count was 80% of all
  transfers rather than the transfers actually inside the window, so 78 swept
  in one batch read as "All 63 transfers share one timestamp".
- The CLI crashed on Windows when output was redirected or run from Task
  Scheduler (`UnicodeEncodeError` on the ANSI code page).
- Solana labels whose address starts with `1`, `3` or `T` were silently dropped
  when the label database loaded.
- Web UI: every value from the backend is now HTML-escaped (token symbols come
  from the chain and can be anything), and addresses are URL-encoded in API
  requests.
