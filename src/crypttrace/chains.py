"""Unified multi-chain adapter.

Every supported network — EVM (Etherscan v2), Bitcoin (UTXO, mempool.space),
Tron (TronGrid) and Solana (JSON-RPC) — is normalized to the same transfer row:

    {"from", "to", "value", "timestamp", "hash", "symbol", "contract"?}

so the tracing engine, profiles and the web graph work identically everywhere.

Native coins and tokens are kept strictly separate: summing 5 TRX with 250 USDT
would be meaningless, so a caller always asks for one asset at a time.
"""
from typing import List, Dict, Optional

from crypttrace import config
from crypttrace import addresses as _addresses
from crypttrace import spam as _spam
from crypttrace.labels import labels as _labels
from crypttrace.fetchers import etherscan, bitcoin, http as _http, tron, solana, ton

EVM_CHAINS = set(config.CHAINS)
NON_EVM = {"btc", "ltc", "doge", "tron", "sol", "ton"}
ALL_CHAINS = sorted(EVM_CHAINS | NON_EVM)

SYMBOL = {"eth": "ETH", "bsc": "BNB", "polygon": "MATIC", "arbitrum": "ETH",
          "optimism": "ETH", "base": "ETH", "btc": "BTC", "ltc": "LTC", "doge": "DOGE", "tron": "TRX", "sol": "SOL",
          "ton": "TON"}

EXPLORER = {
    "eth": "https://etherscan.io/address/{}", "bsc": "https://bscscan.com/address/{}",
    "polygon": "https://polygonscan.com/address/{}", "arbitrum": "https://arbiscan.io/address/{}",
    "optimism": "https://optimistic.etherscan.io/address/{}", "base": "https://basescan.org/address/{}",
    "btc": "https://mempool.space/address/{}", "ltc": "https://litecoinspace.org/address/{}",
    "doge": "https://blockchair.com/dogecoin/address/{}", "tron": "https://tronscan.org/#/address/{}",
    "sol": "https://solscan.io/account/{}", "ton": "https://tonviewer.com/{}",
}

TX_EXPLORER = {
    "eth": "https://etherscan.io/tx/{}", "bsc": "https://bscscan.com/tx/{}",
    "polygon": "https://polygonscan.com/tx/{}", "arbitrum": "https://arbiscan.io/tx/{}",
    "optimism": "https://optimistic.etherscan.io/tx/{}", "base": "https://basescan.org/tx/{}",
    "btc": "https://mempool.space/tx/{}", "ltc": "https://litecoinspace.org/tx/{}",
    "doge": "https://blockchair.com/dogecoin/transaction/{}", "tron": "https://tronscan.org/#/transaction/{}",
    "sol": "https://solscan.io/tx/{}", "ton": "https://tonviewer.com/transaction/{}",
}

_UPSTREAM_ERRORS = (etherscan.EtherscanError, bitcoin.BitcoinError,
                    tron.TronError, solana.SolanaError, ton.TonError)


class ChainError(RuntimeError):
    pass


def is_evm(chain: str) -> bool:
    return chain in EVM_CHAINS


def is_utxo(chain: str) -> bool:
    """Bitcoin, Litecoin, Dogecoin: outputs and inputs, no tokens."""
    return chain in bitcoin.UTXO_CHAINS


def case_sensitive(chain: str) -> bool:
    """Bitcoin/Tron/Solana use base58 — address case is significant."""
    return chain in NON_EVM


def norm_addr(address: str, chain: str) -> str:
    if chain == "ton":        # one account, several spellings: compare the one wallets show
        return _addresses.ton_friendly(address) or address
    return address if case_sensitive(chain) else address.lower()


def symbol(chain: str) -> str:
    return SYMBOL.get(chain, "?")


def explorer_url(address: str, chain: str) -> str:
    return EXPLORER.get(chain, EXPLORER["eth"]).format(address)


def tx_url(tx_hash: str, chain: str) -> str:
    return TX_EXPLORER.get(chain, TX_EXPLORER["eth"]).format(tx_hash)


def check(chain: str) -> None:
    if chain not in ALL_CHAINS:
        raise ChainError(f"unsupported chain '{chain}'. Options: {ALL_CHAINS}")


def balance(address: str, chain: str = "eth") -> float:
    check(chain)
    try:
        if is_evm(chain):
            return etherscan.get_balance(address, chain)
        if is_utxo(chain):
            return bitcoin.balance(address, chain)
        if chain == "tron":
            return tron.balance(address)
        if chain == "sol":
            return solana.balance(address)
        if chain == "ton":
            return ton.balance(address)
    except _UPSTREAM_ERRORS as e:
        raise ChainError(str(e))
    return 0.0


# ---------- normalized row builders ----------

def _evm_native(address: str, chain: str, limit: int, oldest: bool = False) -> List[Dict]:
    """The native coin moved: normal transactions plus internal ones (sent by contracts —
    withdrawals from mixers and exchanges, ETH back from swaps). Failed calls moved nothing.
    `oldest` reads the start of the history instead of its latest part."""
    rows = []
    sort = "asc" if oldest else "desc"
    calls = [(tx, False) for tx in etherscan.get_txs(address, chain, limit=limit, sort=sort)]
    calls += [(tx, True) for tx in etherscan.get_internal_txs(address, chain, limit=limit, sort=sort)]
    for tx, internal in calls:
        if str(tx.get("isError", "0")) == "1":
            continue
        try:
            val = int(tx.get("value", 0)) / config.WEI
        except (TypeError, ValueError):
            val = 0.0
        if internal and val <= 0:
            continue
        row = {"from": tx.get("from", "").lower(), "to": (tx.get("to") or "").lower(),
               "value": val, "timestamp": int(tx.get("timeStamp", "0") or 0),
               "hash": tx.get("hash", ""), "symbol": symbol(chain)}
        if internal:
            row["internal"] = True
        rows.append(row)
    return rows


def _evm_token(address: str, chain: str, contract: Optional[str], limit: int) -> List[Dict]:
    rows = []
    want = (contract or "").lower()
    for t in etherscan.get_token_txs(address, chain, limit=limit):
        c = (t.get("contractAddress") or "").lower()
        if want and c != want:
            continue
        try:
            dec = int(t.get("tokenDecimal") or 18)
            val = int(t.get("value", 0)) / (10 ** dec)
        except (TypeError, ValueError):
            continue
        rows.append({"from": t.get("from", "").lower(), "to": t.get("to", "").lower(),
                     "value": val, "timestamp": int(t.get("timeStamp", "0") or 0),
                     "hash": t.get("hash", ""), "symbol": t.get("tokenSymbol", "?"),
                     "name": t.get("tokenName", ""), "contract": c})
    return rows


def _tron_token(address: str, contract: Optional[str], limit: int) -> List[Dict]:
    rows = tron.token_transfers(address, limit)
    if contract:
        want = contract.lower()
        rows = [r for r in rows if (r.get("contract") or "").lower() == want]
    return rows


def _sol_rows(address: str, limit: int, token: bool, contract: Optional[str]) -> List[Dict]:
    rows = solana.transfers(address, limit)
    if token:
        rows = [r for r in rows if r.get("symbol") != "SOL"]
        if contract:                      # SPL rows carry their mint as the contract
            rows = [r for r in rows if (r.get("contract") or "") == contract]
    else:
        rows = [r for r in rows if r.get("symbol") == "SOL"]
    return rows


USE_STORE = True      # keep a local copy of what we fetch
FORCE_FRESH = False   # ignore what's stored, but still store the new pull
OFFLINE = False       # answer only from what is already stored


def transfers(address: str, chain: str = "eth", limit: int = 1000,
              oldest_first: bool = False, asset: Optional[dict] = None,
              fresh: bool = False) -> List[Dict]:
    """Normalized transfers for one asset (native by default), newest first.

    Served from the local store when it holds recent data for this address, so
    repeat analysis costs nothing and works offline.

    `oldest_first` returns the *first* `limit` transfers of the address, oldest
    first — what "who funded this wallet" needs. On EVM chains, Tron and TON the
    explorers can list a history from its start, so a busy wallet's first
    funding is found however long ago it was; on Bitcoin and Solana (newest
    first only) it is the oldest of the latest `limit`.
    """
    check(chain)
    if chain == "ton":
        address = norm_addr(address, chain)   # one spelling for store keys and matching
    contract = asset.get("contract") if asset else None

    from crypttrace import store
    # What the stored rows are filed under: "" native, a contract, "*" every
    # token (Solana token rows carry their mint as the contract).
    if not asset:
        asset_key = ""
    else:
        asset_key = (contract or "*").lower()
    skip_read = fresh or FORCE_FRESH
    if oldest_first and not asset and not OFFLINE and (is_evm(chain) or chain in ("tron", "ton")):
        # the store keeps the latest part of a history; only a complete one holds its start
        if not (USE_STORE and not skip_read and store.is_fresh(chain, address, asset_key)
                and store.is_complete(chain, address, asset_key)):
            return _oldest(address, chain, limit, fresh or FORCE_FRESH)
    if USE_STORE and not skip_read:
        if OFFLINE or store.is_fresh(chain, address, asset_key):
            rows = store.load(address=address, chain=chain, contract=asset_key,
                              native_symbol=symbol(chain))
            if rows or OFFLINE:
                rows.sort(key=lambda r: r.get("timestamp", 0), reverse=not oldest_first)
                return rows

    if OFFLINE:
        # nothing stored for this address and we're not allowed to fetch
        return []

    # asked for fresh data: skip the HTTP-level caches too, not just the store
    was_fresh = _http.FRESH
    _http.FRESH = was_fresh or fresh or FORCE_FRESH
    try:
        if is_evm(chain):
            rows = _evm_token(address, chain, contract, limit) if asset \
                else _evm_native(address, chain, limit)
        elif is_utxo(chain):
            if asset:
                raise ChainError(f"{bitcoin.NETWORKS[chain]['name']} has no tokens.")
            rows = bitcoin.transfers(address, limit, chain=chain)
        elif chain == "tron":
            # keep TRX and TRC20 strictly separate
            rows = _tron_token(address, contract, limit) if asset \
                else tron.transfers(address, limit)
        elif chain == "sol":
            rows = _sol_rows(address, limit, bool(asset), contract)
        elif chain == "ton":
            rows = ton.transfers(address, limit) if not asset else [
                r for r in ton.jetton_transfers(address, limit)
                if not contract or r["contract"] == contract.lower()]
        else:
            rows = []
    except _UPSTREAM_ERRORS as e:
        raise ChainError(str(e))
    finally:
        _http.FRESH = was_fresh

    if USE_STORE:
        try:
            store.save(chain, address, rows, asset_key, complete=len(rows) < limit)
        except Exception:
            pass          # a store problem must never break an investigation

    rows.sort(key=lambda r: r.get("timestamp", 0), reverse=not oldest_first)
    return rows


def _oldest(address: str, chain: str, limit: int, fresh: bool) -> List[Dict]:
    """The first `limit` native transfers of an address, oldest first.

    Not written to the store: it keeps the latest part of each history, and a
    start-of-history slice filed there would pass for it."""
    was_fresh = _http.FRESH
    _http.FRESH = was_fresh or fresh
    try:
        if is_evm(chain):
            rows = _evm_native(address, chain, limit, oldest=True)
        elif chain == "tron":
            rows = tron.transfers(address, limit, oldest=True)
        else:
            rows = ton.transfers(address, limit, oldest=True)
    except _UPSTREAM_ERRORS as e:
        raise ChainError(str(e))
    finally:
        _http.FRESH = was_fresh
    rows.sort(key=lambda r: r.get("timestamp", 0))
    return rows


def flows(address: str, chain: str, top: int, direction: str = "out",
          limit: int = 1000, asset: Optional[dict] = None, after: int = 0):
    """Aggregated value per counterparty: [(other, total, tx_count)].

    direction='out' — where this address SENT funds (follow the money forward).
    direction='in'  — where its funds CAME FROM (trace the source backward).
    """
    me = norm_addr(address, chain)
    near, far = ("from", "to") if direction == "out" else ("to", "from")
    agg: Dict[str, list] = {}
    for r in transfers(address, chain, limit, asset=asset):
        if after and (r.get("timestamp") or 0) <= after:
            continue
        if r.get(near) != me:
            continue
        other = r.get(far)
        if not other or r.get("value", 0) <= 0 or r.get("kind"):
            continue
        rec = agg.setdefault(other, [0.0, 0])
        rec[0] += r["value"]
        rec[1] += 1
    ranked = sorted(agg.items(), key=lambda kv: kv[1][0], reverse=True)
    return [(a, v, c) for a, (v, c) in ranked][:top]


def exchange_deposits(address: str, chain: str, limit: int = 1000,
                      asset: Optional[dict] = None, only_to: Optional[str] = None) -> List[Dict]:
    """Deposits this address made to exchanges with a memo, per (exchange wallet, memo).

    On TON an exchange's hot wallet takes every customer's deposits and tells
    them apart by the memo (the transfer comment). The memo is therefore the
    lead: it names one account at the exchange, which holds that customer's KYC.
    Returns [{exchange_address, exchange, memo, value, txs, symbol, last_ts, hash}].
    """
    me = norm_addr(address, chain)
    rows = [r for r in transfers(address, chain, limit, asset=asset)
            if r.get("from") == me and (r.get("memo") or "").strip()
            and (not only_to or r.get("to") == only_to)]
    _labels.enrich({r.get("to") for r in rows}, chain)
    agg: Dict[tuple, dict] = {}
    for r in rows:
        to, memo = r.get("to") or "", r["memo"].strip()
        if _labels.type_of(to) != "exchange":
            continue
        rec = agg.setdefault((to, memo), {"exchange_address": to, "exchange": _labels.label_of(to),
                                          "memo": memo, "value": 0.0, "txs": 0,
                                          "symbol": r.get("symbol", ""), "last_ts": 0, "hash": ""})
        rec["value"] += r.get("value", 0) or 0
        rec["txs"] += 1
        if (r.get("timestamp") or 0) >= rec["last_ts"]:
            rec["last_ts"], rec["hash"] = r.get("timestamp") or 0, r.get("hash", "")
    return sorted(agg.values(), key=lambda d: -d["value"])


def outflows(address: str, chain: str, top: int, limit: int = 1000, asset=None):
    return flows(address, chain, top, "out", limit, asset)


def inflows(address: str, chain: str, top: int, limit: int = 1000, asset=None):
    return flows(address, chain, top, "in", limit, asset)


def token_holdings(address: str, chain: str = "eth", limit: int = 1000) -> List[Dict]:
    """Approximate token holdings from transfer history (net in − out per token)."""
    check(chain)
    if is_utxo(chain):
        return []
    me = norm_addr(address, chain)
    try:
        if is_evm(chain):
            rows = _evm_token(address, chain, None, limit)
        elif chain == "tron":
            rows = _tron_token(address, None, limit)
        elif chain == "ton":
            rows = ton.jetton_transfers(address, limit)
        else:
            rows = _sol_rows(address, limit, True, None)
    except _UPSTREAM_ERRORS as e:
        raise ChainError(str(e))

    agg: Dict[str, dict] = {}
    for r in rows:
        key = r.get("contract") or r.get("symbol", "?")
        rec = agg.setdefault(key, {"symbol": r.get("symbol", "?"), "name": r.get("name", ""),
                                   "contract": key, "net": 0.0, "txs": 0,
                                   "spam": _spam.verdict(chain, r.get("contract") or "",
                                                         r.get("symbol", ""), r.get("name", ""),
                                                         bool(r.get("flagged")))})
        if r.get("to") == me:
            rec["net"] += r.get("value", 0.0)
        if r.get("from") == me:
            rec["net"] -= r.get("value", 0.0)
        rec["txs"] += 1
    return sorted([h for h in agg.values() if h["net"] > 1e-9],
                  key=lambda h: h["net"], reverse=True)
