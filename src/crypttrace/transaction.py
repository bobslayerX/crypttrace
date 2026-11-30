"""Look up transfers recorded in a transaction receipt."""
import re

from crypttrace import assets, chains
from crypttrace.fetchers import etherscan, tron

_TRANSFER = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
_ETH_DECIMALS = {"usdt": 6, "usdc": 6, "wbtc": 8, "dai": 18, "busd": 18, "weth": 18}


def _amount(raw, decimals):
    whole, fraction = divmod(raw, 10 ** decimals)
    return f"{whole}.{fraction:0{decimals}d}".rstrip("0").rstrip(".")


def _transfer_logs(logs, chain):
    registry = assets.tokens_for(chain)
    tokens = {registry[key]["contract"]: (key, decimals)
              for key, decimals in (_ETH_DECIMALS if chain == "eth" else {"usdt": 6}).items()}
    address = (lambda value: "0x" + value) if chain == "eth" else tron.hex_to_base58
    for log in logs:
        contract = log["address"].lower() if chain == "eth" else tron.hex_to_base58(log["address"])
        if contract not in tokens or log.get("removed"):
            continue
        topics = [topic.lower().removeprefix("0x") for topic in log["topics"]]
        data = log["data"].lower().removeprefix("0x")
        if (len(topics) != 3 or topics[0] != _TRANSFER
                or not all(re.fullmatch(r"0{24}[0-9a-f]{40}", topic) for topic in topics[1:])
                or not re.fullmatch(r"[0-9a-f]{64}", data)):
            continue
        key, decimals = tokens[contract]
        yield {"from": address(topics[1][-40:]), "to": address(topics[2][-40:]),
               "amount": _amount(int(data, 16), decimals), "symbol": registry[key]["symbol"], "asset": key}


def lookup(txid: str, chain: str) -> dict:
    txid = txid.strip().lower().removeprefix("0x")
    if not re.fullmatch(r"[0-9a-f]{64}", txid):
        raise ValueError("Enter a transaction hash with 64 hexadecimal characters.")
    if chain not in ("eth", "tron"):
        raise ValueError("Transaction lookup supports Ethereum and Tron.")
    txhash = "0x" + txid if chain == "eth" else txid
    report = {"hash": txhash, "chain": chain, "url": chains.tx_url(txhash, chain),
              "status": "unavailable", "timestamp": None, "transfers": []}
    try:
        if chain == "tron":
            info = tron.transaction_info(txhash)
            if not info:
                return report
            report["timestamp"] = info["blockTimeStamp"] // 1000
            result = info.get("receipt", {}).get("result")
            report["status"] = ("failed" if info.get("result") == "FAILED" or
                                result not in (None, "SUCCESS") else "confirmed")
            if result == "SUCCESS" and report["status"] == "confirmed":
                report["transfers"] = list(_transfer_logs(info.get("log", []), chain))
            return report

        tx = etherscan.proxy("eth_getTransactionByHash", txhash=txhash)
        if tx is None:
            return report
        receipt = etherscan.proxy("eth_getTransactionReceipt", txhash=txhash)
        if receipt is None:
            report["status"] = "pending"
            return report
        block = etherscan.proxy("eth_getBlockByNumber", tag=receipt["blockNumber"], boolean="false")
        report["timestamp"] = int(block["timestamp"], 16)
        status = receipt.get("status")
        report["status"] = {"0x1": "confirmed", "0x0": "failed"}.get(status, "status unavailable")
        if status == "0x1":
            value = int(tx["value"], 16)
            if value and tx.get("to"):
                report["transfers"].append({"from": tx["from"], "to": tx["to"],
                                            "amount": _amount(value, 18), "symbol": "ETH", "asset": "native"})
            report["transfers"].extend(_transfer_logs(receipt.get("logs", []), chain))
    except (etherscan.EtherscanError, tron.TronError) as e:
        raise chains.ChainError(str(e)) from e
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        raise chains.ChainError("Unexpected transaction data from the network provider.") from e
    return report
