"""Chain access: JSON-RPC with fallbacks, reads by block number (nodes prune tx-hash indexes)."""
import json
import time
import urllib.request

CHAINS = {
    1: {"name": "Ethereum", "symbol": "ETH",
        "read": ["https://eth.drpc.org", "https://ethereum-rpc.publicnode.com"],
        "send": ["https://ethereum-rpc.publicnode.com", "https://eth.drpc.org"],
        "public_reader": "https://eth.blockscout.com/api/v2/transactions/{tx}",
        "min_prio": 5 * 10**7, "min_max_fee": 10**9, "block_secs": 12},
    137: {"name": "Polygon", "symbol": "POL",
          "read": ["https://node.rootz.global/"],
          "send": ["https://node.rootz.global/"],
          # node.rootz.global's GET door (rootz-wrapped-node 92ed2a0): read by block, signed, proof in the body.
          "public_reader": "https://node.rootz.global/tx/{block}/{tx}",
          "min_prio": 30 * 10**9, "min_max_fee": 0, "block_secs": 2},
}
HEADERS = {"content-type": "application/json", "user-agent": "rootz-sign/2"}


class ChainError(RuntimeError):
    pass


def rpc(chain_id, method, params, send=False):
    urls = CHAINS[chain_id]["send" if send else "read"]
    last = None
    for attempt in range(3):
        for url in urls:
            try:
                req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(), HEADERS)
                r = json.load(urllib.request.urlopen(req, timeout=30))
                if "error" in r:
                    raise ChainError(f"{url}: {r['error']}")
                return r["result"]
            except ChainError:
                if send:
                    raise
                last = f"{url}: rpc error"
            except Exception as e:  # network trouble: try the next URL
                last = f"{url}: {e}"
        time.sleep(2 * (attempt + 1))
    raise ChainError(f"{method} failed on chain {chain_id}: {last}")


def block(chain_id, number, full=True):
    return rpc(chain_id, "eth_getBlockByNumber", [hex(number), full])


def tx_in_block(chain_id, number, tx_hash):
    """Read a transaction BY BLOCK (works after a node prunes its hash index). Returns (tx, block_timestamp)."""
    b = block(chain_id, number, True)
    if b is None:
        raise ChainError(f"block {number} not found on chain {chain_id}")
    for t in b["transactions"]:
        if t["hash"].lower() == tx_hash.lower():
            return t, int(b["timestamp"], 16)
    raise ChainError(f"tx {tx_hash} not in block {number}")


def receipt(chain_id, tx_hash):
    return rpc(chain_id, "eth_getTransactionReceipt", [tx_hash])


def fees(chain_id):
    c = CHAINS[chain_id]
    base = int(rpc(chain_id, "eth_getBlockByNumber", ["latest", False])["baseFeePerGas"], 16)
    try:
        node_prio = int(rpc(chain_id, "eth_maxPriorityFeePerGas", []), 16)
    except ChainError:
        node_prio = 0
    prio = max(node_prio, c["min_prio"])
    if chain_id == 1:
        prio = min(prio, 10**9)
    max_fee = max(2 * base + prio, c["min_max_fee"])
    return base, prio, max_fee
