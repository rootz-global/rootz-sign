"""Node witness: node.rootz.global's signed reading of an anchor transaction, captured at anchoring time and kept in the receipt.

Why: the node signs every answer (ed25519 + P-256 over JCS of the envelope; keyset bound to its TPM certification), and its
signing keyset rotates hourly and envelopes expire in minutes, so the evidence has to be captured WHEN the read is made
(rootz-node skill, 'Archival implication'). Verification rule: rootz-wrapped-node spec/VERIFYING-A-ROOTZ-ENVELOPE.md.

What a witness proves: polygon-node-1, under a keyset certified to its (software) vTPM root, returned these exact bytes for
this transaction at this time. What it does not prove: that the chain data is true (that is consensus), runtime integrity of
the node (PCRs are frozen at boot; bor is not in the measured set). The RSA certification signature is not checked here yet.
"""
import base64
import hashlib
import json
import urllib.request

NODE = "https://node.rootz.global/"


def _jcs(o):
    if isinstance(o, dict):
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _jcs(v) for k, v in sorted(o.items())) + "}"
    if isinstance(o, list):
        return "[" + ",".join(_jcs(v) for v in o) + "]"
    if isinstance(o, bool):
        return "true" if o else "false"
    if o is None:
        return "null"
    if isinstance(o, (int, float)):
        return json.dumps(o)
    return json.dumps(o, ensure_ascii=False)


def _b64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def capture(tx_hash):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getTransactionByHash", "params": [tx_hash]}).encode()
    r = urllib.request.urlopen(urllib.request.Request(NODE, body, {"content-type": "application/json", "x-rootz-sign": "v1",
                                                                    "user-agent": "rootz-sign/2"}), timeout=30)
    raw = r.read()
    h = {k.lower(): v for k, v in r.headers.items()}
    if "x-rootz-sig" not in h:
        raise RuntimeError("node did not return a signed envelope")
    return {"node": "node.rootz.global", "request": body.decode(), "response_b64": base64.b64encode(raw).decode(),
            "x-rootz-sig": h["x-rootz-sig"], "x-rootz-keyset": h.get("x-rootz-keyset"),
            "x-rootz-certification": h.get("x-rootz-certification"),
            "x-rootz-certification-signature": h.get("x-rootz-certification-signature")}


def check(w, tx_hash, signer, seal_bytes):
    """Returns (result, detail). result in pass | fail."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    raw = base64.b64decode(w["response_b64"])
    env = json.loads(base64.b64decode(w["x-rootz-sig"]))
    ks = json.loads(base64.b64decode(w["x-rootz-keyset"]))
    cert = json.loads(base64.b64decode(w["x-rootz-certification"]))
    msg = _jcs({k: v for k, v in env.items() if k != "sigs"}).encode()
    problems = []
    try:
        load_pem_public_key(ks["keys"]["ed25519"]["pub"].encode()).verify(_b64u(env["sigs"]["ed25519"]), msg)
    except Exception:
        problems.append("ed25519 signature does not verify")
    try:
        load_pem_public_key(ks["keys"]["ecdsa-p256"]["pub"].encode()).verify(_b64u(env["sigs"]["ecdsa-p256"]), msg, ec.ECDSA(hashes.SHA256()))
    except Exception:
        problems.append("P-256 signature does not verify")
    if hashlib.sha256(_jcs(ks).encode()).hexdigest() != cert.get("certifiedKeysetDigest"):
        problems.append("keyset is not the one in the node's TPM certification")
    commit = {"rpc_body_bytes": len(raw), "rpc_body_sha256": hashlib.sha256(raw).hexdigest()}
    if base64.urlsafe_b64encode(hashlib.sha256(_jcs(commit).encode()).digest()).rstrip(b"=").decode() != env["payload"]["hash"]:
        problems.append("signature does not cover these response bytes")
    tx = (json.loads(raw) or {}).get("result") or {}
    if (tx.get("hash") or "").lower() != tx_hash.lower():
        problems.append("witnessed transaction is not this anchor")
    if (tx.get("from") or "").lower() != signer.lower():
        problems.append("witnessed sender is not the signer")
    if bytes.fromhex((tx.get("input") or "0x")[2:]) != seal_bytes:
        problems.append("witnessed data is not the seal")
    if problems:
        return "fail", "; ".join(problems)
    ctx = env.get("ctx") or {}
    head = ctx.get("head_block_number")
    head = int(head, 16) if isinstance(head, str) and head.startswith("0x") else head
    return "pass", (f"{env.get('iss')} signed this reading (ed25519 + P-256, keyset {env.get('kid')} certified to its vTPM root; "
                    f"node head {head}, envelope ts {env.get('ts')}). Proves the node returned these bytes "
                    f"then; not runtime integrity, not consensus. Certification's RSA signature not checked here yet.")
