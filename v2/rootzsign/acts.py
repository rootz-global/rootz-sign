"""Shared steps used by the CLI and the local page: make a seal, build/update a receipt, record an act made elsewhere (MetaMask)."""
import hashlib
import time

from . import chain, seal as S, store
from .verify import _iso


class ActError(ValueError):
    pass


def corp_for(prof):
    r = (prof.get("authority") or {}).get("root") or {}
    return (int(r["chain_id"]), r["address"]) if r.get("address") else None


def make_seal(prof, files, act, for_spec=None, label=""):
    """files: [(name, sha256hex)]. for_spec: None/'profile' (profile's root, or self for timestamp), 'self', or 'eip155:..'."""
    if for_spec in (None, "profile"):
        for_ = None if act == "timestamp" else corp_for(prof)
    else:
        for_ = S.parse_for(for_spec)
    manifest = None
    if len(files) > 4:
        manifest = S.manifest_text(files)
        hashes, is_m = [hashlib.sha256(manifest.encode()).hexdigest()], True
    else:
        hashes, is_m = [h for _, h in files], False
    b = S.encode(act, hashes, for_, label or "", is_m)
    d = S.decode(b)
    sid = S.seal_id(b)
    corp = (prof.get("authority") or {}).get("corporation", {}).get("legal_name") if for_ else None
    meta = {"files": [{"name": n, "sha256": h} for n, h in files], "manifest": manifest, "act": act,
            "for": S.for_text(for_), "label": label or "", "seal_text": S.render(d), "meaning": S.meaning(d, corp)}
    store.save_seal(sid, b, meta)
    store.log("sealed", seal_id=sid, act=act, files=meta["files"], label=meta["label"], bytes=len(b))
    return sid, b, meta


def authority_for(prof, d, signer):
    """The authority block a receipt may carry: only when the seal acts for a root AND this signer holds the profile's grant."""
    if d["for"] is None or d["verb"] == "timestamp":
        return {"level": 0}
    a = prof.get("authority") or {}
    if corp_for(prof) != d["for"] or not a.get("grant") or (prof.get("signer") or "").lower() != signer.lower():
        raise ActError(f"{signer} holds no grant from {S.for_text(d['for'])} in this profile; seal for self or as a timestamp")
    return dict(a)


VALIDATION_TEXT = ("A validator decodes seal_hex (rootz-sign/2, see SPEC) and compares it with seal_text; hashes each "
                   "document and looks for it in the seal; reads each anchor's block by number and compares the "
                   "transaction's sender and data with signer and seal_hex; and reads the authority grant on its "
                   "chain, judging it as of the anchor's block time. Tools: python -m rootzsign verify; "
                   "public_reader URLs are readable by chat AIs.")


def build_receipt(b, meta, signer, authority, device, anchor=None, signature=None):
    sid = S.seal_id(b)
    try:
        r, _ = store.load_receipt(sid)
        if r["signer"].lower() != signer.lower():
            raise ActError(f"this seal already has a receipt for signer {r['signer']}")
    except KeyError:
        r = {"format": "rootz-sign/2 receipt", "seal_kind": "rzs2", "seal_id": sid, "seal_hex": "0x" + b.hex(),
             "seal_text": meta["seal_text"], "act": meta["act"], "act_meaning": meta["meaning"], "files": meta["files"],
             "manifest": meta.get("manifest"), "signer": signer, "anchors": [], "signature": None,
             "authority": authority, "device": device, "note": None, "validation": VALIDATION_TEXT}
    if anchor:
        r["anchors"] = [x for x in r["anchors"] if x["tx"] != anchor["tx"]] + [anchor]
    if signature:
        r["signature"] = signature
    return r


def wait_and_read_back(cid, tx_hash, signer, b, timeout=600):
    """Wait for the receipt, then read the tx BY BLOCK and check sender, recipient and data. Returns the anchor dict."""
    c = chain.CHAINS[cid]
    rc, t0 = None, time.time()
    while time.time() - t0 < timeout:
        try:
            rc = chain.receipt(cid, tx_hash)
        except chain.ChainError:
            rc = None
        if rc:
            break
        time.sleep(max(2, c["block_secs"] / 2))
    if not rc:
        raise ActError(f"no receipt for {tx_hash} after {timeout}s")
    blk = int(rc["blockNumber"], 16)
    tx, ts = chain.tx_in_block(cid, blk, tx_hash)
    problems = []
    if rc["status"] != "0x1":
        problems.append(f"status {rc['status']}")
    if tx["from"].lower() != signer.lower():
        problems.append(f"sent from {tx['from']}, not {signer}")
    if (tx["to"] or "").lower() != signer.lower():
        problems.append(f"sent to {tx['to']}, not to the signer itself")
    if int(tx["value"], 16) != 0:
        problems.append("value is not 0")
    if bytes.fromhex(tx["input"][2:]) != b:
        problems.append("data is not the seal")
    if problems:
        store.log("anchor-mismatch", seal_id=S.seal_id(b), tx=tx_hash, block=blk, problems=problems)
        raise ActError("read back from block %d does not match: %s" % (blk, "; ".join(problems)))
    anchor = {"chain_id": cid, "block": blk, "tx": tx_hash, "block_time": _iso(ts),
              "public_reader": c["public_reader"].format(tx=tx_hash, block=blk) if c["public_reader"] else None}
    if cid == 137:
        anchor["node_witness"] = try_witness(tx_hash)
    return anchor


def try_witness(tx_hash):
    """node.rootz.global's signed reading, captured now (its keysets rotate hourly). A failure is recorded, never fatal."""
    from . import witness
    try:
        return witness.capture(tx_hash)
    except Exception as e:
        return {"error": f"witness not captured: {e}"}


def record_external_anchor(seal_ref, cid, tx_hash, signer, device):
    """An act sent by another wallet (MetaMask): verify it from the chain, then write the receipt."""
    b, meta = store.load_seal(seal_ref)
    d = S.decode(b)
    prof = store.profile()
    authority = authority_for(prof, d, signer)
    store.log("broadcast", seal_id=S.seal_id(b), chain_id=cid, tx=tx_hash, signer=signer, device=device.get("kind"))
    anchor = wait_and_read_back(cid, tx_hash, signer, b)
    store.log("confirmed", seal_id=S.seal_id(b), signer=signer, **anchor)
    path = store.save_receipt(S.seal_id(b), build_receipt(b, meta, signer, authority, device, anchor=anchor))
    return anchor, path


def record_external_signature(seal_ref, signer, sig, device):
    from eth_account import Account
    from eth_account.messages import encode_defunct
    b, meta = store.load_seal(seal_ref)
    d = S.decode(b)
    rec = Account.recover_message(encode_defunct(primitive=b), signature=sig)
    if rec.lower() != signer.lower():
        raise ActError(f"signature recovers to {rec}, not {signer}")
    authority = authority_for(store.profile(), d, signer)
    store.log("signed-message", seal_id=S.seal_id(b), signer=signer, device=device.get("kind"))
    path = store.save_receipt(S.seal_id(b), build_receipt(b, meta, signer, authority, device,
                                                          signature={"scheme": "eip191", "value": sig}))
    return path
