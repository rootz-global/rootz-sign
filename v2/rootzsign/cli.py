"""rootz-sign/2 command line. Every command takes --json, so an AI can drive it; the person reads and confirms.

  python -m rootzsign profile [--set key=value ...]
  python -m rootzsign seal FILE... [--act sign|acknowledge|timestamp] [--for self|profile|eip155:<chain>:<addr>] [--label TEXT]
  python -m rootzsign anchor SEAL [--chain 1|137]        review window -> Trezor -> check -> broadcast -> read back by block -> receipt
  python -m rootzsign sign SEAL                          optional EIP-191 signature (review window -> Trezor)
  python -m rootzsign verify RECEIPT|SEAL [--file F ...]
  python -m rootzsign history
  python -m rootzsign devices
  python -m rootzsign backfill                           record the acts made before v2 (read from chain by block)
"""
import argparse
import json
import sys
import time
from pathlib import Path

from . import chain, seal as S, store, verify as V

DEFAULT_CAP = {1: 0.0005, 137: 0.2}   # most the app will let one act cost, in the chain's coin, unless the profile says otherwise


def emit(args, obj, text):
    print(json.dumps(obj, indent=1, ensure_ascii=False) if args.json else text)


def fail(args, msg, code=2):
    if args.json:
        print(json.dumps({"error": msg}))
    else:
        print("ERROR:", msg, file=sys.stderr)
    sys.exit(code)


# ---------- profile ----------
def cmd_profile(args):
    p = store.profile()
    for kv in args.set or []:
        k, _, v = kv.partition("=")
        cur = p
        parts = k.split(".")
        for part in parts[:-1]:
            cur = cur.setdefault(part, {})
        try:
            cur[parts[-1]] = json.loads(v) if not v.startswith("0x") else v
        except json.JSONDecodeError:
            cur[parts[-1]] = v
    if args.set:
        store.save_profile(p); store.log("profile-set", keys=[kv.split("=")[0] for kv in args.set])
    a = p.get("authority", {})
    text = (f"signer {p.get('signer')} on {p.get('device', {}).get('kind')} at {p.get('device', {}).get('path')}\n"
            f"signs for: {a.get('corporation', {}).get('legal_name', 'self only')} "
            f"(root {a.get('root', {}).get('address')} chain {a.get('root', {}).get('chain_id')})\n"
            f"authority level {a.get('level', 0)}; grant {a.get('grant', {}).get('tx')} ({a.get('grant', {}).get('form', '-')})\n"
            f"next step up: {'a structured Authorization from the root (corpid E1), then an Identity with rivets' if a.get('level', 0) == 1 else 'ask your corporation root for a grant to this key' if not a else '-'}")
    emit(args, p, text)


def _corp_for(prof):
    r = (prof.get("authority") or {}).get("root") or {}
    return (int(r["chain_id"]), r["address"]) if r.get("address") else None


# ---------- seal ----------
def cmd_seal(args):
    prof = store.profile()
    files = [(Path(f).name, S.file_sha256(f)) for f in args.files]
    if args.for_ in ("profile", None):
        for_ = None if args.act == "timestamp" else _corp_for(prof)
    else:
        for_ = S.parse_for(args.for_)
    manifest = None
    if len(files) > 4:
        manifest = S.manifest_text(files)
        hashes, is_m = [S.hashlib.sha256(manifest.encode()).hexdigest()], True
    else:
        hashes, is_m = [h for _, h in files], False
    try:
        b = S.encode(args.act, hashes, for_, args.label or "", is_m)
    except S.SealError as e:
        fail(args, str(e))
    d = S.decode(b)
    sid = S.seal_id(b)
    corp = (prof.get("authority") or {}).get("corporation", {}).get("legal_name") if for_ else None
    meta = {"files": [{"name": n, "sha256": h} for n, h in files], "manifest": manifest, "act": args.act,
            "for": S.for_text(for_), "label": args.label or "", "seal_text": S.render(d), "meaning": S.meaning(d, corp)}
    store.save_seal(sid, b, meta)
    store.log("sealed", seal_id=sid, act=args.act, files=meta["files"], label=meta["label"], bytes=len(b))
    text = (f"seal {sid}  ({len(b)} bytes)\n\n{meta['seal_text']}\n\nMeaning: {meta['meaning']}\n\n"
            f"Your Trezor's data screen will show:\n  " + "\n  ".join(S.device_preview(b)) +
            f"\n\nNext: python -m rootzsign anchor {sid[7:19]}")
    emit(args, {"seal_id": sid, "bytes": len(b), "seal_hex": "0x" + b.hex(), **meta, "device_preview": S.device_preview(b)}, text)


# ---------- anchor ----------
def _need_authority(args, prof, d):
    if d["verb"] == "timestamp" or d["for"] is None:
        return
    a = prof.get("authority") or {}
    if _corp_for(prof) != d["for"] or not a.get("grant"):
        fail(args, f"the seal acts for {S.for_text(d['for'])}, but your profile has no grant from that root. "
                   "Use --for self, or --act timestamp, or record the grant in your profile first.")


def _device(prof):
    from .device import Trezor
    dev = prof.get("device") or {}
    if dev.get("kind", "trezor-one") not in ("trezor-one", "trezor"):
        raise SystemExit(f"device kind {dev.get('kind')} is not supported yet (Ledger: Phase 2)")
    return Trezor(dev.get("path", "m/44'/60'/0'/0/0"))


def _review_lines(meta, d, prof, extra):
    a = prof.get("authority") or {}
    lines = [("h", meta["meaning"])]
    if d["for"]:
        lines.append(("t", f"For: {a.get('corporation', {}).get('legal_name', '?')}  (root {S.for_text(d['for'])})"))
    else:
        lines.append(("t", "For: yourself (no corporate authority claimed)"))
    for f in meta["files"]:
        lines.append(("mono", f"{f['name']}\n  sha256 {f['sha256']}"))
    if meta["label"]:
        lines.append(("t", f"Label (public, permanent): {meta['label']}"))
    lines += extra
    return lines


def cmd_anchor(args):
    prof = store.profile()
    signer = prof.get("signer") or fail(args, "no signer in profile: python -m rootzsign profile --set signer=0x...")
    try:
        b, meta = store.load_seal(args.seal)
    except KeyError as e:
        fail(args, str(e))
    d, sid = S.decode(b), S.seal_id(b)
    _need_authority(args, prof, d)
    cid = args.chain
    c = chain.CHAINS[cid]
    if int(chain.rpc(cid, "eth_chainId", []), 16) != cid:
        fail(args, f"reader is not chain {cid}")
    if chain.rpc(cid, "eth_getCode", [signer, "latest"]) not in ("0x", "0x0"):
        fail(args, "the signer address has code on this chain (contract or delegation); refusing")
    nonce = int(chain.rpc(cid, "eth_getTransactionCount", [signer, "pending"]), 16)
    bal = int(chain.rpc(cid, "eth_getBalance", [signer, "latest"]), 16)
    gas = int(chain.rpc(cid, "eth_estimateGas", [{"from": signer, "to": signer, "value": "0x0", "data": "0x" + b.hex()}]), 16)
    gas_limit = int(gas * 1.25)
    base, prio, max_fee = chain.fees(cid)
    worst = gas_limit * max_fee
    cap = float((prof.get("max_cost") or {}).get(str(cid), DEFAULT_CAP[cid]))
    if worst / 1e18 > cap:
        fail(args, f"worst-case cost {worst/1e18:.6f} {c['symbol']} is above your cap {cap} (profile max_cost.{cid})")
    if bal <= worst:
        fail(args, f"balance {bal/1e18:.6f} {c['symbol']} is too low for worst case {worst/1e18:.6f}")
    screens = [f"Send message to {signer}?", "Transaction data:\n     " + "\n     ".join(S.device_preview(b)),
               "Confirm fee: maximum fee per gas", "Confirm fee: priority fee per gas",
               f"Confirm fee: maximum fee  (at most {worst/1e18:.6f} {c['symbol']})"]
    store.log("shown", seal_id=sid, chain_id=cid, worst_cost=worst / 1e18)
    from .device import review
    ok = review("rootz-sign: review before your Trezor asks",
                _review_lines(meta, d, prof, [("t", f"Recorded on {c['name']} (chain {cid}); typical cost {gas*(base+prio)/1e18:.6f} {c['symbol']}")]),
                screens)
    if not ok:
        store.log("cancelled", seal_id=sid, step="review"); fail(args, "cancelled in the review window", 1)
    dev = _device(prof)
    addr = dev.address()
    if addr.lower() != signer.lower():
        fail(args, f"the device's key at {dev.path} is {addr}, not the profile signer {signer}")
    store.log("awaiting-device", seal_id=sid, chain_id=cid)
    print("Confirm on your Trezor (5 screens) ...", file=sys.stderr, flush=True)
    raw = dev.sign_tx(cid, nonce, gas_limit, signer, b, max_fee, prio)
    from .device import decode_signed, TREZOR_ONE_DISPLAY
    t = decode_signed(raw)
    if not (t["sender"].lower() == signer.lower() and t["chain_id"] == cid and t["to"].lower() == signer.lower()
            and t["value"] == 0 and t["data"] == b):
        store.log("rejected-signed-tx", seal_id=sid, decoded={k: v for k, v in t.items() if k != "data"})
        fail(args, "the signed transaction does not match what was prepared; NOT broadcast")
    store.log("signed", seal_id=sid, chain_id=cid, tx=t["hash"], confirms=dev.confirms)
    h = chain.rpc(cid, "eth_sendRawTransaction", ["0x" + raw.hex()], send=True)
    store.log("broadcast", seal_id=sid, chain_id=cid, tx=h)
    print(f"broadcast {h}; waiting for a block ...", file=sys.stderr, flush=True)
    rc = None
    for _ in range(int(600 / c["block_secs"]) + 10):
        time.sleep(max(2, c["block_secs"] / 2))
        try:
            rc = chain.receipt(cid, h)
        except chain.ChainError:
            rc = None
        if rc:
            break
    if not rc:
        fail(args, f"no receipt yet for {h}; run again later: python -m rootzsign verify {sid[7:19]}", 3)
    blk = int(rc["blockNumber"], 16)
    tx, ts = chain.tx_in_block(cid, blk, h)
    if bytes.fromhex(tx["input"][2:]) != b or rc["status"] != "0x1":
        store.log("anchor-mismatch", seal_id=sid, tx=h, block=blk)
        fail(args, f"read back from block {blk} does not match the seal (status {rc['status']})")
    anchor = {"chain_id": cid, "block": blk, "tx": h, "block_time": V._iso(ts),
              "public_reader": c["public_reader"].format(tx=h) if c["public_reader"] else None}
    store.log("confirmed", seal_id=sid, **anchor)
    r = _receipt(b, meta, prof, anchor=anchor, device_display=TREZOR_ONE_DISPLAY)
    path = store.save_receipt(sid, r)
    emit(args, {"seal_id": sid, "anchor": anchor, "receipt": str(path)},
         f"anchored: {c['name']} block {blk}, tx {h}, {V._iso(ts)}\nreceipt: {path}")


def _receipt(b, meta, prof, anchor=None, signature=None, device_display=None):
    sid = S.seal_id(b)
    try:
        r, _ = store.load_receipt(sid)
    except KeyError:
        d = S.decode(b)
        a = dict(prof.get("authority") or {}) if d["for"] else {"level": 0}
        r = {"format": "rootz-sign/2 receipt", "seal_kind": "rzs2", "seal_id": sid, "seal_hex": "0x" + b.hex(),
             "seal_text": meta["seal_text"], "act": meta["act"], "act_meaning": meta["meaning"], "files": meta["files"],
             "manifest": meta.get("manifest"), "signer": prof["signer"], "anchors": [], "signature": None,
             "authority": a, "device": {**(prof.get("device") or {}), "display": device_display},
             "note": None,
             "validation": ("A validator decodes seal_hex (rootz-sign/2, see SPEC) and compares it with seal_text; hashes each "
                            "document and looks for it in the seal; reads each anchor's block by number and compares the "
                            "transaction's sender and data with signer and seal_hex; and reads the authority grant on its "
                            "chain, judging it as of the anchor's block time. Tools: python -m rootzsign verify; "
                            "public_reader URLs are readable by chat AIs.")}
    if anchor:
        r["anchors"] = [x for x in r["anchors"] if x["tx"] != anchor["tx"]] + [anchor]
    if signature:
        r["signature"] = signature
    return r


# ---------- sign (EIP-191, optional) ----------
def cmd_sign(args):
    prof = store.profile()
    b, meta = store.load_seal(args.seal)
    d, sid = S.decode(b), S.seal_id(b)
    _need_authority(args, prof, d)
    from .device import review
    if not review("rootz-sign: review before your Trezor asks", _review_lines(meta, d, prof, [("t", "Message signature only: nothing is written to any chain.")]),
                  [f"Sign message (hex, {len(b)} bytes) - page through", "Confirm"]):
        store.log("cancelled", seal_id=sid, step="review"); fail(args, "cancelled", 1)
    dev = _device(prof)
    if dev.address().lower() != prof["signer"].lower():
        fail(args, "device key is not the profile signer")
    sig = dev.sign_message(b)
    from eth_account import Account
    from eth_account.messages import encode_defunct
    if Account.recover_message(encode_defunct(primitive=b), signature=sig).lower() != prof["signer"].lower():
        fail(args, "signature does not recover to the signer; discarded")
    store.log("signed-message", seal_id=sid, confirms=dev.confirms)
    from .device import TREZOR_ONE_DISPLAY
    path = store.save_receipt(sid, _receipt(b, meta, prof, signature={"scheme": "eip191", "value": sig}, device_display=TREZOR_ONE_DISPLAY))
    emit(args, {"seal_id": sid, "signature": sig, "receipt": str(path)}, f"signature {sig}\nreceipt: {path}")


# ---------- verify ----------
def cmd_verify(args):
    if Path(args.target).exists():
        r = json.loads(Path(args.target).read_text(encoding="utf-8-sig"))   # tolerate a byte-order mark
    else:
        try:
            r, _ = store.load_receipt(args.target)
        except KeyError as e:
            fail(args, str(e))
    res = V.verify(r, args.file or [])
    store.log("verified", seal_id=r["seal_id"], results={c["check"]: c["result"] for c in res["checks"]})
    lines = [f"seal {r['seal_id']}  act: {r.get('act')}  authority level {res['authority_level']}  act time: {res['act_time']}"]
    for c in res["checks"]:
        lines.append(f"  [{c['result']:>12}] {c['check']}: {c['detail']}")
    lines.append("  Not proven by any of the above: " + "; ".join(res["not_proven"]) + ".")
    emit(args, res, "\n".join(lines))


# ---------- history / devices ----------
def cmd_history(args):
    rs = store.receipts()
    rows = []
    for r in rs:
        a = sorted(r.get("anchors", []), key=lambda x: x["block_time"])
        rows.append({"seal_id": r["seal_id"], "act": r.get("act"), "label": (S.decode(bytes.fromhex(r["seal_hex"][2:]))["label"] if r.get("seal_kind") == "rzs2" else r.get("note") or "")[:60],
                     "files": [f["name"] for f in r.get("files", [])], "level": (r.get("authority") or {}).get("level", 0),
                     "anchors": [f"{chain.CHAINS.get(x['chain_id'], {}).get('name', x['chain_id'])} {x['block']}" for x in a],
                     "first_time": a[0]["block_time"] if a else None, "signature": bool((r.get("signature") or {}).get("value"))})
    rows.sort(key=lambda x: x["first_time"] or "")
    text = "\n".join(f"{x['first_time'] or '-':25} {x['act']:16} L{x['level']} {', '.join(x['anchors']) or '-':32} "
                     f"{'sig ' if x['signature'] else '    '}{x['label']}" for x in rows) or "(no acts recorded yet)"
    emit(args, rows, text)


def cmd_devices(args):
    prof = store.profile()
    dev = _device(prof)
    a = dev.address()
    emit(args, {"path": dev.path, "address": a, "matches_profile": a.lower() == (prof.get("signer") or "").lower()},
         f"Trezor key at {dev.path}: {a} ({'matches' if a.lower() == (prof.get('signer') or '').lower() else 'does NOT match'} profile signer)")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="rootzsign", description="rootz-sign/2")
    ap.add_argument("--json", action="store_true")
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("profile"); p.add_argument("--set", nargs="*"); p.set_defaults(f=cmd_profile)
    p = sp.add_parser("seal"); p.add_argument("files", nargs="+"); p.add_argument("--act", default="sign", choices=sorted(S.VERBS))
    p.add_argument("--for", dest="for_"); p.add_argument("--label"); p.set_defaults(f=cmd_seal)
    p = sp.add_parser("anchor"); p.add_argument("seal"); p.add_argument("--chain", type=int, default=1, choices=sorted(chain.CHAINS)); p.set_defaults(f=cmd_anchor)
    p = sp.add_parser("sign"); p.add_argument("seal"); p.set_defaults(f=cmd_sign)
    p = sp.add_parser("verify"); p.add_argument("target"); p.add_argument("--file", nargs="*"); p.set_defaults(f=cmd_verify)
    p = sp.add_parser("history"); p.set_defaults(f=cmd_history)
    p = sp.add_parser("devices"); p.set_defaults(f=cmd_devices)
    p = sp.add_parser("backfill"); p.set_defaults(f=lambda a: __import__("rootzsign.backfill", fromlist=["run"]).run(a))
    for s in sp.choices.values():
        s.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    args.f(args)
