"""Validation: evidence item by item, never a single 'valid'. Results: pass | fail | review | unknown | not-examined | not-claimed.

Claims discipline (corpid docs/LANGUAGE.md): a signature establishes who signed which bytes; authority, timing and
current status each need their own evidence; English on chain is 'text-parsed', never a structured Authorization;
historical validity and current permission are reported separately.
"""
import datetime
import hashlib
import re

from . import chain, seal as S

MONTHS = "january|february|march|april|may|june|july|august|september|october|november|december"
AUTH_RE = re.compile(rf"(0x[0-9a-fA-F]{{40}}) is authorized for (.+?) by (.+?) until ((?:{MONTHS})\s+\d{{1,2}},?\s+\d{{4}})", re.I)
NOT_PROVEN = [
    "who held or operated the signing device",
    "that the documents' contents are true or complete",
    "anything in the receipt's 'note' field",
    "the legal effect of this act in any jurisdiction",
]


def _iso(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.UTC).isoformat(timespec="seconds")


def _check(out, name, result, detail):
    out.append({"check": name, "result": result, "detail": detail})


def _ascii_runs(b, minlen=20):
    runs, cur = [], bytearray()
    for x in b + b"\x00":
        if 0x20 <= x < 0x7F:
            cur.append(x)
        else:
            if len(cur) >= minlen:
                runs.append(cur.decode())
            cur = bytearray()
    return runs


def _exec_success_topic():
    from eth_utils import keccak
    return "0x" + keccak(text="ExecutionSuccess(bytes32,uint256)").hex()


def verify(receipt: dict, files=(), current=True, hashes=()):
    """files: paths to hash here; hashes: [(name, sha256hex)] already hashed elsewhere (e.g. in the browser)."""
    out = []
    signer = receipt["signer"]
    seal_bytes = bytes.fromhex(receipt["seal_hex"].removeprefix("0x"))
    decoded = None

    # 1. the seal
    if hashlib.sha256(seal_bytes).hexdigest() != receipt["seal_id"].removeprefix("sha256:"):
        _check(out, "seal", "fail", "seal_id is not the SHA-256 of seal_hex")
    elif receipt.get("seal_kind") == "rzs2":
        try:
            decoded = S.decode(seal_bytes)
            if S.render(decoded) != receipt.get("seal_text"):
                _check(out, "seal", "fail", "seal_text differs from the exact decoding of the seal bytes")
            else:
                _check(out, "seal", "pass", f"{len(seal_bytes)} bytes decode to: {S.render(decoded)!r}. Meaning: {S.meaning(decoded, (receipt.get('authority') or {}).get('corporation', {}).get('legal_name'))}")
        except S.SealError as e:
            _check(out, "seal", "fail", f"not a valid rootz-sign/2 seal: {e}")
    else:
        same = seal_bytes.decode("utf-8", "replace") == receipt.get("seal_text")
        _check(out, "seal", "pass" if same else "fail",
               f"legacy text seal, {len(seal_bytes)} bytes, sha256 {receipt['seal_id'][7:23]}...; text matches bytes: {same}")

    # 2. documents
    docs = [(p, S.file_sha256(p)) for p in files] + [(n, h.lower()) for n, h in hashes]
    if not docs:
        _check(out, "documents", "not-examined", "no files supplied; supply them to check their hashes against the seal")
    for path, h in docs:
        if decoded and not decoded["manifest"]:
            ok = h in decoded["hashes"]
        elif decoded and decoded["manifest"]:
            m = receipt.get("manifest") or ""
            ok = hashlib.sha256(m.encode()).hexdigest() == decoded["hashes"][0] and any(l.startswith(h + "  ") for l in m.splitlines())
        else:
            ok = h in seal_bytes.decode("utf-8", "replace")
        _check(out, f"document {path}", "pass" if ok else "fail", f"sha256 {h} {'is' if ok else 'is NOT'} in the seal")

    # 3. proofs: anchors (read by block) and/or EIP-191 signature
    act_time = None
    for a in receipt.get("anchors", []):
        name = f"anchor {chain.CHAINS.get(a['chain_id'], {}).get('name', a['chain_id'])} block {a['block']}"
        try:
            tx, ts = chain.tx_in_block(a["chain_id"], a["block"], a["tx"])
            data = bytes.fromhex(tx["input"][2:])
            frm_ok = tx["from"].lower() == signer.lower()
            data_ok = data == seal_bytes
            st = None
            try:
                rc = chain.receipt(a["chain_id"], a["tx"])
                st = rc and rc.get("status")
            except chain.ChainError:
                pass
            res = "pass" if frm_ok and data_ok and st in ("0x1", None) else "fail"
            _check(out, name, res, f"tx {a['tx']} at {_iso(ts)}: from signer {frm_ok}; data equals seal {data_ok}; "
                                   f"status {st or 'not served by this reader'}; to {tx['to']}")
            if res == "pass":
                act_time = ts if act_time is None else min(act_time, ts)
            w = a.get("node_witness")
            if w and "error" not in w:
                from . import witness
                wr, wd = witness.check(w, a["tx"], signer, seal_bytes)
                _check(out, name + ": node witness", wr, wd)
            elif a["chain_id"] == 137:
                _check(out, name + ": node witness", "not-examined", (w or {}).get("error") or "no node witness in the receipt")
        except chain.ChainError as e:
            _check(out, name, "unknown", str(e))
    sig = receipt.get("signature")
    if sig and sig.get("value"):
        from eth_account import Account
        from eth_account.messages import encode_defunct
        rec = Account.recover_message(encode_defunct(primitive=seal_bytes), signature=sig["value"])
        _check(out, "signature (EIP-191)", "pass" if rec.lower() == signer.lower() else "fail", f"recovers to {rec}")
    if not receipt.get("anchors") and not (sig and sig.get("value")):
        _check(out, "proof", "fail", "the receipt carries neither an anchor nor a signature")

    # 4. authority as of the act
    auth = receipt.get("authority") or {}
    level = auth.get("level", 0)
    verb = decoded["verb"] if decoded else receipt.get("act")
    if decoded and decoded["for"] is None:
        _check(out, "authority", "not-claimed", "the seal says 'for self': no corporate authority is claimed (level 0)")
    elif decoded and verb == "timestamp":
        _check(out, "authority", "not-claimed", "timestamp makes no act or endorsement; authority is not needed")
    elif not auth.get("grant"):
        _check(out, "authority", "unknown", "no grant referenced in the receipt; corporate authority cannot be checked")
    else:
        _authority(out, auth, signer, decoded, act_time, receipt, current)

    # 5. revocation between grant and act
    if level >= 1 and not (decoded and (decoded["for"] is None or verb == "timestamp")):
        _check(out, "not revoked as of the act", "not-examined",
               "the root's acts between the grant and the act are not scanned in Phase 0 (port of corpid hello.js scan is Phase 1)")

    return {"checks": out, "authority_level": level, "act_time": _iso(act_time) if act_time else None,
            "not_proven": NOT_PROVEN}


def _authority(out, auth, signer, decoded, act_time, receipt, current):
    g, root = auth["grant"], auth.get("root") or {}
    root_addr = (root.get("address") or "").lower()
    if decoded and decoded["for"] and (decoded["for"][0] != root.get("chain_id") or decoded["for"][1].lower() != root_addr):
        _check(out, "authority", "fail", f"the seal names {S.for_text(decoded['for'])} but the receipt's root is {root}")
        return
    try:
        tx, gts = chain.tx_in_block(g["chain_id"], g["block"], g["tx"])
    except chain.ChainError as e:
        _check(out, "authority: grant", "unknown", str(e)); return
    problems = []
    if (tx["to"] or "").lower() != root_addr:
        problems.append(f"grant tx goes to {tx['to']}, not the root")
    if not tx["input"].startswith("0x6a761202"):
        problems.append("grant tx is not a Safe execTransaction")
    try:
        rc = chain.receipt(g["chain_id"], g["tx"])
        ok_exec = rc and rc["status"] == "0x1" and any(l["address"].lower() == root_addr and l["topics"][0] == _exec_success_topic() for l in rc["logs"])
        exec_note = "Safe ExecutionSuccess emitted" if ok_exec else "no successful Safe execution found"
        if not ok_exec:
            problems.append(exec_note)
    except chain.ChainError:
        exec_note = "receipt not served by this reader"
    texts = [t for t in _ascii_runs(bytes.fromhex(tx["input"][2:])) if signer.lower() in t.lower()]
    m = next((AUTH_RE.search(t) for t in texts if AUTH_RE.search(t)), None)
    if not m:
        problems.append("the grant's text does not name the signer in the form '<address> is authorized for ... until <date>'")
        _check(out, "authority: grant", "fail", "; ".join(problems)); return
    until = datetime.datetime.strptime(re.sub(r",", "", m.group(4)).title(), "%B %d %Y").replace(tzinfo=datetime.UTC) + datetime.timedelta(days=1)
    in_force = act_time is not None and gts <= act_time < until.timestamp()
    if act_time is None:
        problems.append("no anchored act time to judge the grant against")
    elif not in_force:
        problems.append(f"act at {_iso(act_time)} is outside the grant window {_iso(gts)} to {until.date()}")
    if problems:
        _check(out, "authority: grant", "fail", "; ".join(problems)); return
    _check(out, "authority: grant", "pass",
           f"root {root.get('address')} (chain {root.get('chain_id')}) executed grant tx {g['tx']} at {_iso(gts)} ({exec_note}); "
           f"names the signer; in force at the act ({_iso(act_time)}), until {m.group(4)}")
    _check(out, "authority: form and scope", "review",
           f"TEXT-PARSED English, not a structured Authorization (level {auth.get('level', 1)}). Scope as written: "
           f"\"authorized for {m.group(2)}\". Whether that covers '{decoded['verb'] if decoded else receipt.get('act')}' is for the recipient to judge.")
    if current:
        try:
            thr = int(chain.rpc(root["chain_id"], "eth_call", [{"to": root["address"], "data": "0xe75235b8"}, "latest"]), 16)
            _check(out, "root control (current reading)", "pass" if thr >= 1 else "unknown",
                   f"Safe threshold now {thr}. Owner signatures on the grant are not counted in Phase 0 (corpid hello.js does; Phase 1)")
        except Exception as e:
            _check(out, "root control (current reading)", "unknown", str(e))
