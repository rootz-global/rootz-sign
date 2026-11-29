"""The local record: ~/.rootz/sign (or ROOTZ_SIGN_HOME). Append-only ledger, seal bytes, receipts, profile."""
import datetime
import json
import os
from pathlib import Path

HOME = Path(os.environ.get("ROOTZ_SIGN_HOME") or Path.home() / ".rootz" / "sign")


def _p(*a):
    p = HOME.joinpath(*a)
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def now():
    return datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds")


def log(event, **fields):
    rec = {"ts": now(), "event": event, **fields}
    with open(_p("ledger.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec


def ledger():
    p = HOME / "ledger.jsonl"
    if not p.exists():
        return []
    return [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]


def key(seal_id):
    return seal_id.removeprefix("sha256:")


def save_seal(seal_id, data: bytes, meta: dict):
    _p("seals", key(seal_id) + ".bin").write_bytes(data)
    _p("seals", key(seal_id) + ".json").write_text(json.dumps(meta, indent=1, ensure_ascii=False), encoding="utf-8")


def load_seal(ref):
    """ref: full id, bare hex, or a unique prefix of at least 8 hex characters."""
    k = key(ref).lower()
    d = HOME / "seals"
    hits = [p for p in d.glob(k + "*.bin")] if d.exists() and len(k) >= 8 else []
    if len(hits) != 1:
        raise KeyError(f"no unique seal matches {ref!r} ({len(hits)} found)")
    meta = json.loads(hits[0].with_suffix(".json").read_text(encoding="utf-8"))
    return hits[0].read_bytes(), meta


def save_receipt(seal_id, receipt: dict):
    p = _p("receipts", key(seal_id) + ".rootz.json")
    p.write_text(json.dumps(receipt, indent=1, ensure_ascii=False), encoding="utf-8")
    return p


def load_receipt(ref):
    k = key(ref).lower()
    d = HOME / "receipts"
    hits = list(d.glob(k + "*.rootz.json")) if d.exists() and len(k) >= 8 else []
    if len(hits) != 1:
        raise KeyError(f"no unique receipt matches {ref!r}")
    return json.loads(hits[0].read_text(encoding="utf-8")), hits[0]


def receipts():
    d = HOME / "receipts"
    return [json.loads(p.read_text(encoding="utf-8")) for p in sorted(d.glob("*.rootz.json"))] if d.exists() else []


def profile():
    p = HOME / "profile.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def save_profile(prof):
    _p("profile.json").write_text(json.dumps(prof, indent=1, ensure_ascii=False), encoding="utf-8")
