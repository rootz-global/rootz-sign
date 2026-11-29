"""The local page: http://127.0.0.1:4330  (python -m rootzsign page)

Bound to 127.0.0.1 only. Host header must be 127.0.0.1/localhost on this port. Every POST must carry the header
'X-Rootz-Sign: 1' and a same-origin Origin, so another website open in the browser cannot trigger acts here.
Documents are hashed in the browser and never sent to this server; only names and hashes are.
The Trezor path launches the same CLI (review window, PIN pad, device confirms); the person still confirms twice.
"""
import json
import os
import subprocess
import sys
import threading
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import acts, chain, seal as S, store, verify as V

PORT = int(os.environ.get("ROOTZ_SIGN_PORT", "4330"))
WEB = Path(__file__).with_name("web")
HOSTS = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
JOBS = {}


def _history():
    rows = []
    for r in store.receipts():
        a = sorted(r.get("anchors", []), key=lambda x: x["block_time"])
        label = ""
        if r.get("seal_kind") == "rzs2":
            label = S.decode(bytes.fromhex(r["seal_hex"][2:]))["label"]
        rows.append({"seal_id": r["seal_id"], "act": r.get("act"), "label": label, "note": r.get("note") or "",
                     "files": r.get("files", []), "signer": r["signer"], "device": (r.get("device") or {}).get("kind"),
                     "level": (r.get("authority") or {}).get("level", 0), "kind": r.get("seal_kind"),
                     "anchors": [{**x, "chain": chain.CHAINS.get(x["chain_id"], {}).get("name")} for x in a],
                     "first_time": a[0]["block_time"] if a else None,
                     "signature": bool((r.get("signature") or {}).get("value"))})
    rows.sort(key=lambda x: x["first_time"] or "9999", reverse=True)
    return rows


def _pending():
    have = {r["seal_id"] for r in store.receipts()}
    out, seen = [], set()
    for e in reversed(store.ledger()):
        if e["event"] == "sealed" and e["seal_id"] not in have and e["seal_id"] not in seen:
            seen.add(e["seal_id"])
            try:
                b, meta = store.load_seal(e["seal_id"])
                out.append({"seal_id": e["seal_id"], "ts": e["ts"], **meta, "bytes": len(b), "seal_hex": "0x" + b.hex(),
                            "device_preview": S.device_preview(b)})
            except KeyError:
                pass
    return out[:20]


def _state():
    p = store.profile()
    a = p.get("authority") or {}
    return {"profile": {"signer": p.get("signer"), "device": p.get("device"), "level": a.get("level", 0),
                        "corporation": (a.get("corporation") or {}).get("legal_name"),
                        "root": a.get("root"), "grant": a.get("grant")},
            "history": _history(), "pending": _pending(),
            "events": store.ledger()[-15:][::-1],
            "jobs": {k: v for k, v in JOBS.items()}}


def _job(fn, *a):
    jid = uuid.uuid4().hex[:10]
    JOBS[jid] = {"status": "running"}

    def run():
        try:
            JOBS[jid] = {"status": "done", "result": fn(*a)}
        except Exception as e:
            JOBS[jid] = {"status": "error", "error": str(e)}
    threading.Thread(target=run, daemon=True).start()
    return jid


def _seal(body):
    files = [(f["name"], f["sha256"].lower()) for f in body["files"]]
    sid, b, meta = acts.make_seal(store.profile(), files, body["act"], body.get("for") or "profile", body.get("label") or "")
    return {"seal_id": sid, "bytes": len(b), "seal_hex": "0x" + b.hex(), **meta, "device_preview": S.device_preview(b)}


def _precheck(body):
    """Before a browser wallet pays for anything: is this signer allowed to send this seal?"""
    b, meta = store.load_seal(body["seal_id"])
    acts.authority_for(store.profile(), S.decode(b), body["signer"])
    return {"ok": True, "seal_hex": "0x" + b.hex(), "meaning": meta["meaning"]}


def _trezor(body):
    cmd = [sys.executable, "-m", "rootzsign", "--json", "anchor", body["seal_id"].removeprefix("sha256:")[:16],
           "--chain", str(int(body.get("chain", 137)))]
    p = subprocess.run(cmd, cwd=str(Path(__file__).parent.parent), capture_output=True, text=True, timeout=1200)
    try:
        return json.loads(p.stdout)
    except json.JSONDecodeError:
        raise RuntimeError((p.stdout + p.stderr).strip()[-600:])


def _verify(body):
    r, _ = store.load_receipt(body["seal_id"])
    return V.verify(r, hashes=[(f["name"], f["sha256"]) for f in body.get("files", [])])


class H(BaseHTTPRequestHandler):
    server_version = "rootz-sign"

    def log_message(self, *a):
        pass

    def _send(self, code, obj=None, ctype="application/json", raw=None, extra=None):
        data = raw if raw is not None else json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("content-type", ctype)
        self.send_header("cache-control", "no-store")
        self.send_header("x-content-type-options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _host_ok(self):
        return self.headers.get("host", "") in HOSTS

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, {"error": "bad host"})
        if self.path in ("/", "/index.html"):
            # No CSP header: a strict policy can stop wallet extensions (MetaMask) from injecting their provider.
            # The page loads nothing from outside this server.
            return self._send(200, raw=(WEB / "index.html").read_bytes(), ctype="text/html; charset=utf-8")
        if self.path == "/api/state":
            return self._send(200, _state())
        if self.path.startswith("/api/job/"):
            return self._send(200, JOBS.get(self.path.rsplit("/", 1)[1], {"status": "unknown"}))
        if self.path.startswith("/api/receipt/"):
            try:
                r, p = store.load_receipt(self.path.rsplit("/", 1)[1])
            except KeyError as e:
                return self._send(404, {"error": str(e)})
            return self._send(200, r, extra={"content-disposition": f'attachment; filename="{p.name}"'})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._host_ok() or self.headers.get("x-rootz-sign") != "1" or \
                self.headers.get("origin") not in {f"http://{h}" for h in HOSTS}:
            return self._send(403, {"error": "refused: requests must come from this page"})
        try:
            body = json.loads(self.rfile.read(int(self.headers.get("content-length", "0") or 0)) or b"{}")
            route = self.path
            if route == "/api/seal":
                return self._send(200, _seal(body))
            if route == "/api/precheck":
                return self._send(200, _precheck(body))
            if route == "/api/anchor-trezor":
                return self._send(200, {"job": _job(_trezor, body)})
            if route == "/api/record-anchor":
                return self._send(200, {"job": _job(lambda b: {"anchor": acts.record_external_anchor(
                    b["seal_id"], int(b["chain"]), b["tx"], b["signer"], {"kind": "metamask", "display": "wallet"})[0]}, body)})
            if route == "/api/record-signature":
                p = acts.record_external_signature(body["seal_id"], body["signer"], body["signature"], {"kind": "metamask", "display": "wallet"})
                return self._send(200, {"receipt": str(p)})
            if route == "/api/verify":
                return self._send(200, _verify(body))
            return self._send(404, {"error": "not found"})
        except (acts.ActError, S.SealError, KeyError, ValueError) as e:
            return self._send(400, {"error": str(e)})


def run(open_browser=True):
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    url = f"http://127.0.0.1:{PORT}/"
    print(f"rootz-sign page on {url}  (Ctrl+C to stop)", flush=True)
    if open_browser:
        webbrowser.open(url)
    srv.serve_forever()
