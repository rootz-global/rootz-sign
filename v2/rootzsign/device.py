"""Trezor adapter (trezorlib) with the app's own PIN pad, plus the review window the person reads before the device asks.

The PIN pad returns POSITIONS on a layout only the device shows, never the PIN. Nothing here stores or logs them.
The review window is a person's step: there is deliberately no flag to skip it.
"""
import sys
import time

TREZOR_ONE_DISPLAY = "hex-24"   # what a Trezor One shows for transaction data (see DESIGN 10a)


def _tk():
    import tkinter as tk
    return tk


def pin_pad(_req=None):
    tk = _tk()
    out = {"v": ""}
    w = tk.Tk(); w.title("rootz-sign: Trezor PIN"); w.attributes("-topmost", True)
    tk.Label(w, text="Look at your Trezor.\nClick the squares where your PIN digits appear on it.",
             font=("Segoe UI", 11)).grid(row=0, column=0, columnspan=3, padx=12, pady=8)
    shown = tk.StringVar(value="")
    tk.Label(w, textvariable=shown, font=("Segoe UI", 18)).grid(row=1, column=0, columnspan=3)
    for r, row in enumerate([[7, 8, 9], [4, 5, 6], [1, 2, 3]]):
        for c, n in enumerate(row):
            def press(n=n):
                if len(out["v"]) < 9:
                    out["v"] += str(n); shown.set("●" * len(out["v"]))
            tk.Button(w, text="•", width=6, height=3, command=press).grid(row=2 + r, column=c, padx=4, pady=4)
    def back():
        out["v"] = out["v"][:-1]; shown.set("●" * len(out["v"]))
    tk.Button(w, text="⌫", command=back).grid(row=5, column=0, pady=8)
    tk.Button(w, text="Unlock", command=w.destroy).grid(row=5, column=1, columnspan=2, pady=8, sticky="we")
    w.mainloop()
    return out["v"]


def review(title, lines, screens, ok_text="Send to my Trezor"):
    """Show the act in words and the screens the device will show. Returns True only if the person clicks ok."""
    tk = _tk()
    res = {"ok": False}
    w = tk.Tk(); w.title(title); w.attributes("-topmost", True)
    f = ("Segoe UI", 11); mono = ("Consolas", 11)
    r = 0
    for kind, text in lines:
        tk.Label(w, text=text, font=mono if kind == "mono" else (("Segoe UI", 12, "bold") if kind == "h" else f),
                 justify="left", anchor="w", wraplength=760).grid(row=r, column=0, columnspan=2, sticky="w", padx=14, pady=2)
        r += 1
    tk.Label(w, text="Your Trezor will show:", font=("Segoe UI", 12, "bold")).grid(row=r, column=0, columnspan=2, sticky="w", padx=14, pady=(12, 2)); r += 1
    for i, s in enumerate(screens, 1):
        tk.Label(w, text=f"{i}. {s}", font=mono, justify="left", anchor="w").grid(row=r, column=0, columnspan=2, sticky="w", padx=24); r += 1
    def ok():
        res["ok"] = True; w.destroy()
    tk.Button(w, text="Cancel", width=14, command=w.destroy).grid(row=r, column=0, pady=14)
    tk.Button(w, text=ok_text, width=22, command=ok).grid(row=r, column=1, pady=14)
    w.mainloop()
    return res["ok"]


class Trezor:
    def __init__(self, path):
        from trezorlib import tools
        from trezorlib.client import get_default_client
        self.n = tools.parse_path(path)
        self.path = path
        self.client = get_default_client("rootz-sign", button_callback=self._button, pin_callback=pin_pad)
        self.session = self.client.get_session()
        self.confirms = 0

    def _button(self, br):
        self.confirms += 1
        print(f"  device: confirm step {self.confirms}", file=sys.stderr, flush=True)

    def address(self):
        from trezorlib import ethereum
        return ethereum.get_address(self.session, self.n)

    def sign_tx(self, chain_id, nonce, gas_limit, to, data, max_fee, prio):
        from trezorlib import ethereum, definitions, messages, _rlp
        src = definitions.UrlSource()
        net = src.get_eth_network(chain_id)
        v, r, s = ethereum.sign_tx_eip1559(
            self.session, n=self.n, nonce=nonce, gas_limit=gas_limit, to=to, value=0, data=data, chain_id=chain_id,
            max_gas_fee=max_fee, max_priority_fee=prio, access_list=[],
            definitions=messages.EthereumDefinitions(encoded_network=net),
            supports_definition_request=True, definition_source=src)
        items = [chain_id, nonce, prio, max_fee, gas_limit, ethereum.decode_hex(to), 0, data, [], v, r, s]
        return b"\x02" + _rlp.encode(items)

    def sign_message(self, data):
        from trezorlib import ethereum
        return "0x" + ethereum.sign_message(self.session, self.n, data).signature.hex()


def decode_signed(raw: bytes):
    """Independent check of what the device returned: sender, chain, to, value, data."""
    from eth_account import Account
    from eth_account.typed_transactions import TypedTransaction
    from eth_utils import keccak
    from hexbytes import HexBytes
    tx = TypedTransaction.from_bytes(HexBytes(raw)).as_dict()
    to = tx["to"]
    to = ("0x" + bytes(to).hex()) if not isinstance(to, str) else to
    data = tx["data"]
    data = bytes(data) if not isinstance(data, str) else bytes.fromhex(data[2:])
    return {"hash": "0x" + keccak(raw).hex(), "sender": Account.recover_transaction(raw), "chain_id": tx["chainId"],
            "to": to, "value": tx["value"], "data": data}
