# rootz-sign/2 (Phase 0)

Seal a document, bind it to the chain with your hardware key in one act, keep the record, and let anyone (or their AI) check it.
Design: `../docs/DESIGN-v2.md`. Formats: `SPEC.md`.

Requires Python 3.11+ with `trezor` (trezorlib 0.20), `eth-account`, `eth-utils`, `hexbytes`. Run from this folder.

```
python -m rootzsign profile                                   who you sign for, at what level
python -m rootzsign seal report.pdf --act sign --label "..."  build the seal; shows meaning and what your Trezor will show
python -m rootzsign anchor <seal-id-prefix>                   review window -> PIN pad if locked -> 5 confirms on the Trezor
                                                              -> checked -> broadcast (Ethereum by default) -> read back by block -> receipt
python -m rootzsign verify <receipt-or-prefix> --file report.pdf
python -m rootzsign history
python -m rootzsign --json <any command>                      machine-readable, for an AI driving it
```

Record: `~/.rootz/sign/` (override with `ROOTZ_SIGN_HOME`): `ledger.jsonl` (append-only), `seals/`, `receipts/<id>.rootz.json`, `profile.json`.

Rules built in: the person reads the act in the review window and confirms on the device (there is no flag to skip either);
the signed transaction is decoded and checked before broadcast; `sign`/`acknowledge` for a corporation is refused unless the
profile holds a grant from that corporation's root; the validator reports evidence item by item and lists what is not proven.

Not in Phase 0: local web page, public validation tool (MCP + static page), Ledger, revocation scan and owner-signature count
(port of corpid `src/hello.js`), structured Authorizations.

Tests: `python tests/test_seal.py`.
