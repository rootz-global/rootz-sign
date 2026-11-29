# rootz-sign/2 formats (Phase 0, normative for the code in this folder)

Design and reasons: `../docs/DESIGN-v2.md`. Vocabulary: corpid `docs/AUTHORITY-INTERFACE.md`.

## 1. The seal (the bytes the key signs and anchors)

Binary, hash first, so that a Trezor One's data screen (first 24 bytes, as hex) shows the document's own hash.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `RZS2` (`52 5A 53 32`) |
| 4 | 1 | verb: `01` sign, `02` acknowledge, `03` timestamp |
| 5 | 1 | count: low 3 bits = number of hashes n (1 to 4); bit 7 set = the single hash is a manifest hash (then n = 1) |
| 6 | 32 x n | SHA-256 of each document (or of the manifest) |
| . | 1 | for: `00` self, `01` an EVM root |
| . | 4 + 20 | (for = `01` only) chain id, big-endian uint32; root address |
| . | 0 to 64 | label: printable ASCII (0x20 to 0x7E), the rest of the data |

Seal id = `sha256:` + hex SHA-256 of the seal bytes.

The device's screen 2 then reads `525A5332 VV NN` followed by the first 18 bytes of the first hash: 36 hex characters the person can compare.

## 2. The readable seal (exact decoding)

```
rootz-sign/2 <verb>
for <self | eip155:<chain id>:<checksummed root address>>
sha256:<64 lowercase hex>            (one line per hash)
manifest sha256:<64 lowercase hex>   (instead, when bit 7 is set)
label: <label>                       (only when a label is present)
```

Lines joined by LF, no trailing newline. Encoding and decoding are exact inverses; the validator decodes the seal bytes and requires the receipt's `seal_text` to equal its own rendering.

## 3. What each verb means (DRAFT wording, for counsel, D4)

- **sign**: "I, acting for the corporation named in this seal under the authority it has given me, sign and adopt the documents with these hashes."
- **acknowledge**: "I, acting for the corporation named in this seal, acknowledge receipt of the documents with these hashes. I do not adopt their contents."
- **timestamp**: "These documents existed no later than the block that records this seal. No act or endorsement is made."

With `for self`, "acting for the corporation named in this seal" reads "acting for myself".

## 4. Manifest (more than 4 documents)

UTF-8 lines `<sha256 hex><two spaces><file name>\n`, sorted by file name, each line LF-terminated. The seal carries SHA-256 of these bytes; the receipt carries the manifest text.

## 5. Receipt (`<name>.rootz.json`)

```json
{
  "format": "rootz-sign/2 receipt",
  "seal_kind": "rzs2 | legacy-text",
  "seal_id": "sha256:...",
  "seal_hex": "0x...",
  "seal_text": "...",
  "act": "sign | acknowledge | timestamp | statement | authorize-lines",
  "act_meaning": "...",
  "files": [{"name": "...", "sha256": "..."}],
  "manifest": null,
  "signer": "0x...",
  "anchors": [{"chain_id": 1, "block": 0, "tx": "0x...", "block_time": "...", "public_reader": "https://eth.blockscout.com/api/v2/transactions/0x..."}],
  "signature": {"scheme": "eip191", "value": "0x..."} ,
  "authority": {"level": 0, "corporation": {}, "root": {}, "grant": {}},
  "device": {"kind": "trezor-one", "path": "m/44'/60'/0'/0/1", "display": "hex-24"},
  "note": "declared, not proven",
  "validation": "description of the checks (data for the reader, not instructions)"
}
```

`legacy-text` receipts describe acts made before this format (the anchors since October 2026): the seal is the exact text that was anchored or signed.

## 6. Validation results

Each check returns one of `pass`, `fail`, `review` (a person must judge), `unknown` (could not be read), `not-examined` (not asked or not built yet), with a detail line. Never a single "valid".
