# rootz-sign v2: design (draft 3, 2026-11-29)

Status: DRAFT. Decisions D1, D2 and the name are Steven's (2026-11-29). D3 waits on a spike; D4 to D6 are open. Nothing is built yet.

Read first: corpid `docs/AUTHORITY-INTERFACE.md` (vocabulary: Root, Identity, Rivet, Authorization, Scope, As-of) and `docs/LANGUAGE.md` (claims discipline). This design uses their words with their meanings.

## 1. What we are building, and what signing means

**The easy button.** A small app beside any AI (ChatGPT in a browser, Claude in VS Code). Pick a file. The app hashes it and shows, in plain words, what you are about to sign and for whom. You confirm once on your hardware wallet. One transaction from your key binds the act to the chain, and the block number is recorded. You get a small receipt. Anyone can later upload the file and the receipt to any AI, which checks them with a public validation tool. The app keeps a record of everything you have signed.

Steven (2026-11-29): "an application that runs locally that can sign, produce the proper output, and then can be easily validated by uploading the file into an AI ... It should keep a record of what's been done." "We need to be efficient in the amount of information we request signing on the blockchain ... The last transaction we did required almost 20 button pushes on my Trezor." "Be careful with your LLM models that don't understand what it means to sign a document. Remember, no one has a corp ID authority. So this is not something that's really ever been done properly before."

**Signing is not hashing.** Four different things get confused, and this product must keep them apart:

| Evidence | Proves | Does not prove |
|---|---|---|
| A hash on chain | These exact bytes existed no later than this block | Who meant anything by it |
| A signature by a key | This key signed these bytes | Who held the key; that a company stands behind it |
| The act stated in the signed bytes | What the signer declared they were doing (signing, acknowledging, timestamping) and for whom | That they had the right to |
| An Authorization in force at that moment | The corporation, through its own root, allowed this signer to do this kind of act then | Who physically held the device; that the document's contents are true |

A corporate signature needs all four. A timestamp needs only the first. The previous draft of this design reduced the seal to file hashes and lost the act and the "for whom"; that would have turned a corporate signature into a timestamp. The seal below keeps them, in a few bytes.

**Why it has not been done properly before.** Companies sign documents with e-signature services that attest a person clicked, not that the corporation authorized that person for that act at that moment. Corporate authority today lives in board minutes and org charts that a recipient cannot check. CorpID's position is that the corporation creates its own digital name and root, and authorizes signers from that root, on chain, so that "who authorized it" is checkable by anyone as of the moment of the act. No company, Rootz included, has that fully built yet (section 3). This product is where that authority gets used, one signed act at a time.

Relationship to Desktop V6: the data wallet remains the rich, encrypted, shareable document and the long-term home. This is the easy button first. It stays small and separate (D1), writes receipts V6 can import and show, and uses the same chain, node, Identity and rivet model (V6 `packages/identity-provider` already does rivet add/remove), so V6 can bundle it later.

Non-goals: custody, key export, server-side signing (corpid DECISIONS-v1.5.md:167), access control (position H10a). We do not issue identities; the owner creates them and the corporation authorizes them.

## 2. Decisions

- **D1. Standalone small app, not inside V6.** Steven, 2026-11-29. Amend corpid AUTHORITY-INTERFACE.md (V2 "local signing", lines 252, 306) to say the tool is rootz-sign v2, callable from V6.
- **D2. The signed bytes are readable text with a fixed header, kept short.** Steven chose readable text + header, then set efficiency as a requirement. Section 4.
- **D3. Language: spike both first.** Python (trezorlib, proven) vs Node (`@trezor/connect`, `@ledgerhq/hw-app-eth`). Section 10.
- **Name and home: a new version of rootz-sign.** "It really is a new version; let's move the estate forward." Branch `v2` of `rootz-global/rootz-sign`. v1 (Ed25519 key published in DNS) remains a signer type for personal and domain signing.
- **D4 (open). The verbs and their meanings** (section 4). Wording to be reviewed by counsel before any customer uses `sign`.
- **D5 (open). Whether the D44 grant should be reissued** as a structured Authorization with a title and an explicit scope for signing documents (section 3). Needs the D36 Safe at 2 of 3.
- **D7 (open, after the spike). The bytes the device handles:** ASCII seal (readable on an explorer, unreadable as hex on a Trezor One) or a compact binary encoding of the same fields (the file hash appears verbatim on the device). Section 5a.
- **D6 (open). The Ledger tonight:** a new Safe grant to the Ledger key, or a delegation from D44 (precedent: D44 to 0x3f07 on 2026-07-18), or the Identity route (section 3, step 3).

## 3. Authority: where we are, and how this moves it forward

The chain we used for the MassTech RFI, stated honestly in CorpID's terms:

```
Legal anchor   Rootz Corp., Delaware 3246351; SEC CIK 0002143583; the D36 address is the
               SEC-registered DBA digital name                       [legal, public record]
Root           D36 Safe 0xD36A...1664 on Ethereum, 2 of 3 owners     [crypto, checkable]
Grant          Safe tx 0x0b3a642b... (17 Jul 2026): "The wallet 0xD447... is authorized
               for secure messages by Rootz corp. until july 17 2027"
               -> English on chain: TEXT-PARSED, never counted as a structured Authorization
               -> no title; scope "secure messages", which a recipient may or may not read
                  as covering "signing an RFI response"
Subject        0xD447... a bare key on a Trezor (in CorpID terms a rivet, not an Identity)
Act            EIP-191 signature + Polygon anchor                    [crypto, checkable]
```

That is real and checkable today, and better than anything an e-signature service gives. It also falls short of CorpID's own contract in three ways, and the validator must say so rather than paper over them: the grant is text-parsed; its scope does not name signing documents; and it binds a device key, so a new device (the Ledger tonight) needs a new grant.

The product works at whatever level a signer has, says which level it is, and offers the next step:

| Level | What the signer has | What the receipt can show | Who is here |
|---|---|---|---|
| 0. Self | A key, no corporation | "Signed by this key." Corporate authority: none claimed | Any new user, day one |
| 1. Text grant | The corporation's root sent an English grant to the key | Authority: text-parsed, root and threshold checked, scope as written | Rootz today |
| 2. Structured Authorization | A machine-readable Authorization (subject, title, scope, period) from the root | Authority: structured, scope matched to the act, as of the block | Next (corpid E1/E3) |
| 3. Identity with rivets | The Authorization names the person's Identity; the Trezor and the Ledger are rivets of it | As level 2, and the device can change without a new corporate grant | Target (AUTHORITY-INTERFACE §1.2, §3.4) |

Moving forward means: ship level 0 and level 1 now (that is where every real user is), make the validator report the level honestly, and use this product to build levels 2 and 3 rather than waiting for them. Concretely: the `authorize` act in this app becomes the way a root issues a structured grant (Phase 3), which is corpid's unbuilt E1.

## 4. The seal: what the key signs

The **seal** is the exact byte string the key signs and anchors. It carries the act, for whom, and the documents. Nothing else:

```
rootz-sign/2 sign
for corp:rootz:0xD36AAf65a91bB7dc69942cF6B6d1dBa4Ef171664
sha256:98ad0ea7ec73926de6fbcd0ec60b7b31d53b123270d36aa9769c48463d9a46e0
sha256:ae7a3f18774f5c318d0869a2cd0b71f1fc75aae2e899a10bf26a9cd26c75f05f
MassTech RFI 2027-JAII-02
```

245 bytes, instead of 865. Rules:

- **Line 1, the act:** `rootz-sign/2 <verb>`. Each verb has one published meaning, in full words, in this spec (D4). The app shows the full sentence before the device asks; the receipt carries it; the validator regenerates it from the verb, so the short form and the long form cannot drift.
  - `sign`: "I, acting for the corporation named below under the authority it has given me, sign and adopt the documents with these hashes."
  - `acknowledge`: "I, acting for the corporation named below, acknowledge receipt of the documents with these hashes. I do not adopt their contents."
  - `timestamp`: "These documents existed by this block. No act or endorsement is made."
  - Later, with corpid E1/E2: `authorize`, `revoke`.
- **Line 2, for whom:** `for <corporate digital name>` (corpid form `corp:<slug>:<root address>`), or `for self` at level 0. It is in the signed bytes because "on behalf of" is part of the intent, and one key can be authorized by more than one corporation.
- **Then 1 to 4 lines** `sha256:<64 lowercase hex>`, one per document. More than 4 documents: one hash of a manifest (sorted `sha256  name` lines, LF-terminated), carried in the receipt.
- **Then at most one label line**, up to 64 printable ASCII characters. It is public forever; the app warns against personal data and lets you leave it out.
- ASCII, LF between lines, no trailing newline. Id = `sha256:` + SHA-256 of the seal bytes.

**What is deliberately not in the seal**, because the chain already proves it:

| Fact | Where it comes from |
|---|---|
| Who signed | The transaction's sender, or EIP-191 recovery |
| When | The block's timestamp ("no later than") |
| The Authorization relied on | The root's grant transaction, read on chain; the receipt points to it |
| File names, a long description | The receipt (declared, not proven) |

Derived facts never enter signed bytes (AUTHORITY-INTERFACE §3.7).

## 5. One act on the device

**Default: one anchor transaction** from the signer key to itself, value 0, data = the seal bytes, on Polygon. A transaction is already signed by the key, so it is the signature and the timestamp at once: one confirmation sequence, about 0.01 to 0.02 POL.

- The Trezor shows the recipient, amount and fee, and the data as a size and hex. **The person reads the act in the app's window** (the full sentence, for whom, the file names and hashes), opened at the moment the device asks. To measure in the spike: the exact screens and button presses on the Trezor One.
- **Optional: a message signature** (EIP-191 `personal_sign` over the seal) when no chain write is wanted. The Trezor One shows the seal's own text (245 bytes is a few screens; it refuses more than 1024).
- `authorize` lines for keys keep their existing form (Rootz-ASK `orders/deploy/anchor-lines.mjs:27`, verified by `orders/packages/verifier/src/anchor.ts:31-71`).

## 5a. Using the device: what a Trezor One person can and cannot see

Steven (2026-11-29): "I have been unlocking the trezor using the trezor app to supply the unlock request. Can your app ask for the pin pad?" and "On the trezor I just see hex. There is really no way for me to know what I sign at the time of signing ... I have a Trezor Model One."

**Unlock: the app draws the PIN pad.** A Trezor One shows its scrambled digits only on its own screen. The host shows a blank 3x3 grid; the person clicks the positions that match the digits on the device; the app sends the positions (trezorlib `pin_callback` on `PinMatrixRequest`; `@trezor/connect` `ui-request_pin`). The host never learns the PIN, because the layout changes on every request. The app keeps no PIN, logs no positions, and never asks the AI to enter one. Trezor Suite is no longer needed to unlock. Passphrase (Steven has none) is a later addition.

**Signing: the device does not show meaning.** On a Trezor One, transaction data (and, in Steven's experience, our messages) appear as hex. So the honest description of what the device confirms is: this key, this recipient, this amount, this fee, these bytes. The meaning (the act, for whom, which documents) can only be read on the host. That puts the host app in the trust path, and the design says so instead of hiding it:

1. **The app is where the person reads; the device is where the person authorizes.** At the moment the device asks, the app's window shows the act in full words, for whom, the file names and their hashes, and a picture of the screens the device is about to show, in the same hex, page by page.
2. **Make what the device shows comparable.** If the seal is ASCII text, the device shows the hex of the letters ("98ad" appears as "39386164"), which no person can compare. The spike tests a compact binary encoding of the same fields, so that the file hash appears on the device verbatim and the person can match its first characters against the file's hash in the app. The readable seal (section 4) stays the meaning; the binary form, if chosen, is a lossless encoding of it, decoded identically by app and validator. Decided after the spike by press count and comparability (D7).
3. **Few screens.** Fewer bytes on the device means fewer presses and a check the person will actually do. Target: the whole act in about five presses.
4. **Record the quality of the control.** The receipt states what the device could display (`device.display: "hex"` for a Trezor One) and that the person read the act on the host. The validator reports it as a measurement ("the signer's device showed hex; the act was read on the signing app") rather than implying the device confirmed the words. Better devices raise the grade: Trezor Model T / Safe 3 / Safe 5 and Ledger with clear signing can show text or typed fields (EIP-712); each device adapter declares what it can display, and the receipt records it.
5. **Later: a second screen.** The app can show a QR code of the seal so the person checks it on their phone against the public validation page before pressing confirm. This removes the single-host trust for people who want it.

## 6. The receipt

A small JSON file that travels with the document (`<file>.rootz.json`), part of the Receipts family ("Logs are for IT. Receipts are for AI."). It is written as description, not as instructions to the reader's AI, so that an AI ingesting it treats it as data:

```json
{
  "format": "rootz-sign/2 receipt",
  "act": "sign",
  "act_meaning": "I, acting for the corporation named below under the authority it has given me, sign and adopt the documents with these hashes.",
  "for": "corp:rootz:0xD36AAf65a91bB7dc69942cF6B6d1dBa4Ef171664",
  "seal": "rootz-sign/2 sign\nfor corp:rootz:0xD36A...\nsha256:98ad...\nsha256:ae7a...\nMassTech RFI 2027-JAII-02",
  "seal_b64": "...",
  "seal_id": "sha256:...",
  "files": [{"name": "MassTech-AI-Challenge-Concept-Paper.pdf", "sha256": "98ad..."}, {"name": "Attachment-A-Signed.pdf", "sha256": "ae7a..."}],
  "signer": "0xD447EB21E0845B85410bA307D0F9FD7D58Eb44A0",
  "anchor": {"chain_id": 137, "block": 0, "tx": "0x...", "block_time": "..."},
  "signature": null,
  "authority": {
    "level": 1,
    "corporation": {"legal_name": "Rootz Corp.", "jurisdiction": "US-DE", "registry_id": "3246351"},
    "root": {"chain_id": 1, "safe": "0xD36AAf65a91bB7dc69942cF6B6d1dBa4Ef171664"},
    "grant": {"chain_id": 1, "tx": "0x0b3a642b53a932272d9e101958ba946aa8d88289f57dbda3520a4d58e9aa3f9d", "block": 25555068, "form": "text-parsed"}
  },
  "validation": "The validator reads Polygon block <block>, finds transaction <tx>, and compares its sender and data with signer and seal; hashes each file; reads the grant on Ethereum and checks it as of the block's date. Tools: <MCP tool>, <static page>, rootz-sign verify.",
  "note": "optional longer description; declared, not proven",
  "device": {"kind": "trezor-one", "path": "m/44'/60'/0'/0/1"}
}
```

`seal_b64` is there because copying text between tools has already changed bytes on us (CRLF, a byte-order mark). The validator refuses a receipt whose `seal` and `seal_b64` differ.

## 7. Validation by any AI

The person, or the counterparty, uploads the file and its receipt to an AI. The AI calls the validation tool. Three forms, one source, one set of test vectors: a **public MCP tool and HTTPS endpoint** (beside our other `global.rootz.*` servers); a **single static page** (drop the file and the receipt; it hashes in the browser and reads the chain itself); and the **CLI** (`rootz-sign verify`).

**The tool reports evidence; the recipient decides** (corpid LANGUAGE.md). It never answers "valid" or "verified". It answers, item by item, what is proven, what is not, and what was not examined. Its answer is shaped so that an AI repeating it cannot honestly shorten it to "this is signed by Rootz":

1. **Documents.** Each file's SHA-256 is in the seal (or sealed manifest). Files not supplied: "not examined", not "failed".
2. **Seal.** `seal` equals `seal_b64`, it parses, the verb is known, and its meaning is restated in full.
3. **Proof.** Anchor: block read by number, transaction from `signer`, data exactly the seal. And/or signature: EIP-191 recovers to `signer`.
4. **Authority, as of the block.** The level (0 to 3). For level 1+: the grant succeeded on the named root (`execTransaction` with `ExecutionSuccess`, distinct owners at or above the threshold), names the signer, and was in force at the block's date. Its form (text-parsed or structured). Whether its scope covers the verb: structured scope is matched; text-parsed scope is quoted verbatim and marked "for the recipient to judge".
5. **Not revoked as of the block.** The root's acts between the grant and the block, scanned for anything touching the key, with coverage reported. Revocation after the block does not undo the act (AUTHORITY-INTERFACE §3.6), and is reported separately as current status.
6. **Not proven, always listed:** who held the device; that the documents' contents are true; anything in `note`; the legal effect of the act in any jurisdiction.

Historical validity and current permission are reported on different lines. A valid old signature is never presented as current authority.

## 8. The application

```
rootz-sign v2 (one small install)
├─ core: hash, seal, receipt, verify
├─ CLI: every command, --json on all (the AI's interface)
├─ local page: 127.0.0.1 only, Host-checked (the person's view)
├─ device adapters: one small process per wallet type, JSON over stdio
│    trezor (Trezor One today)   ledger (to test at home)   v1 Ed25519 key
└─ record: ~/.rootz/sign/
     ledger.jsonl     append-only: hashed, sealed, shown, awaiting-device, signed, broadcast, confirmed, verified
     receipts/        one receipt per act
     seals/<id>       exact seal bytes
     profile.json     who I sign for: corporation, root, grant, level
```

```
rootz-sign profile                                     who you sign for, at what level, and the next step up
rootz-sign seal <file>... --act sign [--label "..."]   hash, build the seal, show the full sentence, size and cost
rootz-sign anchor <seal-id>                            the app window shows the act; device confirm; decode and check;
                                                       broadcast; read back by block; write the receipt
rootz-sign sign <seal-id>                              optional EIP-191 signature instead of or as well as the anchor
rootz-sign verify <file>... --receipt <r.json>
rootz-sign import <request.json>                       a request from another AI or person becomes a draft
rootz-sign history [--json]
rootz-sign devices
rootz-sign page
```

The AI's part: run `seal`, explain the act, run `anchor` up to `awaiting-device`, then read back, verify and send the receipt. The person's part: read the act in the app window and confirm on the device. The app refuses `--act sign` with `for corp:...` when the profile has no grant from that corporation's root, and offers `for self` or `timestamp` instead. It never lets an AI choose the verb silently: the verb is shown in full words and is part of what the person confirms.

Day one: backfill the record with the acts already made (B6, device anchor, E1A, hello world, MassTech RFI), each labelled with the level it actually had.

## 9. What we already have (reuse map)

| Part | Where |
|---|---|
| Vocabulary and claims discipline | corpid `docs/AUTHORITY-INTERFACE.md`, `docs/LANGUAGE.md` |
| Readable, labelled signed bytes; "signing is an act a person takes"; levels that state what they do not establish; validity at signing time | rootz-sign v1 `lib/canonical.mjs:114-124`, `cli.mjs:9-14`, `lib/proof.mjs:35-60`, `lib/verify.mjs:107-127` |
| Statement package and a working verifier (signature; Safe grant decode, owners at threshold; revocation scan with coverage; anchor read by block; declared-not-proven list) | corpid origin/main `public/hello/statement.json`, `src/hello.js` |
| Text-parsed grant reading | corpid `src/root-history.js:72-108` |
| Authorize lines, their parser; as-of authority with `transaction-calldata` hops | Rootz-ASK `orders/deploy/anchor-lines.mjs:27`, `orders/packages/verifier/src/anchor.ts`, `packages/authority/src/index.ts:85-159` |
| Identity with rivet add/remove | V6 `packages/identity-provider` |
| Trezor transaction and message signing that worked | PC scratchpad `rfi_anchor.py`, `rfi_sign.py`; Rootz-ASK `pc/acceptance/officer-hello-2026-10-11/anchor/s7_sign.py` |
| Size check and recover-before-record | therecord `recorder/tools/authorize_recorder_key.mjs:17,31,49` |
| Append-only ledger with content-addressed files | Rootz-ASK `pc/cc-receipts/cc-receipts.mjs` |
| Local page on 127.0.0.1 with Host check | rootz-librarian `dashboard/serve.py:109-121` |

Missing everywhere: a direct hardware-wallet driver (corpid and V6 reach the Trezor only through MetaMask), a record of signed acts, a CLI for this act, structured on-chain Authorizations (corpid E1 to E3, "not built").

## 10. Plan

- **Spike (D3), about an hour, Trezor connected.** Node: `@trezor/connect` over Node USB (no Trezor Suite), and an install check of `@ledgerhq/hw-app-eth` + `hw-transport-node-hid`. Python: trezorlib, and a Ledger library install check. On the Trezor: read the D44 address, then send one 245-byte seal as a test transaction (Steven confirms and counts the screens). Compare install size, Trezor One PIN handling, and the press count. Steven picks.
- **Phase 0.** The spec (seal, verbs, receipt, request) with test vectors from the real events. CLI `profile`, `seal`, `anchor`, `sign`, `verify`, `history`, `devices`, `import` with the Trezor adapter. Backfill. Done when: a new request goes seal, anchor, verify, receipt with no hand-written script, and the validator reports Rootz as level 1, text-parsed, scope "secure messages", for the recipient to judge.
- **Phase 1.** Local page (file picker, the act in words, one button, history). Static validation page. Public MCP validation tool.
- **Phase 1b, MetaMask (Steven, 2026-11-29: "we could also do a use case with a MetaMask transaction ... we can verify the signing of it").** A browser signer through the local page: the same seal bytes, sent by MetaMask (`eth_sendTransaction` to self, value 0, data = seal) and/or signed (`personal_sign`). No grant exists for a MetaMask key, so it signs `for self` (level 0) or `timestamp`; the validator must report "not-claimed" for authority. This is the test that the levels work and that any EIP-1193 wallet can be a signer. Receipt `device.kind: "metamask"`, `device.display`: what MetaMask shows (it decodes UTF-8 data and shows hex for binary; to be recorded).
- **Phase 2 (Ledger, after Steven is home, about 2026-12-09).** Ledger adapter on the same vectors. Decide D6.
- **Phase 3, authority forward.** `authorize` act: the root issues a structured Authorization (subject, title, scope, period) on chain, which is corpid E1; validator level 2. Decide D5 and reissue the D44 grant if Steven chooses. `init` for a new company; a second company's test instance with nothing Rootz-specific hardcoded; installer.
- **Phase 4.** Identity with rivets (level 3), `revoke` (E2), V6 import and data-wallet packaging.

## 10a. Spike results (2026-11-29, Trezor One "sks1", fw 1.13.1, Windows 11)

Nothing was broadcast; every signature was made and thrown away. Script: PC scratchpad `spike_trezor.py`.

| Test | Bytes | Device confirms (Steven's count / button requests logged) |
|---|---|---|
| Unlock with the app's own PIN pad (Tk 3x3 grid, trezorlib `pin_callback`) | n/a | Worked first time; the Trezor Suite app was not needed |
| 1. EIP-191 message, ASCII seal | 245 | 8 confirms / 9 requests (the hello world at 865 bytes took about 20) |
| 2. Transaction to self, 0 POL, data = ASCII seal | 245 | 5 confirms / 5 requests, including amount and fee |
| 3. Transaction to self, 0 POL, data = binary seal (hash first) | 90 | 5 confirms / 5 requests |

Findings:

- **The default act (one transaction) costs 5 confirms, whatever the data length.** The Trezor One shows a fixed preview of transaction data, so on a transaction, length changes neither the presses nor what the person can check. The message path grows with length (about one confirm per 30 bytes).
- **The PIN pad belongs in the app.** Steven no longer needs Trezor Suite to unlock.
- **Python (trezorlib 0.20.2): everything worked**, unlock included. The venv with the Trezor and Ledger libraries (`ledgereth` 0.10, `ledgerblue`, `hidapi`) is 99 MB.
- **Node (`@trezor/connect` 10.0.1): could not reach the device.** `init` succeeded, then `Transport_Missing` with `NodeUsbTransport`, even with the native `usb` package added. It probably needs Trezor Bridge or a WinUSB driver on Windows, which is the install friction a third party would hit. Its dependencies are 220 MB, and the Ledger Node HID transports are now deprecated in favour of `@ledgerhq/device-transport-kit-node-hid`.
- **Recommendation for D3:** Python for the app and the device adapters; JavaScript for the validator (browser page plus Node CLI), both held to one set of test vectors.
- **What a Trezor One shows for a transaction (recorded on video by Steven, test 3 rerun):** five screens, each one confirm:
  1. `Send message to 0xD447EB21E0845B85410bA307D0F9FD7D58Eb44A0?` (a value-0 transaction with data is labelled "message"; the person can check it goes to their own key)
  2. `Transaction data:` then the **first 24 bytes as three lines of 16 hex characters**, then `...` and the length: `525A5332010298AD / 0EA7EC73926DE6FB / CD0EC60B7B31D53B / ... 90 bytes`
  3. `Confirm fee  Maximum fee per gas`
  4. `Confirm fee  Priority fee per gas`
  5. `Confirm fee  Maximum fee` (0.032 POL in the test)
- **D7 answered by the device:** with the binary layout (`RZS2` + verb + count, then the file hash), screen 2 shows 36 hex characters (144 bits) of the first document's own SHA-256, which the person can match against the app or any `sha256` tool. With the ASCII seal, screen 2 shows the hex of `rootz-sign/2 sign\nfor co`, which is constant and checks nothing. **Recommendation: binary, hash-first** (section 5a item 2): the device bytes are a fixed binary encoding; the readable seal (section 4) is its exact decoding, produced identically by the app and the validator. Cost: an explorer's "view input as UTF-8" no longer reads as text; the validator and the receipt do.

## 10b. Finding: chat AIs can read Ethereum, not Polygon (Mac, 2026-11-29)

Tested by the Mac for the MassTech validation: a chat AI with web access cannot read a Polygon anchor (polygon.blockscout.com API returns 403, polygonscan 403, the Blockscout transaction page is JavaScript-only). `eth.blockscout.com/api/v2/transactions/<tx>` IS readable (200, decoded fields, `raw_input`). So for "upload the file to your AI and ask", the anchor must be on Ethereum, or on a chain reader of ours that AIs can fetch.

The MassTech Ethereum anchor (tx `0xf8a9305f3063091a3a26de28ef319bdf69bdf59617ed2e1b1a467261a31ada71`, block 26521579, 454 bytes, 39,160 gas at about 0.2 gwei, under one cent) was read back through `eth.blockscout.com/api/v2`: `raw_input` byte-identical. Note: public Ethereum RPCs differ; publicnode and cloudflare returned null receipts for older transactions, eth.drpc.org served them, and drpc refuses requests without a User-Agent.

~~Consequence for D4: default anchor chain = Ethereum mainnet.~~ **WITHDRAWN the same day (Steven, 2026-11-29):** "We built node.rootz.global exactly for that purpose, to have a public validator that was built on Polygon versus built on Ethereum, also reducing the cost ... right now I don't have the resources to run an Ethereum node." Switching to Ethereum because third-party explorers refuse chat AIs answered the wrong question: the fix is a door on our own node, not a different chain. See section 10c.

## 10c. The validator is node.rootz.global (D4, settled)

**D4: anchors go on Polygon (chain 137), read and witnessed by node.rootz.global.** Ethereum stays an optional extra witness for a counterparty who insists on it (the MassTech mainnet anchor is an example), never the default.

What the node already is (repo `rootz-global/rootz-wrapped-node`, skill `rootz-node`, live 2026-11-29):

- **Signed answers.** Every JSON-RPC answer can carry an envelope (`x-rootz-sign: v1`): ed25519 + P-256 over JCS of the envelope; the keyset is bound to the node's TPM certification; `payload.hash` commits to the exact response bytes. Verification from the spec alone: `GET /verify`, vectors at `GET /verify/vectors.json`.
- **Honest limits.** Software vTPM (`oci-vtpm-swtpm`), PCRs frozen at boot, `bor` not in the measured set; Oracle's certificate carries identity, not integrity. `GET /status.json` reports each check, worst-wins, and "a check that could not run reports unknown, never ok".
- **A null is not a no.** Past the transaction-hash index horizon, a null is reported UNKNOWN (`GET /tx-index-horizon`). On 2026-11-29 the horizon reached block 90,172,929 (about 8 million blocks, roughly 200 days), and the service has a required floor at Rootz Corp's anchor block 95,373,872 (`ROOTZ_TX_HORIZON_FLOOR_BLOCK`), reported "degraded" before it is breached.
- **All blocks are kept.** Blocks back to 10,000,000 (January 2021) are served in full; only the tx-hash index and old state are windowed. So reading an anchor by block number works for all history, which is why rootz-sign always reads by block.
- **A committed index with proved absence** (six V6 keyspaces) and an MCP door (`POST /mcp`).

What rootz-sign now does with it (built 2026-11-29):

- **Node witness in every Polygon receipt.** At anchoring time the app asks the node for the transaction with signing on, and stores the response bytes and envelope headers in `anchor.node_witness`. Captured then, because keysets rotate hourly and envelopes expire in minutes. The validator checks both signatures, the keyset against the certification digest, the body commitment, and that the witnessed transaction is the anchor (sender, data). It says what this proves (the node returned these bytes then) and not (consensus, runtime integrity; the certification's RSA signature is not yet checked). All five earlier Polygon acts were witnessed retroactively (`python -m rootzsign witness`).
- **MetaMask on Polygon through our node.** If a wallet has no Polygon network, the page offers one whose RPC is node.rootz.global.

What the node still needs for "ask your AI" (proposals for `rootz-wrapped-node`; deployed infrastructure, so Steven/Michael decide, and deploy via git):

1. **A GET door a chat AI can fetch**: e.g. `GET /tx/{block}/{hash}` returning the transaction (from, to, value, input, block time, status) as JSON with the signed envelope, read by block so it works past the horizon. Chat AIs fetch with GET; the node's chain reads are POST-only today, which is why the Mac's test found no readable Polygon source.
2. **An MCP tool for the same read** (`polygon_tx_by_block`) beside the eight existing tools, for AI clients that speak MCP.
3. **Stop pruning the tx-hash index**: `txlookuplimit = 0` + rebuild, already item 19 in `spec/REMEDIATION-2026-09-15.md` (Michael, ~3 days). Steven, 2026-11-29: "clearly we need to build a node that's not pruning."
4. **Optional, product-shaped: a `rootz.sign.anchors` keyspace** in the committed index (transactions whose data starts `RZS2`, keyed by signer), so "has this key ever sealed X?" gets a proved answer, including proved absence.
5. Related, Steven's own open item 23 in the same remediation list: "issue the CorpID authorization over the node's root".

## 11. Risks and open questions

- **R1. What the Trezor shows for transaction data.** If only size and hex, the act is read in the app's window. Measure in the spike. The EIP-191 option puts the seal's words on the device itself.
- **R2. Ledger display** for transaction data and personal_sign: untested by us. Phase 2.
- **R3. Verb wording has legal weight.** `sign` claims adoption on behalf of a corporation. Counsel reviews the meanings (D4) before any customer uses them. Until then the app labels them draft.
- **R4. Scope mismatch at level 1.** The D44 grant says "secure messages". The validator quotes it and leaves the judgment to the recipient. D5 fixes it properly.
- **R5. No revocation convention yet** (Rootz-ASK `consent/private/key-management-lineage.md:375`). Until `revoke` exists, the scan reports "review" on anything touching the key.
- **R6. Validity comes only from the grant**, never from the receipt (v1 `verify.mjs:111-112` falls back to the proof's own window; v2 must not).
- **R7. An AI shortening the answer.** A validating AI may say "verified". The tool's output leads with the level and the not-proven list, and its wording follows LANGUAGE.md, to make an honest short summary the easy one.
- **R10. Re-learning our own estate.** This design twice reached for an outside answer (Ethereum + Blockscout) to a problem node.rootz.global was built to solve. Rule for this project: before choosing a chain, reader or validator, read the `rootz-node` skill and `rootz-wrapped-node/AI_CONTEXT.md` (position H01, work from our inventory).
- **R9. One public indexer is a single point of failure for "ask your AI".** The first live v2 anchor (design-doc timestamp, Ethereum block 26521655, tx `0x20b12431…98df`, 2026-11-29 14:57 UTC) was read back by block through two RPCs, but `eth.blockscout.com/api/v2` still returned 404 for the block and the transaction 15 minutes later, while it served block 26521579 within a minute. Phase 1 therefore needs a public validation endpoint of our own that chat AIs can fetch (GET, JSON, reads by block with RPC fallbacks), and receipts should list more than one reader. The validator itself never depends on an indexer.
- **R8. Fix in corpid:** hello.js `:236` and hello.html `:152` say "Ethereum" for the Polygon anchor.
