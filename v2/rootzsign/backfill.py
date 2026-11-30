"""Record the CEO-key acts made before rootz-sign/2, reading every byte back from the chain by block number.

These are 'legacy-text' receipts: the seal is the exact text that was anchored (and, where noted, EIP-191 signed).
The list is Rootz's own history (DESIGN-v2 section 8, 'Day one: backfill'). A third party starts with an empty record.
"""
import hashlib
import json

from . import chain, store
from .verify import _iso

D44 = "0xD447EB21E0845B85410bA307D0F9FD7D58Eb44A0"
H_CP = "98ad0ea7ec73926de6fbcd0ec60b7b31d53b123270d36aa9769c48463d9a46e0"
H_AA = "ae7a3f18774f5c318d0869a2cd0b71f1fc75aae2e899a10bf26a9cd26c75f05f"
MASSTECH_FILES = [{"name": "MassTech-AI-Challenge-Concept-Paper.pdf", "sha256": H_CP}, {"name": "Attachment-A-Signed.pdf", "sha256": H_AA}]
NIST_FILES = [{"name": "Rootz-NIST-SP-1800-42-2pd-Comment.pdf", "sha256": "2702207475d7232e29597ed064824141e6a1974d42546696b25a51b6b24f36df"},
              {"name": "Rootz-NCCoE-Agentic-Identity-Note.pdf", "sha256": "8dcf7dd06106a54dd3dd8f8ae19ee86caba4189f2f135b79d5a05766ed0e873d"}]

ACTS = [
    {"chain_id": 1, "tx": "0x3154ea74b4faaef3d0408f7ac08d06fc6405731ac79a064a639037a83434c1ab", "act": "authorize",
     "note": "D44 authorizes the Desktop V6 device wallet 0x3f07 as signer of record (2026-07-18)", "signature": None},
    {"chain_id": 137, "tx": "0xbf1ffd9dcfb382854c68c299c828ee5d6293190193b309493d20987531ee2b45", "block": 94943685, "act": "authorize-lines",
     "note": "B6: receipts-lab officer keys (rootz-receipts:authorize v1)", "signature": None},
    {"chain_id": 137, "tx": "0xfc678cf8f2d7100ec9decd621e68e87b1b5ed3c8cf19776e8388964f2de0d18e", "block": 95148420, "act": "authorize-lines",
     "note": "Mac Archive Free device key (ORD-032)", "signature": None},
    {"chain_id": 137, "tx": "0x3b70c79188fe130cbde6c77530513d62c379e7c4cf7201a76abcccc150990a87", "block": 95315680, "act": "authorize-lines",
     "note": "E1A: PC officer + checkpoint keys", "signature": None},
    {"chain_id": 137, "tx": "0x53bf05b7d4a8af8c97a984dcd28f7429a0523d224656f4616de4aeea19ff1e33", "block": 97941761, "act": "statement",
     "note": "corpid authorized hello world",
     "signature": "0x5aac980faf73f817836c3ce015bf4879b1e76707c886b9adb99db46f5e1fc6bf20e1ab2e84d245dc93717dd5eb4fe35b5c09957b8601c52e70797aa7cf60439f1c"},
    {"chain_id": 137, "tx": "0x292f255b3369c7f06383c41e96fc734142770c60eaebe29556d11971468facb0", "block": 98170206, "act": "statement",
     "note": "MassTech RFI 2027-JAII-02 signed statement", "files": MASSTECH_FILES,
     "signature": "0xc8dda997a6bb5246b70a04bfad33d842ce3839679c9337e6d19930cba3d4d27f0d55b5d82d09436ef66f8f3c9570ac1a8895d144080cbda7964298f8c8a063fe1b"},
    {"chain_id": 1, "tx": "0xf8a9305f3063091a3a26de28ef319bdf69bdf59617ed2e1b1a467261a31ada71", "block": 26521579, "act": "statement",
     "note": "MassTech RFI: Ethereum witness readable by chat AIs", "files": MASSTECH_FILES, "signature": None},
    {"chain_id": 137, "tx": "0x4c4924b79d4a893ea82855c18f0d8ed5996ee7ffc756d6b927989ff8c5c060a2", "block": 98196299, "act": "statement",
     "note": "NIST NCCoE submissions (SP 1800-42 2pd comment + agentic identity note) signed statement", "files": NIST_FILES,
     "signature": "0xd739c814f8c04e2ae7a295aeb21c4c24278dbaafe167cb0b6242e25190f43c39185b9250b0fbd26b011d7db7f5039d10389f60e4d438fca1a61fc5a918bb5a611b"},
    {"chain_id": 137, "tx": "0xa14867440709275170f5193b397c3a47830941788efdf3f22717bcff32df5bb0", "block": 98201850, "act": "statement",
     "note": "Rhode Island Department of State paper 'Proving which filings are real' signed statement",
     "files": [{"name": "Proving-which-filings-are-real.pdf", "sha256": "6a425535909e79dad0f8fefd76aa4f880ce355b339be82c81ac441b5b80c994d"}],
     "signature": "0xddb9696c49f8123a3b9604df2093eaf6a936b4e690ebfb2f78609d713b05571672daad742786560113828b3380f7f1dc70b37c23267d092255f4c0bcf168ff1e1c"},
    {"chain_id": 137, "tx": "0xd403fb857d2369f9dd4fbca27b90a6dc25a8b37d3857b903eaa7f2438257c884", "block": 98202852, "act": "statement",
     "note": "Letters to 10 state filing offices (NH VT UT WY TN NV AZ MD IN NE), compact statement",
     "files": [{"name": f"Rootz-letter-{st}.pdf", "sha256": h} for st, h in [
         ("NH", "a7fc1a5e39cbec4c2a19059b4f5654702a43e9e48e6bef61f3209e706a81d3ad"),
         ("VT", "d414972d9abfc04747ec57427a97b3b9b7d4196825c0d58ce526119bcc079ff8"),
         ("UT", "1bbac3babdaa8a1ab7d1317aa520c1294a2435be1e77d0288b46130b91aa8d4b"),
         ("WY", "851ffbd727e5aaf54e427162b10cee843a315bc38d7ca87298cc0573942a9769"),
         ("TN", "6cf321e1b27d390053fcb0c373edeea1cccf2264598ed40473487497bc496f5d"),
         ("NV", "3e5f21fdc6c935a811e0941d70066f38e3105d5f29490d54cca404f6a5091369"),
         ("AZ", "2e4f28b3be1490262233426350f877dc713cbaa2dc15ee62ab1e9846ef97589a"),
         ("MD", "889f285e4ec14dff6598480bc5f3d78a374e1a99e3abdd29a77c3dabf7d3b9e3"),
         ("IN", "2add68ca46f4c4dc029e348544f64e19fe20d84871661d7af4e5aaaba5123e2b"),
         ("NE", "67225f028eef86187ab0a7c1c88bdfce2f1f642a101e64f43218a4007450b643")]],
     "signature": "0x1405b25b2265b1b9385ad4790970e34d0cb416fb87c390754c8b3fc7e97481703277a5e51cff1eae20c27880453f0732eb36b1fe6aa2c8d55680dbe233bcee781b"},
    {"chain_id": 137, "tx": "0x66a40a68bdca71233d3382da15ef528413355924c5e8e8b3eb29a3034f9bcd23", "block": 98203362, "act": "statement",
     "note": "Letters to 2 state filing offices (OK ME), compact statement",
     "files": [{"name": "Rootz-letter-OK.pdf", "sha256": "75b7e64d355cc12de354656633173d8e4d2e1c8a8387dd5fce040333cac2b5aa"},
               {"name": "Rootz-letter-ME.pdf", "sha256": "facc9bce9c2f150f44a5da27dd5a72cdbe10c4374b2389d4ac08351a2ce530f2"}],
     "signature": "0xc4b25f743878ff9a888b29222c64db494a37899ce9231028295663e06f2bba490abd5f9c060404e2d59355dec512553e6e310fcfe4b6d13fb606ff117bbbb4db1c"},
]


def run(args):
    prof = store.profile()
    done = []
    for a in ACTS:
        blk = a.get("block")
        if blk is None:
            t = chain.rpc(a["chain_id"], "eth_getTransactionByHash", [a["tx"]])
            blk = int(t["blockNumber"], 16)
        tx, ts = chain.tx_in_block(a["chain_id"], blk, a["tx"])
        if tx["from"].lower() != D44.lower():
            raise SystemExit(f"{a['tx']} is not from D44")
        data = bytes.fromhex(tx["input"][2:])
        sid = "sha256:" + hashlib.sha256(data).hexdigest()
        anchor = {"chain_id": a["chain_id"], "block": blk, "tx": a["tx"], "block_time": _iso(ts),
                  "to": tx["to"], "public_reader": (chain.CHAINS[a["chain_id"]]["public_reader"] or "").format(tx=a["tx"], block=blk) or None}
        r = {"format": "rootz-sign/2 receipt", "seal_kind": "legacy-text", "seal_id": sid, "seal_hex": "0x" + data.hex(),
             "seal_text": data.decode("utf-8", "replace"), "act": a["act"], "act_meaning": None,
             "files": a.get("files", []), "manifest": None, "signer": D44, "anchors": [anchor],
             "signature": {"scheme": "eip191", "value": a["signature"]} if a["signature"] else None,
             "authority": prof.get("authority") or {"level": 0},
             "device": {"kind": "trezor-one", "path": "m/44'/60'/0'/0/1", "display": "hex-24"},
             "note": a["note"] + " (recorded by backfill from the chain)", "validation": "legacy text seal: compare the anchor's data with seal_hex"}
        store.save_receipt(sid, r)
        store.log("backfilled", seal_id=sid, **{k: anchor[k] for k in ("chain_id", "block", "tx", "block_time")}, note=a["note"])
        done.append({"seal_id": sid, "bytes": len(data), **anchor, "note": a["note"]})
        print(f"{anchor['block_time']}  {chain.CHAINS[a['chain_id']]['name']:8} {blk:>9}  {len(data):4} B  {a['note']}")
    if getattr(args, "json", False):
        print(json.dumps(done, indent=1))
