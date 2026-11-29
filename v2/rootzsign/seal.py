"""rootz-sign/2 seal: binary encoding, exact readable decoding, device preview. See ../SPEC.md sections 1 to 4."""
import hashlib
import re

MAGIC = b"RZS2"
VERBS = {"sign": 1, "acknowledge": 2, "timestamp": 3}
VERB_NAMES = {v: k for k, v in VERBS.items()}
MEANING = {  # DRAFT wording for counsel (D4)
    "sign": "I, acting for {who} under the authority it has given me, sign and adopt the documents with these hashes.",
    "acknowledge": "I, acting for {who}, acknowledge receipt of the documents with these hashes. I do not adopt their contents.",
    "timestamp": "These documents existed no later than the block that records this seal. No act or endorsement is made.",
}
MAX_LABEL = 64
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class SealError(ValueError):
    pass


def _checksum(addr: str) -> str:
    from eth_utils import to_checksum_address
    return to_checksum_address(addr)


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def manifest_text(files):
    """files: list of (name, sha256hex). Returns the manifest string (SPEC section 4)."""
    return "".join(f"{sha}  {name}\n" for name, sha in sorted(files, key=lambda x: x[0]))


def parse_for(s):
    """'self' or 'eip155:<chain>:<0xaddr>' -> None or (chain_id, checksummed address)."""
    if s in (None, "", "self"):
        return None
    m = re.fullmatch(r"eip155:(\d+):(0x[0-9a-fA-F]{40})", s)
    if not m:
        raise SealError(f"for must be 'self' or 'eip155:<chain>:<address>', got {s!r}")
    return int(m.group(1)), _checksum(m.group(2))


def encode(verb, hashes, for_=None, label="", manifest=False) -> bytes:
    if verb not in VERBS:
        raise SealError(f"unknown verb {verb!r}; one of {sorted(VERBS)}")
    hashes = [h.lower().removeprefix("sha256:") for h in hashes]
    if not 1 <= len(hashes) <= 4:
        raise SealError("a seal carries 1 to 4 hashes; use a manifest for more documents")
    if manifest and len(hashes) != 1:
        raise SealError("a manifest seal carries exactly one hash")
    for h in hashes:
        if not HEX64.match(h):
            raise SealError(f"not a sha256 hex digest: {h!r}")
    label = label or ""
    if len(label) > MAX_LABEL or any(not (0x20 <= ord(c) <= 0x7E) for c in label):
        raise SealError(f"label must be at most {MAX_LABEL} printable ASCII characters")
    out = bytearray(MAGIC)
    out.append(VERBS[verb])
    out.append(len(hashes) | (0x80 if manifest else 0))
    for h in hashes:
        out += bytes.fromhex(h)
    if for_ is None:
        out.append(0)
    else:
        chain_id, addr = for_
        out.append(1)
        out += int(chain_id).to_bytes(4, "big")
        out += bytes.fromhex(_checksum(addr)[2:])
    out += label.encode("ascii")
    return bytes(out)


def decode(b: bytes) -> dict:
    if len(b) < 6 + 32 + 1 or b[:4] != MAGIC:
        raise SealError("not a rootz-sign/2 seal (magic RZS2 missing or too short)")
    verb = VERB_NAMES.get(b[4])
    if verb is None:
        raise SealError(f"unknown verb code {b[4]:#04x}")
    n, manifest = b[5] & 0x07, bool(b[5] & 0x80)
    if b[5] & 0x78 or not 1 <= n <= 4 or (manifest and n != 1):
        raise SealError(f"bad count byte {b[5]:#04x}")
    p = 6
    if len(b) < p + 32 * n + 1:
        raise SealError("truncated seal")
    hashes = [b[p + 32 * i: p + 32 * (i + 1)].hex() for i in range(n)]
    p += 32 * n
    kind = b[p]; p += 1
    if kind == 0:
        for_ = None
    elif kind == 1:
        if len(b) < p + 24:
            raise SealError("truncated root")
        for_ = (int.from_bytes(b[p:p + 4], "big"), _checksum("0x" + b[p + 4:p + 24].hex()))
        p += 24
    else:
        raise SealError(f"unknown 'for' kind {kind:#04x}")
    lab = b[p:]
    if len(lab) > MAX_LABEL or any(not (0x20 <= c <= 0x7E) for c in lab):
        raise SealError("label is not printable ASCII of at most 64 bytes")
    d = {"verb": verb, "hashes": hashes, "manifest": manifest, "for": for_, "label": lab.decode("ascii")}
    if encode(verb, hashes, for_, d["label"], manifest) != b:
        raise SealError("seal is not in canonical form")
    return d


def for_text(for_):
    return "self" if for_ is None else f"eip155:{for_[0]}:{for_[1]}"


def render(d: dict) -> str:
    lines = [f"rootz-sign/2 {d['verb']}", f"for {for_text(d['for'])}"]
    if d["manifest"]:
        lines.append(f"manifest sha256:{d['hashes'][0]}")
    else:
        lines += [f"sha256:{h}" for h in d["hashes"]]
    if d["label"]:
        lines.append(f"label: {d['label']}")
    return "\n".join(lines)


def meaning(d: dict, corp_name: str | None = None) -> str:
    who = "myself" if d["for"] is None else (corp_name or f"the corporation whose root is {for_text(d['for'])}")
    return MEANING[d["verb"]].format(who=who)


def seal_id(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


def device_preview(b: bytes) -> list[str]:
    """What a Trezor One shows on its 'Transaction data' screen: first 24 bytes, 3 lines of 16 hex, then '... N bytes'."""
    h = b[:24].hex().upper()
    lines = [h[i:i + 16] for i in range(0, len(h), 16)]
    lines.append(("... " if len(b) > 24 else "") + f"{len(b)} bytes")
    return lines
