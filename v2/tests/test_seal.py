"""Test vectors for the rootz-sign/2 seal. Run: python -m pytest v2/tests  (or python v2/tests/test_seal.py)."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from rootzsign import seal as S

H1 = "98ad0ea7ec73926de6fbcd0ec60b7b31d53b123270d36aa9769c48463d9a46e0"
H2 = "ae7a3f18774f5c318d0869a2cd0b71f1fc75aae2e899a10bf26a9cd26c75f05f"
ROOT = (1, "0xD36AAf65a91bB7dc69942cF6B6d1dBa4Ef171664")


def test_masstech_vector():
    b = S.encode("sign", [H1, H2], ROOT, "MassTech RFI 2027-JAII-02")
    assert len(b) == 4 + 1 + 1 + 64 + 1 + 24 + 25 == 120
    assert b[:6].hex() == "525a53320102"
    assert b[6:24].hex() == H1[:36]                       # what the Trezor shows after the header
    d = S.decode(b)
    assert S.render(d) == ("rootz-sign/2 sign\nfor eip155:1:0xD36AAf65a91bB7dc69942cF6B6d1dBa4Ef171664\n"
                           f"sha256:{H1}\nsha256:{H2}\nlabel: MassTech RFI 2027-JAII-02")
    assert S.device_preview(b) == ["525A5332010298AD", "0EA7EC73926DE6FB", "CD0EC60B7B31D53B", "... 120 bytes"]


def test_self_timestamp_minimal():
    b = S.encode("timestamp", [H1])
    assert len(b) == 39 and S.render(S.decode(b)) == f"rootz-sign/2 timestamp\nfor self\nsha256:{H1}"
    assert "existed no later than" in S.meaning(S.decode(b))


def test_meaning_names_corporation():
    d = S.decode(S.encode("sign", [H1], ROOT))
    assert S.meaning(d, "Rootz Corp.").startswith("I, acting for Rootz Corp. under the authority")
    assert "myself" in S.meaning(S.decode(S.encode("sign", [H1])))


def test_manifest():
    m = S.manifest_text([("b.pdf", H2), ("a.pdf", H1)])
    assert m == f"{H1}  a.pdf\n{H2}  b.pdf\n"
    b = S.encode("sign", [__import__("hashlib").sha256(m.encode()).hexdigest()], None, "", manifest=True)
    assert S.render(S.decode(b)).splitlines()[2].startswith("manifest sha256:")


def test_rejections():
    bad = [
        lambda: S.encode("approve", [H1]),
        lambda: S.encode("sign", []),
        lambda: S.encode("sign", [H1] * 5),
        lambda: S.encode("sign", [H1, H2], manifest=True),
        lambda: S.encode("sign", ["xyz"]),
        lambda: S.encode("sign", [H1], label="café"),
        lambda: S.encode("sign", [H1], label="x" * 65),
        lambda: S.decode(b"RZS1" + bytes(40)),
        lambda: S.decode(S.encode("sign", [H1]) + b"\n"),          # newline in label
        lambda: S.decode(b"RZS2\x09\x01" + bytes(33)),              # unknown verb
        lambda: S.decode(b"RZS2\x01\x09" + bytes(33)),              # bad count byte
        lambda: S.parse_for("corp:rootz:0xD36A"),
    ]
    for f in bad:
        try:
            f()
        except S.SealError:
            continue
        raise AssertionError("expected SealError")


def test_for_parse_checksums():
    assert S.parse_for("eip155:1:0xd36aaf65a91bb7dc69942cf6b6d1dba4ef171664") == ROOT
    assert S.parse_for("self") is None


if __name__ == "__main__":
    for k, v in list(globals().items()):
        if k.startswith("test_"):
            v(); print("ok", k)
