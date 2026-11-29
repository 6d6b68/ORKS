"""ORKS v0.2 key format: mint, parse, checksum.

Implements README §3 as tightened by §11.1 (raw-domain issuer), §11.6 (CRC-32
encoding), §11.12 (`secret-token:` carriage) and §11.14 (ABNF). Standard library
only, so a scanner can vendor this file as-is.
"""
import re
import secrets
import zlib
from typing import NamedTuple, Optional

BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_KEY = (
    r"(?P<prefix>orks(?:-(?P<tag>[0-9a-z]{1,8}))?)"
    rf"_(?P<issuer>{_LABEL}(?:\.{_LABEL})*)"
    r"_(?P<secret>[0-9A-Za-z]{22,86})"
    r"_(?P<check>[0-4][0-9A-Za-z]{5})"
)
KEY_RE = re.compile(_KEY)
MAX_KEY_LEN = len("orks-") + 8 + 1 + 253 + 1 + 86 + 1 + 6
_URI_SCHEME = "secret-token:"


class OrksKey(NamedTuple):
    key: str  # canonical bare key
    tag: Optional[str]
    issuer: str
    secret: str
    check: str


def checksum(body: str) -> str:
    """CRC-32 (IEEE 802.3) of the ASCII body, base62, MSB first, zero-padded to 6."""
    n = zlib.crc32(body.encode("ascii"))
    out = ""
    for _ in range(6):
        n, r = divmod(n, 62)
        out = BASE62[r] + out
    return out


def parse(value: str) -> OrksKey:
    """Return the parsed key, or raise ValueError if it is not a complete, valid ORKS key."""
    if not isinstance(value, str):
        raise ValueError("key must be a string")
    if value[: len(_URI_SCHEME)].lower() == _URI_SCHEME:
        value = value[len(_URI_SCHEME):]
    if len(value) > MAX_KEY_LEN:
        raise ValueError("key too long")
    m = KEY_RE.fullmatch(value)
    if not m or len(m["issuer"]) > 253:
        raise ValueError("not an ORKS key")
    body = value.rsplit("_", 1)[0]
    if not secrets.compare_digest(checksum(body), m["check"]):
        raise ValueError("checksum mismatch")
    return OrksKey(value, m["tag"], m["issuer"], m["secret"], m["check"])


def mint(issuer: str, tag: Optional[str] = None, length: int = 27) -> str:
    """Mint a key: each secret character drawn independently from a CSPRNG (§11.14)."""
    secret = "".join(secrets.choice(BASE62) for _ in range(length))
    body = f"orks{'-' + tag if tag else ''}_{issuer}_{secret}"
    return parse(f"{body}_{checksum(body)}").key
