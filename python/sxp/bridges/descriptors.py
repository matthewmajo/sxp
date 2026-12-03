"""Portable signed JSON descriptors. Verification only authenticates metadata."""
import hashlib
import hmac
import re
import time
from urllib.parse import urlsplit
from ..canonical import canonical_bytes
from ..grants import micros
from ..privacy import DataPolicy
from ..types import SXPError

PREVIEW = "sxp-preview-lease-v1"
TRANSFER = "sxp-transfer-v1"
_FIELDS = {
    PREVIEW: {"lease_id", "grant_id", "principal", "tool", "args_sha256", "quoted_cost_usd", "idempotency_key", "exp"},
    TRANSFER: {"grant_id", "content_sha256", "policy", "allowed_origins", "exp"},
}


def digest(domain, **fields):
    return hashlib.sha256(canonical_bytes({"domain": domain, **fields})).hexdigest()


def _validate(domain, fields, now):
    if set(fields) != _FIELDS[domain] or type(fields["exp"]) is not int or not now < fields["exp"] <= now + 300:
        raise SXPError("INVALID_DESCRIPTOR", "Invalid fields or expired descriptor")
    key = "args_sha256" if domain == PREVIEW else "content_sha256"
    if not isinstance(fields[key], str) or not re.fullmatch("[0-9a-f]{64}", fields[key]):
        raise SXPError("INVALID_DESCRIPTOR", "Invalid digest")
    if domain == PREVIEW:
        micros(fields["quoted_cost_usd"])
        strings = ("lease_id", "principal", "tool", "idempotency_key")
        if fields["grant_id"] is not None:
            strings += ("grant_id",)
    else:
        strings = ("grant_id",)
        DataPolicy.from_dict(fields["policy"])
        origins = fields["allowed_origins"]
        if not isinstance(origins, list) or not origins or not all(isinstance(x, str) and re.fullmatch(r"https://[A-Za-z0-9.-]+(:[0-9]+)?", x) and urlsplit(x).hostname for x in origins):
            raise SXPError("INVALID_DESCRIPTOR", "Invalid HTTPS origin list")
    if not all(isinstance(fields[k], str) and 0 < len(fields[k]) <= 1024 for k in strings):
        raise SXPError("INVALID_DESCRIPTOR", "Invalid descriptor identity")


def sign(key, domain, fields, *, now=None, alg="hmac-sha256", kid="default"):
    if alg != "hmac-sha256" or not isinstance(kid, str) or not kid:
        raise SXPError("INVALID_DESCRIPTOR", "Invalid descriptor algorithm or key ID")
    if not isinstance(key, bytes) or len(key) < 32:
        raise SXPError("INVALID_DESCRIPTOR", "Signing key must contain at least 32 bytes")
    _validate(domain, fields, time.time() if now is None else now)
    signed = {**fields, "alg": alg, "kid": kid}
    mac = hmac.new(key, canonical_bytes({"domain": domain, **signed}), hashlib.sha256).hexdigest()
    return {**signed, "mac": mac}


def verify_signed(key, domain, token, *, now=None, allowed_algs=("hmac-sha256",), key_ring=None):
    if not isinstance(token, dict):
        raise SXPError("INVALID_DESCRIPTOR", "Malformed descriptor")
    alg, kid, mac = token.get("alg"), token.get("kid"), token.get("mac")
    if (alg != "hmac-sha256" or not isinstance(allowed_algs, (tuple, list, set, frozenset))
            or alg not in allowed_algs or not isinstance(kid, str) or not kid):
        raise SXPError("INVALID_DESCRIPTOR", "Invalid descriptor algorithm or key ID")
    selected = key_ring.get(kid) if key_ring is not None else (key if kid == "default" else None)
    if not isinstance(selected, bytes) or len(selected) < 32:
        raise SXPError("INVALID_DESCRIPTOR", "Unknown descriptor key ID or key shorter than 32 bytes")
    fields = {k: v for k, v in token.items() if k not in ("mac", "alg", "kid")}
    expected = sign(selected, domain, fields, now=now, alg=alg, kid=kid)
    if not isinstance(mac, str) or not re.fullmatch("[a-f0-9]{64}", mac) or not hmac.compare_digest(expected["mac"], mac):
        raise SXPError("INVALID_DESCRIPTOR", "Invalid descriptor signature")
    return {**fields, "alg": alg, "kid": kid}


def sign_transfer_descriptor(key, fields, *, now=None, alg="hmac-sha256", kid="default"):
    return sign(key, TRANSFER, fields, now=now, alg=alg, kid=kid)


def verify_transfer_descriptor(key, token, *, grant_id, origin, now=None, allowed_algs=("hmac-sha256",), key_ring=None):
    fields = verify_signed(key, TRANSFER, token, now=now, allowed_algs=allowed_algs, key_ring=key_ring)
    if fields["grant_id"] != grant_id or origin not in fields["allowed_origins"]:
        raise SXPError("INVALID_DESCRIPTOR", "Grant or origin mismatch")
    return fields
