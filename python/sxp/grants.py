"""Offline attenuable, audience- and mission-bound grants. Signatures encode raw bytes as lowercase hex."""
from __future__ import annotations
from copy import deepcopy
from dataclasses import dataclass
from decimal import Decimal
import hashlib
import hmac
import math
import re
import time
from typing import Protocol
from .canonical import canonical_bytes
from .types import EffectClass, SXPError

NUMERIC = {"exp", "max_spend_usd", "require_preview_above_usd"}
LISTS = {"tools", "allowed_paths", "allowed_substrates"}
MAX_SAFE = 2**53 - 1


def invalid(reason):
    return SXPError("INVALID_GRANT", reason)


def micros(amount):
    if type(amount) not in (int, float) or not 0 <= amount <= MAX_SAFE or not math.isfinite(amount):
        raise invalid("Invalid USD amount")
    value = Decimal(str(amount)) * 1_000_000
    if value != int(value) or value > MAX_SAFE:
        raise invalid("USD amount must fit safe integer microdollars")
    return int(value)


def _path(path):
    return (isinstance(path, str) and path and not any(c in path for c in ("\\", ":", "\x00"))
            and not set(path.split("/")) & {"", ".", ".."})


def _caveat(c):
    if not isinstance(c, dict) or not c or c.keys() - (NUMERIC | LISTS | {"max_effect"}):
        raise invalid("Unknown or malformed caveat")
    for key, value in c.items():
        if key in LISTS:
            if not isinstance(value, list) or len(value) > 256 or any(not isinstance(x, str) or not 0 < len(x) <= 512 for x in value):
                raise invalid("Invalid list caveat")
            if key == "allowed_paths" and any(not _path(x) for x in value):
                raise invalid("Invalid workspace-relative path pattern")
        elif key == "max_effect":
            if not isinstance(value, str) or value not in EffectClass._value2member_map_:
                raise invalid("Invalid effect")
        elif key == "exp":
            if type(value) is not int or not 0 <= value <= MAX_SAFE:
                raise invalid("Invalid expiry")
        else:
            micros(value)


def _identity(grant):
    identity = {k: grant.get(k) for k in ("grant_id", "mission_id", "aud")}
    if any(not isinstance(v, str) or not 0 < len(v) <= 512 for v in identity.values()):
        raise invalid("Invalid grant identity")
    return identity


def _structure(grant):
    if not isinstance(grant, dict) or set(grant) != {"grant_id", "mission_id", "aud", "alg", "kid", "caveats", "sig"}:
        raise invalid("Malformed grant")
    _identity(grant)
    if grant["alg"] != "hmac-sha256" or not isinstance(grant["kid"], str) or not grant["kid"]:
        raise invalid("Invalid grant algorithm or key ID")
    if not isinstance(grant["sig"], str) or not re.fullmatch("[0-9a-f]{64}", grant["sig"]):
        raise invalid("Malformed grant signature")
    if not isinstance(grant["caveats"], list) or len(grant["caveats"]) > 64:
        raise invalid("Invalid caveat chain")
    for caveat in grant["caveats"]:
        _caveat(caveat)


def _mac(key, domain, **fields):
    return hmac.new(key, canonical_bytes({"domain": domain, **fields}), hashlib.sha256).hexdigest()


def mint(root_key, *, grant_id, mission_id, aud, alg="hmac-sha256", kid="default"):
    identity = _identity(dict(grant_id=grant_id, mission_id=mission_id, aud=aud))
    if alg != "hmac-sha256" or not isinstance(kid, str) or not kid:
        raise invalid("Invalid grant algorithm or key ID")
    if not isinstance(root_key, bytes) or len(root_key) < 32:
        raise invalid("Grant signing key must contain at least 32 bytes")
    fields = {**identity, "alg": alg, "kid": kid}
    return {**fields, "caveats": [], "sig": _mac(root_key, "sxp-grant-v1", **fields)}


def attenuate(grant, caveat):
    _structure(grant)
    _caveat(caveat)
    if len(grant["caveats"]) >= 64:
        raise invalid("Too many caveats")
    for previous in grant["caveats"]:
        for key in previous.keys() & caveat.keys():
            if key in NUMERIC and caveat[key] > previous[key]:
                raise invalid("Attenuation widens " + key)
            if key == "max_effect" and EffectClass(caveat[key]).rank > EffectClass(previous[key]).rank:
                raise invalid("Attenuation widens max_effect")
    return {**grant, "caveats": deepcopy([*grant["caveats"], caveat]),
            "sig": _mac(bytes.fromhex(grant["sig"]), "sxp-grant-caveat-v1", alg=grant["alg"], kid=grant["kid"], caveat=caveat)}


def matches(pattern, value):
    """Portable glob profile: '*' and '?' match Unicode scalars, all other characters are literals."""
    from fnmatch import fnmatchcase
    return fnmatchcase(value, pattern.replace("[", "[[]"))


@dataclass(frozen=True)
class GrantBounds:
    grant_id: str
    ceiling_micros: int
    preview_micros: int
    max_effect: EffectClass
    caveats: list

    def authorize(self, tool, effect, substrate, paths=None):
        if effect.rank > self.max_effect.rank:
            raise invalid("Effect exceeds grant")
        for c in self.caveats:
            if "tools" in c and not any(matches(p, tool) for p in c["tools"]):
                raise invalid("Tool outside grant")
            if "allowed_substrates" in c and substrate not in c["allowed_substrates"]:
                raise invalid("Substrate outside grant")
            if "allowed_paths" in c:
                if not isinstance(paths, (tuple, list)) or not all(_path(path) and any(
                        matches(p, path) or (not set("*?") & set(p) and path.startswith(p + "/"))
                        for p in c["allowed_paths"]) for path in paths):
                    raise invalid("Path outside grant or missing host path inventory")


class GrantVerifier(Protocol):
    """Verify a JSON grant, including its algorithm and key ID, under host policy."""

    def __call__(self, grant: dict) -> GrantBounds: ...


def verify(grant, root_key=None, *, aud, mission_id, now=None, allowed_algs=("hmac-sha256",), key_ring=None):
    _structure(grant)
    identity = _identity(grant)
    alg, kid = grant["alg"], grant["kid"]
    if not isinstance(allowed_algs, (tuple, list, set, frozenset)) or alg not in allowed_algs:
        raise invalid("Grant algorithm disallowed")
    key = key_ring.get(kid) if key_ring is not None else (root_key if kid == "default" else None)
    if not isinstance(key, bytes) or len(key) < 32:
        raise invalid("Unknown grant key ID or key shorter than 32 bytes")
    sig = mint(key, **identity, alg=alg, kid=kid)["sig"]
    for c in grant["caveats"]:
        sig = _mac(bytes.fromhex(sig), "sxp-grant-caveat-v1", alg=alg, kid=kid, caveat=c)
    if not hmac.compare_digest(sig, grant["sig"]) or identity["aud"] != aud or identity["mission_id"] != mission_id:
        raise invalid("Signature, audience or mission mismatch")
    current = time.time() if now is None else now
    ceiling = threshold = MAX_SAFE
    effect = EffectClass.IRREVERSIBLE
    for c in grant["caveats"]:
        if "exp" in c and current >= c["exp"]:
            raise invalid("Expired grant")
        if "max_spend_usd" in c:
            ceiling = min(ceiling, micros(c["max_spend_usd"]))
        if "require_preview_above_usd" in c:
            threshold = min(threshold, micros(c["require_preview_above_usd"]))
        if "max_effect" in c:
            effect = min(effect, EffectClass(c["max_effect"]), key=lambda e: e.rank)
    return GrantBounds(identity["grant_id"], ceiling, threshold, effect, deepcopy(grant["caveats"]))
