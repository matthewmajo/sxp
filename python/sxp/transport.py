"""Transport-agnostic NDJSON & bounded zlib-compressed wire framing, stdio pipes, ReplayGuard, HMAC auth, and HTTP."""
from __future__ import annotations
import base64
from collections import OrderedDict
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import re
import sys
import threading
from typing import Any, Callable, Dict, IO, Iterator, List, Mapping, Optional
import urllib.parse
import urllib.request
import zlib
from .canonical import canonical_bytes, canonical_json, content_hash
from .privacy import Clearance
from .realtime import CORE_PROFILE, negotiate_0rtt_profile
from .state import StateStore
from .types import CoreEnvelope, ProfileDescriptor, SXPError, WireError, now_ms

MAX_FRAME_BYTES = 16 * 1024 * 1024  # 16 MiB cap prevents decompression / line OOM bombs
MAX_RAILS_CACHE_ENTRIES = 256
# Every other wire error is the sender's fault (400). A full replay window is the receiver's: retry later.
_WIRE_STATUS = {"FRAME_TOO_LARGE": 413, "REPLAY_CAPACITY_EXCEEDED": 503}
_MAX_SAFE_INTEGER = 2**53 - 1


class ReplayGuard:
    """Replay protection that remembers envelope IDs for `ttl_ms`.

    In memory by default, bounded by `max_entries`. Pass a `StateStore` to survive restarts and to
    share the window between workers (for example `SQLiteStateStore`).

    It never forgets an ID that is still inside `ttl_ms`. Expired IDs are dropped first; if the window is
    still full of live IDs it raises `REPLAY_CAPACITY_EXCEEDED` and records nothing, because evicting a live
    ID would let a captured envelope be replayed. The sender retries with a new envelope.
    """

    def __init__(self, *, max_entries: int = 65_536, ttl_ms: int = 300_000, state_store: Optional[StateStore] = None) -> None:
        if type(max_entries) is not int or max_entries < 1:
            raise ValueError("max_entries must be a positive integer.")
        self.max_entries = max_entries
        self.ttl_ms = ttl_ms
        self._store = state_store
        self._seen: OrderedDict[str, int] = OrderedDict()

    def check_and_record(self, envelope_id: str, *, current_ms: Optional[int] = None) -> None:
        t = now_ms() if current_ms is None else current_ms
        if self._store is not None:
            if not self._store.check_and_mark_nonce(envelope_id, ttl_ms=self.ttl_ms, current_ms=t):
                raise WireError("REPLAY_DETECTED", f"REPLAY_DETECTED: Duplicate envelope id {envelope_id}")
            return
        cutoff = t - self.ttl_ms
        while self._seen:
            oldest_id, oldest_ts = next(iter(self._seen.items()))
            if oldest_ts >= cutoff:
                break
            self._seen.popitem(last=False)
        if envelope_id in self._seen:
            raise WireError("REPLAY_DETECTED", f"REPLAY_DETECTED: Duplicate envelope id {envelope_id}")
        if len(self._seen) >= self.max_entries:
            raise WireError(
                "REPLAY_CAPACITY_EXCEEDED", "The replay window is full of unexpired envelope IDs.",
                "Retry later with a new envelope, or raise max_entries or use a shared StateStore.",
            )
        self._seen[envelope_id] = t


WIRE_HINT_TARGET = "SXP-Target"
WIRE_HINT_EFFECT = "SXP-Effect"
_MAX_WIRE_HINT_BYTES = 512
_ENCODED_HINT_PREFIX, _ENCODED_HINT_SUFFIX = "=?base64?", "?="


def encode_wire_hint(value: str) -> Optional[str]:
    """Header-safe form of a routing hint (`SXP-Target`, `SXP-Effect`), or None if it is too long to be useful.

    Visible ASCII is sent as is; anything else, including a value that merely looks encoded, is base64
    wrapped so a hostile target name can never inject a header line.
    """
    try:
        raw = value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    if len(raw) > _MAX_WIRE_HINT_BYTES:
        return None
    looks_encoded = value.startswith(_ENCODED_HINT_PREFIX) and value.endswith(_ENCODED_HINT_SUFFIX)
    if not looks_encoded and re.fullmatch(r"[\x21-\x7e]+", value):
        return value
    return _ENCODED_HINT_PREFIX + base64.b64encode(raw).decode("ascii") + _ENCODED_HINT_SUFFIX


def decode_wire_hint(header: str) -> str:
    # The encoder only ever emits visible ASCII, so anything else (spaces included) is malformed or a merged duplicate.
    if len(header) > 4 * _MAX_WIRE_HINT_BYTES or not re.fullmatch(r"[\x21-\x7e]+", header):
        raise WireError("INVALID_FRAME", "Malformed routing hint.")
    if header.startswith(_ENCODED_HINT_PREFIX) and header.endswith(_ENCODED_HINT_SUFFIX):
        try:
            return base64.b64decode(header[len(_ENCODED_HINT_PREFIX):-len(_ENCODED_HINT_SUFFIX)], validate=True).decode("utf-8")
        except (ValueError, UnicodeError):
            raise WireError("INVALID_FRAME", "Malformed routing hint.") from None
    return header


def check_wire_hints(envelope: CoreEnvelope, hints: Mapping[str, str]) -> None:
    """Reject a request whose advisory routing headers disagree with its (already authenticated) envelope.

    The headers sit outside the HMAC, so they are never trusted: they let a gateway route or rate-limit
    on target and effect without parsing the body, and this check keeps the body from saying something else.
    """
    expected = {WIRE_HINT_TARGET: envelope.payload.get("target"), WIRE_HINT_EFFECT: envelope.effect.value}
    for name, actual in expected.items():
        hint = hints.get(name)
        if hint is not None and hint != actual:
            raise WireError("WIRE_HINT_MISMATCH", f"{name} header does not match the request.")


def check_freshness(payload: Dict[str, Any], window_ms: int, *, current_ms: Optional[int] = None) -> None:
    """Reject a request whose `payload.iat_ms` is missing, malformed, or more than `window_ms` from now.

    The window is symmetric, so a `ReplayGuard` must remember IDs for at least `2 * window_ms`.
    Together they bound replay: nothing outside the window is accepted and nothing inside it twice.
    """
    iat = payload.get("iat_ms")
    now = now_ms() if current_ms is None else current_ms
    valid = type(iat) in (int, float) and math.isfinite(iat) and iat == int(iat) and 0 <= iat <= _MAX_SAFE_INTEGER
    if not valid or abs(now - int(iat)) > window_ms:
        raise WireError("STALE_ENVELOPE", "Request iat_ms is missing, malformed or outside the freshness window.")


def sign_envelope(envelope: CoreEnvelope, secret: bytes) -> str:
    """Compute HMAC-SHA256 authentication tag over the full canonical CoreEnvelope body."""
    sig = hmac.new(secret, canonical_bytes(envelope.body_dict()), hashlib.sha256).hexdigest()
    return f"hmac-sha256:{sig}"


def verify_envelope(envelope: CoreEnvelope, secret: bytes, signature: str) -> bool:
    """Constant-time verification of an envelope HMAC-SHA256 authentication tag."""
    if not signature or not signature.startswith("hmac-sha256:"):
        return False
    expected = hmac.new(secret, canonical_bytes(envelope.body_dict()), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.split(":", 1)[1])


def _decompress_bounded(data: bytes, max_bytes: int = MAX_FRAME_BYTES) -> bytes:
    decomp = zlib.decompressobj()
    if len(data) > max_bytes or max_bytes < 1:
        raise WireError("FRAME_TOO_LARGE", "Compressed payload exceeds max limit.")
    try:
        out = decomp.decompress(data, max_bytes + 1)
    except zlib.error as exc:
        raise WireError("INVALID_FRAME", "Invalid deflate data.") from exc
    if decomp.unconsumed_tail or len(out) > max_bytes:
        raise WireError("FRAME_TOO_LARGE", f"Decompressed payload exceeds max limit ({max_bytes} bytes).")
    if not decomp.eof or decomp.unused_data:
        raise WireError("INVALID_FRAME", "Incomplete or trailing deflate data.")
    return out


def _validate_http_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Only http:// and https:// URLs are permitted (got {url!r}).")


def encode_ndjson_frame(
    envelope: CoreEnvelope,
    *,
    rails_cache: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    signing_secret: Optional[bytes] = None,
) -> bytes:
    data = envelope.to_dict()
    if signing_secret is not None:
        data = dict(data)
        data["$sig"] = sign_envelope(envelope, signing_secret)
    if rails_cache is not None and data.get("rails"):
        rh = content_hash(data["rails"])
        if rh in rails_cache:
            data = dict(data)
            data["rails"] = [{"$rails_ref": rh}]
        elif len(rails_cache) < MAX_RAILS_CACHE_ENTRIES:
            rails_cache[rh] = data["rails"]
    return (canonical_json(data) + "\n").encode("utf-8")


def decode_ndjson_frame(
    line: bytes | str,
    *,
    rails_cache: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    max_frame_bytes: int = MAX_FRAME_BYTES,
    signing_secret: Optional[bytes] = None,
    verify_fn: Optional[Callable[[CoreEnvelope, str], bool]] = None,
) -> CoreEnvelope:
    raw_len = len(line) if isinstance(line, bytes) else len(line.encode("utf-8"))
    if raw_len > max_frame_bytes:
        raise WireError("FRAME_TOO_LARGE", f"NDJSON frame exceeds max size ({max_frame_bytes} bytes).")
    text = line.decode("utf-8") if isinstance(line, bytes) else line
    data = json.loads(text.strip())
    if not isinstance(data, dict):
        raise WireError("INVALID_FRAME", "Wire frame must contain an envelope object.")
    wire_sig = data.pop("$sig", None)
    if set(data) != {"id", "causal_parent", "capability", "budget", "effect", "rails", "provenance", "profile", "payload"}:
        raise WireError("INVALID_FRAME", "Wire frame has missing or unexpected envelope fields.")
    if not all(isinstance(data[field], dict) for field in ("capability", "budget", "profile", "payload")) or not isinstance(data["rails"], list):
        raise WireError("INVALID_FRAME", "Wire envelope contains invalid field types.")
    rails = data.get("rails")
    used_ref = False
    if rails_cache is not None and isinstance(rails, list) and len(rails) == 1 and isinstance(rails[0], dict) and "$rails_ref" in rails[0]:
        rh = rails[0]["$rails_ref"]
        if rh not in rails_cache:
            raise WireError("INVALID_FRAME", f"Missing cached rails for ref {rh}")
        data["rails"] = rails_cache[rh]
        used_ref = True

    expected_id = content_hash({key: value for key, value in data.items() if key != "id"})
    if data["id"] != expected_id:
        raise WireError("INVALID_FRAME", "Envelope integrity error: declared ID does not match the wire body.")
    env = CoreEnvelope.from_dict(data)
    if env.compute_id() != expected_id:
        raise WireError("INVALID_FRAME", "Envelope body does not match the canonical schema.")

    if signing_secret is not None:
        if not isinstance(wire_sig, str) or not verify_envelope(env, signing_secret, wire_sig):
            raise WireError("INVALID_ENVELOPE_SIGNATURE", "INVALID_ENVELOPE_SIGNATURE: Wire envelope failed HMAC verification.")
    if verify_fn is not None:
        if not isinstance(wire_sig, str) or not verify_fn(env, wire_sig):
            raise WireError("INVALID_ENVELOPE_SIGNATURE", "INVALID_ENVELOPE_SIGNATURE: Wire envelope failed verifier check.")

    # Populate rails_cache ONLY after envelope integrity & signature pass, keeping cache bounded
    if rails_cache is not None and not used_ref and isinstance(env.rails, list) and env.rails and len(rails_cache) < MAX_RAILS_CACHE_ENTRIES:
        rails_cache[content_hash(env.rails)] = env.rails
    return env


def encode_batch(
    envelopes: List[CoreEnvelope],
    *,
    compress: bool = True,
    rails_cache: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    signing_secret: Optional[bytes] = None,
) -> bytes:
    raw = b"".join(encode_ndjson_frame(e, rails_cache=rails_cache, signing_secret=signing_secret) for e in envelopes)
    return zlib.compress(raw, level=6) if compress else raw


def decode_batch(
    payload: bytes,
    *,
    compressed: bool = True,
    rails_cache: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    max_bytes: int = MAX_FRAME_BYTES,
    signing_secret: Optional[bytes] = None,
    verify_fn: Optional[Callable[[CoreEnvelope, str], bool]] = None,
) -> List[CoreEnvelope]:
    if not compressed and len(payload) > max_bytes:
        raise WireError("FRAME_TOO_LARGE", f"Batch payload exceeds max limit ({max_bytes} bytes).")
    raw = _decompress_bounded(payload, max_bytes=max_bytes) if compressed else payload
    return [
        decode_ndjson_frame(line, rails_cache=rails_cache, max_frame_bytes=max_bytes, signing_secret=signing_secret, verify_fn=verify_fn)
        for line in raw.splitlines()
        if line.strip()
    ]


class StdioTransport:
    def __init__(self, reader: Optional[IO[bytes]] = None, writer: Optional[IO[bytes]] = None) -> None:
        self.reader = reader if reader is not None else sys.stdin.buffer
        self.writer = writer if writer is not None else sys.stdout.buffer

    def send(self, envelope: CoreEnvelope, *, signing_secret: Optional[bytes] = None) -> None:
        self.writer.write(encode_ndjson_frame(envelope, signing_secret=signing_secret))
        self.writer.flush()

    def receive_all(self, *, signing_secret: Optional[bytes] = None) -> Iterator[CoreEnvelope]:
        while raw_line := self.reader.readline(MAX_FRAME_BYTES + 1):
            if len(raw_line) > MAX_FRAME_BYTES:
                raise WireError("FRAME_TOO_LARGE", "NDJSON frame exceeds max size.")
            if not raw_line.strip():
                continue
            yield decode_ndjson_frame(raw_line, signing_secret=signing_secret)


class HttpTransport:
    def __init__(
        self,
        endpoint_url: str,
        *,
        supported_profiles: Optional[List[str]] = None,
        compress: bool = True,
        timeout_s: float = 15.0,
        max_response_bytes: int = MAX_FRAME_BYTES,
        signing_secret: Optional[bytes] = None,
    ) -> None:
        _validate_http_url(endpoint_url)
        self.endpoint_url = endpoint_url
        self.supported_profiles = supported_profiles or [CORE_PROFILE]
        self.compress = compress
        self.timeout_s = timeout_s
        self.max_response_bytes = max_response_bytes
        self.signing_secret = signing_secret
        self._rails_cache: Dict[str, List[Dict[str, Any]]] = {}

    def send_and_receive(self, envelope: CoreEnvelope) -> tuple[CoreEnvelope, ProfileDescriptor]:
        raw = encode_ndjson_frame(envelope, signing_secret=self.signing_secret)
        if envelope.rails and len(self._rails_cache) < MAX_RAILS_CACHE_ENTRIES:
            self._rails_cache[content_hash(envelope.rails)] = envelope.rails
        headers = {
            "Content-Type": "application/x-sxp-ndjson+json",
            "X-SXP-Profiles": ",".join(self.supported_profiles),
            "Accept-Encoding": "deflate",
        }
        if self.signing_secret is not None:
            headers["X-SXP-Signature"] = sign_envelope(envelope, self.signing_secret)
        target = envelope.payload.get("target")
        for name, value in ((WIRE_HINT_TARGET, target if isinstance(target, str) else None), (WIRE_HINT_EFFECT, envelope.effect.value)):
            hint = encode_wire_hint(value) if value else None
            if hint is not None:
                headers[name] = hint
        body = raw
        if self.compress and len(raw) >= 192:
            z = zlib.compress(raw, level=6)
            if len(z) < len(raw):
                body = z
                headers["Content-Encoding"] = "deflate"

        req = urllib.request.Request(self.endpoint_url, data=body, method="POST", headers=headers)
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
            resp_raw = resp.read(self.max_response_bytes + 1)
            if len(resp_raw) > self.max_response_bytes:
                raise WireError("FRAME_TOO_LARGE", f"HTTP response exceeds max size ({self.max_response_bytes} bytes).")
            if resp.headers.get("Content-Encoding") == "deflate":
                resp_raw = _decompress_bounded(resp_raw, max_bytes=self.max_response_bytes)
            remote_hdr = resp.headers.get("X-SXP-Profiles", CORE_PROFILE)
            remote_profiles = [p.strip() for p in remote_hdr.split(",") if p.strip()]
            reply = decode_ndjson_frame(
                resp_raw,
                rails_cache=self._rails_cache,
                max_frame_bytes=self.max_response_bytes,
                signing_secret=self.signing_secret,
            )
            if reply.causal_parent != envelope.id:
                raise SXPError("INVALID_REPLY", "Reply does not match the request.")
            return reply, negotiate_0rtt_profile(self.supported_profiles, remote_profiles)


class SXPHttpServer:
    """Zero-dependency HTTP server speaking native SXP NDJSON + deflate + X-SXP-Profiles + HMAC + ReplayGuard."""

    def __init__(
        self,
        kernel: Any,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        signing_secret: Optional[bytes] = None,
        replay_guard: Optional[ReplayGuard] = None,
        caller_clearance: Optional[Clearance] = None,
        max_frame_bytes: int = MAX_FRAME_BYTES,
        allow_unsigned: bool = False,
        freshness_window_ms: Optional[int] = None,
        server_profile: bool = False,
    ) -> None:
        if signing_secret == b"" or (signing_secret is None and not allow_unsigned):
            raise ValueError("Provide a wire signing secret or explicitly enable unsigned requests.")
        if server_profile and replay_guard is None:
            replay_guard = ReplayGuard(state_store=kernel.state_store, ttl_ms=max(300_000, 2 * (freshness_window_ms or 0)))
        if freshness_window_ms is not None:
            if type(freshness_window_ms) is not int or freshness_window_ms < 1:
                raise ValueError("freshness_window_ms must be a positive integer.")
            if replay_guard is None:
                replay_guard = ReplayGuard(ttl_ms=max(300_000, 2 * freshness_window_ms))
            elif replay_guard.ttl_ms < 2 * freshness_window_ms:
                raise ValueError("The ReplayGuard must remember IDs for at least twice the freshness window.")
        self.kernel = kernel
        self.signing_secret = signing_secret
        self.freshness_window_ms = freshness_window_ms
        self.replay_guard = replay_guard or ReplayGuard()
        self.caller_clearance = caller_clearance
        if not 1 <= max_frame_bytes <= MAX_FRAME_BYTES:
            raise ValueError("Invalid frame limit.")
        self.max_frame_bytes = max_frame_bytes
        self._rails_cache: Dict[str, List[Dict[str, Any]]] = {}
        self._lock = threading.Lock()
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length <= 0 or length > parent.max_frame_bytes:
                        self.wire_error(413, "FRAME_TOO_LARGE")
                        return
                    raw = self.rfile.read(length)
                    encoding = self.headers.get("Content-Encoding", "identity").lower()
                    if encoding not in ("identity", "deflate"):
                        raise ValueError("Unsupported content encoding.")
                    if encoding == "deflate":
                        raw = _decompress_bounded(raw, max_bytes=parent.max_frame_bytes)
                    hints: Dict[str, str] = {}
                    for name in (WIRE_HINT_TARGET, WIRE_HINT_EFFECT):
                        values = self.headers.get_all(name) or []
                        if len(values) > 1:
                            raise WireError("INVALID_FRAME", f"Duplicate {name} header.")
                        if values:
                            hints[name] = decode_wire_hint(values[0])
                    with parent._lock:
                        reply = parent.kernel.handle_envelope(
                            raw,
                            signing_secret=parent.signing_secret,
                            replay_guard=parent.replay_guard,
                            caller_clearance=parent.caller_clearance,
                            rails_cache=parent._rails_cache,
                            freshness_window_ms=parent.freshness_window_ms,
                            wire_hints=hints,
                        )
                        out_raw = encode_ndjson_frame(reply, signing_secret=parent.signing_secret)
                    if len(out_raw) > parent.max_frame_bytes:
                        self.wire_error(413, "FRAME_TOO_LARGE")
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-sxp-ndjson+json")
                    self.send_header("X-SXP-Profiles", ",".join(parent.kernel.supported_profiles))
                    accept_enc = self.headers.get("Accept-Encoding", "")
                    if "deflate" in accept_enc and len(out_raw) >= 192:
                        z = zlib.compress(out_raw, level=6)
                        if len(z) < len(out_raw):
                            out_raw = z
                            self.send_header("Content-Encoding", "deflate")
                    self.send_header("Content-Length", str(len(out_raw)))
                    self.end_headers()
                    self.wfile.write(out_raw)
                except SXPError as exc:
                    self.wire_error(_WIRE_STATUS.get(exc.code, 400), exc.code)
                except (ValueError, TypeError, KeyError):
                    self.wire_error(400, "INVALID_FRAME")
                except Exception:
                    self.wire_error(500, "EXECUTION_FAILED")

            def wire_error(self, status: int, code: str) -> None:
                msg = json.dumps({"error": {"code": code}}).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(msg)))
                self.end_headers()
                self.wfile.write(msg)

        self._httpd = ThreadingHTTPServer((host, port), _Handler)
        self._thread: Optional[threading.Thread] = None

    @property
    def url(self) -> str:
        host, port = self._httpd.server_address[:2]
        return f"http://{host}:{port}"

    def start_background(self) -> str:
        if self._thread is None:
            self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
            self._thread.start()
        return self.url

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()

    def __enter__(self) -> "SXPHttpServer":
        self.start_background()
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()
