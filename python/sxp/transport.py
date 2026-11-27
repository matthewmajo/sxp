"""Transport-agnostic NDJSON & bounded zlib-compressed wire framing, stdio pipes, and HTTP."""
from __future__ import annotations
import json
import sys
from typing import Any, Dict, IO, Iterator, List, Optional
import urllib.parse
import urllib.request
import zlib
from .canonical import canonical_json, content_hash
from .realtime import CORE_PROFILE, negotiate_0rtt_profile
from .types import CoreEnvelope, ProfileDescriptor

MAX_FRAME_BYTES = 16 * 1024 * 1024  # 16 MiB cap prevents decompression / line OOM bombs
MAX_RAILS_CACHE_ENTRIES = 256


def _decompress_bounded(data: bytes, max_bytes: int = MAX_FRAME_BYTES) -> bytes:
    decomp = zlib.decompressobj()
    out = decomp.decompress(data, max_bytes)
    if decomp.unconsumed_tail or len(out) > max_bytes:
        raise ValueError(f"Decompressed payload exceeds max limit ({max_bytes} bytes).")
    tail = decomp.flush()
    if len(out) + len(tail) > max_bytes:
        raise ValueError(f"Decompressed payload exceeds max limit ({max_bytes} bytes).")
    return out + tail


def _validate_http_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Only http:// and https:// URLs are permitted (got {url!r}).")


def encode_ndjson_frame(
    envelope: CoreEnvelope,
    *,
    rails_cache: Optional[Dict[str, List[Dict[str, Any]]]] = None,
) -> bytes:
    data = envelope.to_dict()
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
) -> CoreEnvelope:
    raw_len = len(line) if isinstance(line, bytes) else len(line.encode("utf-8"))
    if raw_len > max_frame_bytes:
        raise ValueError(f"NDJSON frame exceeds max size ({max_frame_bytes} bytes).")
    text = line.decode("utf-8") if isinstance(line, bytes) else line
    data = json.loads(text.strip())
    rails = data.get("rails")
    used_ref = False
    if rails_cache is not None and isinstance(rails, list) and len(rails) == 1 and isinstance(rails[0], dict) and "$rails_ref" in rails[0]:
        rh = rails[0]["$rails_ref"]
        if rh not in rails_cache:
            raise ValueError(f"Missing cached rails for ref {rh}")
        data["rails"] = rails_cache[rh]
        used_ref = True

    env = CoreEnvelope.from_dict(data)
    expected_id = env.compute_id()
    if env.id and env.id != expected_id:
        raise ValueError(f"Envelope integrity error: declared id {env.id} != computed {expected_id}")
    env.id = expected_id

    # Populate rails_cache ONLY after envelope integrity passes, and keep cache strictly bounded
    if rails_cache is not None and not used_ref and isinstance(env.rails, list) and env.rails and len(rails_cache) < MAX_RAILS_CACHE_ENTRIES:
        rails_cache[content_hash(env.rails)] = env.rails
    return env


def encode_batch(
    envelopes: List[CoreEnvelope],
    *,
    compress: bool = True,
    rails_cache: Optional[Dict[str, List[Dict[str, Any]]]] = None,
) -> bytes:
    raw = b"".join(encode_ndjson_frame(e, rails_cache=rails_cache) for e in envelopes)
    return zlib.compress(raw, level=6) if compress else raw


def decode_batch(
    payload: bytes,
    *,
    compressed: bool = True,
    rails_cache: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    max_bytes: int = MAX_FRAME_BYTES,
) -> List[CoreEnvelope]:
    if not compressed and len(payload) > max_bytes:
        raise ValueError(f"Batch payload exceeds max limit ({max_bytes} bytes).")
    raw = _decompress_bounded(payload, max_bytes=max_bytes) if compressed else payload
    return [decode_ndjson_frame(line, rails_cache=rails_cache, max_frame_bytes=max_bytes) for line in raw.splitlines() if line.strip()]


class StdioTransport:
    def __init__(self, reader: Optional[IO[bytes]] = None, writer: Optional[IO[bytes]] = None) -> None:
        self.reader = reader if reader is not None else sys.stdin.buffer
        self.writer = writer if writer is not None else sys.stdout.buffer

    def send(self, envelope: CoreEnvelope) -> None:
        self.writer.write(encode_ndjson_frame(envelope))
        self.writer.flush()

    def receive_all(self) -> Iterator[CoreEnvelope]:
        for raw_line in self.reader:
            if not raw_line.strip():
                continue
            yield decode_ndjson_frame(raw_line)


class HttpTransport:
    def __init__(
        self,
        endpoint_url: str,
        *,
        supported_profiles: Optional[List[str]] = None,
        compress: bool = True,
        timeout_s: float = 15.0,
        max_response_bytes: int = MAX_FRAME_BYTES,
    ) -> None:
        _validate_http_url(endpoint_url)
        self.endpoint_url = endpoint_url
        self.supported_profiles = supported_profiles or [CORE_PROFILE]
        self.compress = compress
        self.timeout_s = timeout_s
        self.max_response_bytes = max_response_bytes
        self._rails_cache: Dict[str, List[Dict[str, Any]]] = {}

    def send_and_receive(self, envelope: CoreEnvelope) -> tuple[CoreEnvelope, ProfileDescriptor]:
        raw = encode_ndjson_frame(envelope, rails_cache=self._rails_cache)
        headers = {
            "Content-Type": "application/x-sxp-ndjson+json",
            "X-SXP-Profiles": ",".join(self.supported_profiles),
            "Accept-Encoding": "deflate",
        }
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
                raise ValueError(f"HTTP response exceeds max size ({self.max_response_bytes} bytes).")
            if resp.headers.get("Content-Encoding") == "deflate":
                resp_raw = _decompress_bounded(resp_raw, max_bytes=self.max_response_bytes)
            remote_hdr = resp.headers.get("X-SXP-Profiles", CORE_PROFILE)
            remote_profiles = [p.strip() for p in remote_hdr.split(",") if p.strip()]
            reply = decode_ndjson_frame(resp_raw, rails_cache=self._rails_cache, max_frame_bytes=self.max_response_bytes)
            return reply, negotiate_0rtt_profile(self.supported_profiles, remote_profiles)
