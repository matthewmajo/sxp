"""Reference adapter for a small tenant. Each transaction owns one JSON document."""
import math
from time import time
from sxp.state import LedgerStore, DEFAULT_MAX_NONCES
from sxp.types import WireError


class DocumentStore(LedgerStore):
    def transaction(self, change):
        raise NotImplementedError

    def live(self, change, now=None):
        now = int(time() * 1000) if now is None else now
        def apply(entries):
            for key, (_, expiry) in list(entries.items()):
                if expiry is not None and expiry < now:
                    del entries[key]
            return change(entries)
        return self.transaction(apply)

    def get(self, key):
        return self.live(lambda entries: entries.get(key, [None])[0])

    def set(self, key, value, *, ttl_ms=None):
        expiry = None if ttl_ms is None else int(time() * 1000) + ttl_ms
        self.live(lambda entries: entries.update({key: [value, expiry]}))

    def delete(self, key):
        return self.live(lambda entries: entries.pop(key, None) is not None)

    def scan_prefix(self, prefix):
        return self.live(lambda entries: sorted((k, v[0]) for k, v in entries.items() if k.startswith(prefix)))

    def replace_if_equal(self, key, expected, value):
        def change(entries):
            if key not in entries or entries[key][0] != expected:
                return False
            if value is None:
                del entries[key]
            else:
                entries[key][0] = value
            return True
        return self.live(change)

    def reserve_if_under(self, key, delta, limit, *, ttl_ms=None):
        if not math.isfinite(delta) or delta < 0 or not math.isfinite(limit):
            raise ValueError("Invalid reservation")
        def change(entries):
            expiry = None if ttl_ms is None else int(time() * 1000) + ttl_ms
            current, expiry = entries.get(key, [0, expiry])
            total = current + delta
            if total <= limit:
                entries[key] = [total, expiry]
            return total <= limit, total
        return self.live(change)

    def incr_atomic(self, key, delta):
        def change(entries):
            current, expiry = entries.get(key, [0, None])
            total = max(0, current + delta)
            entries[key] = [total, expiry]
            return total
        return self.live(change)

    def check_and_mark_nonce(self, nonce, *, ttl_ms=300_000, current_ms=None):
        now = int(time() * 1000) if current_ms is None else current_ms
        def change(entries):
            key = "nonce:" + nonce
            if key in entries:
                return False
            if sum(k.startswith("nonce:") for k in entries) >= DEFAULT_MAX_NONCES:
                raise WireError("REPLAY_CAPACITY_EXCEEDED", "Replay window full")
            entries[key] = [True, now + ttl_ms]
            return True
        return self.live(change, now)
