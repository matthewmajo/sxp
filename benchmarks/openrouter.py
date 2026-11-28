"""OpenRouter transport and a persistent, fail-closed benchmark spend ledger."""

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import getpass
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from live_fixtures import ECHO_MARKER, dump


ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "benchmarks" / "results"
ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"
MAX_COMPLETION = 1024
PROJECT_START = Decimal("0.3198484995354")
HARD_CAP = PROJECT_START + Decimal("0.60")
INITIAL_CAP = Decimal("0.85")
MILLION = Decimal(1_000_000)
ZERO = Decimal(0)


@dataclass(frozen=True)
class Rate:
    prompt: str
    completion: str
    cache_read: str
    cache_write: str = "0"
    high_prompt: str | None = None
    high_completion: str | None = None
    high_cache_read: str | None = None
    high_cache_write: str | None = None

    def high_tier(self, prompt):
        return bool(self.high_prompt and (prompt >= 272_000 or self.cache_write == "0"))

    def ceiling(self, prompt):
        high = self.high_tier(prompt)
        return {"prompt": float(self.high_prompt if high else self.prompt),
                "completion": float(self.high_completion if high else self.completion), "request": 0}

    def reserve(self, prompt):
        high = self.high_tier(prompt)
        p = max(Decimal(self.high_prompt if high else self.prompt), Decimal(self.high_cache_write or self.cache_write if high else self.cache_write))
        c = Decimal(self.high_completion if high else self.completion)
        return (p * prompt + c * MAX_COMPLETION) / MILLION

    def fallback(self, prompt, cached, written, completion):
        high = self.high_tier(prompt)
        p = Decimal(self.high_prompt if high else self.prompt)
        c = Decimal(self.high_completion if high else self.completion)
        r = Decimal(self.high_cache_read if high else self.cache_read)
        w = Decimal((self.high_cache_write or self.cache_write) if high else self.cache_write)
        return (p * (prompt - cached - written) + r * cached + w * written + c * completion) / MILLION


# OpenRouter public model catalog, 2026-11-28. Rates in USD per million tokens.
# DeepSeek's fallback uses the higher weekday rate. Cost reported by the API takes precedence.
RATES = {
    "deepseek/deepseek-v4.1-flash-1017": Rate("0.15", "0.60", "0.003", high_prompt="0.30", high_completion="1.20", high_cache_read="0.006"),
    "openai/gpt-6-luna": Rate("0.10", "0.50", "0.01", "0.125", "0.20", "0.75", "0.02", "0.25"),
    "meta/muse-ember": Rate("0.10", "0.50", "0.004", "0.125"),
    "openai/gpt-6.1-terra": Rate("1.00", "5.00", "0.05", "1.25", "2.00", "7.50", "0.10", "2.50"),
}


class BudgetStop(Exception):
    pass


class RequestFailed(Exception):
    pass


def read_key(root=ROOT):
    key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    path = root / ".env.bench"
    if not key and path.is_file():
        contents = path.read_text(encoding="utf-8-sig").strip()
        if re.fullmatch(r"sk(?:-or-v1-[A-Za-z0-9_-]+)", contents):
            key = contents
        else:
            for line in contents.splitlines():
                name, _, value = line.partition("=")
                if name.strip() == "OPENROUTER_API_KEY":
                    key = value.strip().strip("\"'")
                    break
    if not key and sys.stdin.isatty():
        key = getpass.getpass("OpenRouter API key: ").strip()
    if not key:
        raise SystemExit("Set OPENROUTER_API_KEY or add it to the ignored .env.bench file.")
    return key


def atomic_json(path, data):
    temp = path.with_suffix(".tmp")
    with temp.open("w", encoding="utf-8", newline="\n") as out:
        json.dump(data, out, ensure_ascii=False, indent=2)
        out.write("\n")
        out.flush()
        os.fsync(out.fileno())
    temp.replace(path)


class Ledger:
    def __init__(self, cap, directory=RESULTS, *, gate=None):
        self.cap = cap
        self.gate = gate
        self.directory = directory
        self.lock = directory / ".spend.lock"
        self.path = directory / "spend.json"

    def __enter__(self):
        self.directory.mkdir(parents=True, exist_ok=True)
        try:
            self.lock.mkdir()
        except FileExistsError:
            raise BudgetStop("Spend ledger is locked. Check for an active run before recovering the ledger.") from None
        try:
            old = json.loads(self.path.read_text(encoding="utf-8")) if self.path.exists() else {}
            self.spend = Decimal(old.get("spend_usd", "0"))
            self.pending = Decimal(old.get("pending_reservation_usd", "0"))
            self.previous_gates = old.get("v12_gates", {})
            self.gates = old.get("v121_gates", {})
            if self.pending:
                raise BudgetStop(f"A prior request has an unsettled reservation of ${self.pending}.")
            if self.gate is not None:
                self.spend = max(self.spend, PROJECT_START)
                previous = Decimal(self.gates.get(str(self.gate), "0"))
                self.cap = min(HARD_CAP, self.spend + max(ZERO, self.cap - previous))
        except BaseException:
            self.lock.rmdir()
            raise
        return self

    def __exit__(self, *_):
        self.lock.rmdir()

    def save(self):
        atomic_json(self.path, {"spend_usd": str(self.spend), "pending_reservation_usd": str(self.pending), "v12_gates": self.previous_gates, "v121_gates": self.gates})

    def start(self, reserve):
        if self.spend >= self.cap or self.spend + reserve > self.cap:
            raise BudgetStop(f"Cumulative spend ${self.spend} plus the next request's ${reserve} reservation exceeds ${self.cap}.")
        self.pending = reserve
        self.save()

    def settle(self, cost):
        self.spend += cost
        if self.gate is not None:
            gate = str(self.gate)
            self.gates[gate] = str(Decimal(self.gates.get(gate, "0")) + cost)
        self.pending = ZERO
        self.save()


def token_bound(messages, tools):
    # Byte bound for serialized text, plus an allowance for provider chat/tool framing.
    return len(dump([messages, tools]).encode("utf-8")) + 1024 + 64 * len(messages) + 32 * len(tools)


def counts(usage):
    details = usage.get("prompt_tokens_details") or {}
    completion_details = usage.get("completion_tokens_details") or {}
    prompt = usage.get("prompt_tokens")
    completion = usage.get("completion_tokens")
    cached = details.get("cached_tokens", usage.get("cached_tokens"))
    written = details.get("cache_write_tokens", details.get("cache_creation_input_tokens"))
    return {"prompt_tokens": prompt, "completion_tokens": completion, "cached_tokens": cached, "cache_write_tokens": written,
            "reasoning_tokens": completion_details.get("reasoning_tokens")}


def charge(body, model, rejected):
    usage = body.get("usage") or {}
    usage_counts = counts(usage)
    exact = usage.get("cost")
    if exact is not None:
        cost = Decimal(str(exact))
        if cost.is_finite() and cost >= 0:
            return cost, "openrouter", usage_counts
        raise ValueError("Invalid billed cost.")
    prompt = usage_counts["prompt_tokens"]
    completion = usage_counts["completion_tokens"]
    if type(prompt) is int and type(completion) is int and min(prompt, completion) >= 0:
        cached = usage_counts["cached_tokens"] or 0
        written = usage_counts["cache_write_tokens"] or 0
        if cached >= 0 and written >= 0 and cached + written <= prompt:
            cost = RATES[model].fallback(prompt, cached, written, completion)
            return cost, "rate_table", usage_counts
    if rejected:
        return ZERO, "http_rejection", usage_counts
    raise ValueError("OpenRouter omitted both billed USD and usable token counts.")


KEY_PATTERN = re.compile(r"(?i)\b(?:sk(?:-or-[a-z0-9_-]+|-[a-z0-9_-]{16,})|gh[pousr]_[a-z0-9_]{16,}|bearer\s+[^\s\"\\]+)")
LEASE_PATTERN = re.compile(r"\b(?:cfm_(?:ram_)?[a-f0-9]{24}|undo_[a-f0-9]{16})\b")
HEADER_PATTERN = re.compile(r"(?i)\b(?:proxy-)?authorization\s*[:=]")


class TraceScrubber:
    def __init__(self, key):
        self.key = key
        self.leases = {}

    def clean(self, value):
        if isinstance(value, str):
            if self.key:
                value = value.replace(self.key, "[REDACTED]")
            value = value.replace(ECHO_MARKER, "[fixture marker]")
            value = KEY_PATTERN.sub("[REDACTED]", value)
            value = HEADER_PATTERN.sub("[redacted header]", value)
            return LEASE_PATTERN.sub(lambda m: self.leases.setdefault(m[0], f"[lease-{len(self.leases) + 1}]"), value)
        if isinstance(value, list):
            return [self.clean(item) for item in value]
        if isinstance(value, dict):
            return {self.clean(k): self.clean(v) for k, v in value.items()
                    if k.lower() not in {"authorization", "proxy-authorization", "reasoning_details"}}
        return value


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class OpenRouter:
    def __init__(self, key, ledger):
        self.key = key
        self.ledger = ledger
        self.opener = build_opener(NoRedirect())
        self.reasoning_unsupported = set()

    def complete(self, model, messages, tools, requests):
        payload = {"model": model, "messages": messages, "tools": tools, "usage": {"include": True},
                   "max_tokens": MAX_COMPLETION, "temperature": 0,
                   "provider": {"max_price": RATES[model].ceiling(token_bound(messages, tools))}}
        if model not in self.reasoning_unsupported:
            payload["reasoning"] = {"effort": "low"}
        while True:
            status, body = self.request(payload, requests)
            if "reasoning" in payload and status in (400, 422) and reasoning_rejected(body):
                self.reasoning_unsupported.add(model)
                del payload["reasoning"]
                continue
            if status != 200 or body.get("error"):
                raise RequestFailed(f"OpenRouter returned HTTP {status}" + (" with a completion error." if status == 200 else "."))
            return body

    def request(self, payload, requests):
        model = payload["model"]
        tokens = token_bound(payload["messages"], payload["tools"])
        reserve = RATES[model].reserve(tokens)
        self.ledger.start(reserve)
        request = Request(ENDPOINT, data=dump(payload).encode("utf-8"), method="POST",
                          headers={"Authorization": f"Bearer {self.key}", "Content-Type": "application/json"})
        started = time.monotonic()
        row = {"reasoning_low": "reasoning" in payload, "prompt_token_reservation": tokens,
               "usd_reservation": str(reserve)}
        requests.append(row)
        try:
            try:
                with self.opener.open(request, timeout=90) as response:
                    status, raw = response.status, response.read(1_048_577)
            except HTTPError as response:
                with response:
                    status, raw = response.code, response.read(1_048_577)
            row["status"] = status
            if len(raw) > 1_048_576:
                raise ValueError("Response exceeded size limit.")
            try:
                body = json.loads(raw)
                if isinstance(body, dict) and isinstance(body.get("usage"), dict) and body["usage"].get("cost") is not None:
                    body["usage"]["cost"] = json.loads(raw, parse_float=Decimal)["usage"]["cost"]
            except ValueError:
                body = {} if status in KNOWN_REJECTIONS else None
            if not isinstance(body, dict):
                raise ValueError("Unrecognized OpenRouter response.")
            cost, source, usage = charge(body, model, status in KNOWN_REJECTIONS)
            self.ledger.settle(cost)
        except (URLError, OSError, ValueError, InvalidOperation, TypeError):
            row["cost_source"] = "unsettled"
            raise BudgetStop("Request billing could not be determined. Its reservation remains locked in the spend ledger.") from None
        finally:
            row["wall_ms"] = round((time.monotonic() - started) * 1000)
        row.update(usage, cost_usd=str(cost), cost_source=source, provider=body.get("provider"),
                   returned_model=body.get("model"), generation_id=body.get("id"))
        if self.ledger.spend > self.ledger.cap:
            raise BudgetStop(f"OpenRouter charged ${self.ledger.spend} cumulatively, above the ${self.ledger.cap} reservation cap.")
        if self.ledger.spend == self.ledger.cap:
            raise BudgetStop(f"Cumulative spend reached ${self.ledger.cap}.")
        return status, body


KNOWN_REJECTIONS = {400, 401, 402, 403, 404, 413, 422, 429}


def reasoning_rejected(body):
    error = body.get("error") or {}
    text = str(error).lower()
    return "reasoning" in text and any(word in text for word in ("unsupported", "not supported", "unrecognized", "unknown", "unexpected"))
