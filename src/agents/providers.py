"""Shared provider clients, failover, and process-local reliability metrics."""
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import os
from threading import Lock
from time import monotonic

GROQ_MODEL = "qwen/qwen3.8-27b"
GEMINI_MODEL = "gemini-3.5-flash-lite"
TIMEOUT_SECONDS = 12
PROVIDERS = ("groq", "gemini")
logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Reply:
    text: str
    tokens: int | None


class MissingCredential(RuntimeError):
    """No API key was configured for this provider."""


LLMProvider = Callable[[str, str], str | Reply]


def model_for(provider: str) -> str:
    default = GROQ_MODEL if provider == "groq" else GEMINI_MODEL
    return os.getenv(f"{provider.upper()}_MODEL", "").strip() or default


def credential_for(provider: str) -> str:
    key = os.getenv(f"{provider.upper()}_API_KEY", "").strip()
    if not key:
        raise MissingCredential
    return key


def call_groq(prompt: str, system: str, model: str | None = None) -> Reply:
    from groq import Groq

    key = credential_for("groq")
    with Groq(api_key=key, timeout=TIMEOUT_SECONDS, max_retries=0) as client:
        response = client.chat.completions.create(
            model=model or model_for("groq"), temperature=0, max_tokens=1024,
            messages=[{"role": "system", "content": system}, {"role": "user", "content": prompt}],
        )
    return Reply(response.choices[0].message.content or "",
                 getattr(response.usage, "total_tokens", None))


def call_gemini(prompt: str, system: str) -> Reply:
    from google import genai
    from google.genai import types

    key = credential_for("gemini")
    options = types.HttpOptions(timeout=TIMEOUT_SECONDS * 1000,
                                retry_options=types.HttpRetryOptions(attempts=1))
    with genai.Client(api_key=key, http_options=options) as client:
        response = client.models.generate_content(
            model=model_for("gemini"), contents=prompt,
            config=types.GenerateContentConfig(
                system_instruction=system, temperature=0, max_output_tokens=2048,
                response_mime_type="application/json",
            ),
        )
    return Reply(response.text or "", getattr(response.usage_metadata, "total_token_count", None))


def failure_status(error: Exception) -> str:
    code = getattr(error, "status_code", None) or getattr(error, "code", None)
    if isinstance(error, MissingCredential):
        return "Not configured"
    if code == 429:
        return "Rate limited"
    if code in (401, 403):
        return "Authentication or access error"
    if code == 404:
        return "Model or endpoint unavailable"
    if code in (408, 504) or "timeout" in type(error).__name__.lower():
        return "Timed out"
    return "Request failed"


class ProviderMetrics:
    """Counts and last observations from completed routes in this process."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._counts = {name: Counter() for name in PROVIDERS}
        self._last: dict[str, dict] = {}
        self._routes: Counter = Counter()
        self._selected: str | None = None

    def record(self, attempts: list[dict], selected: str | None) -> None:
        with self._lock:
            for attempt in attempts:
                name = attempt["provider"]
                if name not in self._counts:
                    continue
                counts = self._counts[name]
                status = attempt["status"]
                if status != "Not configured":
                    counts["requests"] += 1
                if status in ("Accepted", "Invalid response"):
                    counts["responses"] += 1
                counts["invalid"] += status == "Invalid response"
                if attempt["tokens"] is not None:
                    counts["tokens"] += attempt["tokens"]
                    counts["reported_usage"] += 1
                self._last[name] = attempt
            self._routes[selected or "exhausted"] += 1
            self._selected = selected or "exhausted"

    def snapshot(self) -> dict:
        with self._lock:
            rows = []
            for name in PROVIDERS:
                counts = self._counts[name]
                configured = bool(os.getenv(f"{name.upper()}_API_KEY", "").strip())
                last = self._last.get(name)
                rows.append({
                    "provider": name, "model": model_for(name), "configured": configured, "last_attempt": last,
                    "requests": counts["requests"], "responses": counts["responses"], "invalid": counts["invalid"],
                    "tokens": counts["tokens"] if counts["reported_usage"] else None,
                })
            return {"providers": rows, "last_selected": self._selected, "routes": sum(self._routes.values()),
                    "gemini_failovers": self._routes["gemini"], "exhausted": self._routes["exhausted"]}


metrics = ProviderMetrics()


def llm_call_with_fallback(
    prompt: str, system: str, providers: list[tuple[str, LLMProvider]] | None = None,
    *, validate: Callable[[str], None] | None = None,
) -> tuple[str, str]:
    """Try Groq then Gemini, rejecting invalid replies before accepting a provider."""
    chain = providers if providers is not None else [("groq", call_groq), ("gemini", call_gemini)]
    attempts = []
    for name, call in chain:
        started = monotonic()
        status = "Accepted"
        reply = Reply("", None)
        try:
            response = call(prompt, system)
            reply = response if isinstance(response, Reply) else Reply(response, None)
        except Exception as exc:
            status = failure_status(exc)
        else:
            try:
                if not isinstance(reply.text, str) or not reply.text.strip():
                    raise ValueError("Empty response")
                if validate:
                    validate(reply.text)
            except (ValueError, TypeError, KeyError):
                status = "Invalid response"
        attempts.append({
            "provider": name, "status": status,
            "latency_ms": None if status == "Not configured" else round((monotonic() - started) * 1000, 1),
            "tokens": reply.tokens, "at": datetime.now(timezone.utc).isoformat(),
        })
        if status == "Accepted":
            metrics.record(attempts, name)
            return reply.text, name
        logger.warning("LLM provider %s: %s", name, status)
    metrics.record(attempts, None)
    raise RuntimeError("All LLM providers exhausted.")
