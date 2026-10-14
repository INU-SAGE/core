from __future__ import annotations

import json
import os
import shutil
import shlex
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import requests


# Model families that take `max_completion_tokens` instead of `max_tokens` and reject an
# explicit `temperature`. gpt-6 had to be added on 2026-10-13: without it every call to
# gpt-6-luna answered 400 and the scan ran with no LLM at all while still reporting as an
# LLM run, because a failed call records zero tokens rather than an error in the summary.
_REASONING_MODEL_PREFIXES = ("gpt-5", "gpt-6", "o1", "o3", "o4", "codex")


class LLMClientError(RuntimeError):
    pass


def _env_or_default(key: str, default: str) -> str:
    value = os.environ.get(key)
    return value if value is not None else default


@dataclass
class LLMClient:
    base_url: str = field(default_factory=lambda: _env_or_default("SAGE_LLM_BASE_URL", "http://127.0.0.1:8000/v1"))
    model: str = field(default_factory=lambda: _env_or_default("SAGE_LLM_MODEL", "gpt-5.6-terra"))
    api_key: str = field(default_factory=lambda: _env_or_default("SAGE_LLM_API_KEY", ""))
    timeout_sec: int = field(default_factory=lambda: int(_env_or_default("SAGE_LLM_TIMEOUT_SEC", "60")))
    provider: str = field(default_factory=lambda: _env_or_default("SAGE_LLM_PROVIDER", "auto"))
    skip_ssl_verify: bool = field(default_factory=lambda: _env_or_default("SAGE_LLM_SKIP_SSL_VERIFY", "false").lower() in ("true", "1", "yes"))
    max_output_tokens: int = field(default_factory=lambda: int(_env_or_default("SAGE_LLM_MAX_OUTPUT_TOKENS", "4096")))
    usage_ledger: Any | None = field(default=None, repr=False)
    usage_role: str = "unspecified"
    resolve_failure_ttl_sec: float = field(default_factory=lambda: float(_env_or_default("SAGE_LLM_RESOLVE_FAILURE_TTL_SEC", "30")))
    _resolved_config: tuple[str, str, str] | None = field(default=None, init=False, repr=False)
    _resolution_failure: tuple[float, str] | None = field(default=None, init=False, repr=False)
    _ollama_boot_attempted: bool = field(default=False, init=False, repr=False)
    _session: requests.Session = field(default_factory=requests.Session, init=False, repr=False)

    @staticmethod
    def _is_local_base_url(base_url: str) -> bool:
        try:
            parsed = urlparse(base_url.strip())
        except Exception:
            return False
        return (parsed.hostname or "").lower() in {"127.0.0.1", "localhost", "::1"}

    @classmethod
    def from_env(cls, prefix: str = "SAGE_LLM", fallback_prefix: str | None = "SAGE_LLM") -> "LLMClient":
        def read(name: str, default: str) -> str:
            scoped_key = f"{prefix}_{name}"
            if scoped_key in os.environ:
                return os.environ[scoped_key]
            if fallback_prefix:
                fallback_key = f"{fallback_prefix}_{name}"
                if fallback_key in os.environ:
                    return os.environ[fallback_key]
            return default

        return cls(
            base_url=read("BASE_URL", "http://127.0.0.1:8000/v1"),
            model=read("MODEL", "gpt-5.6-terra"),
            api_key=read("API_KEY", ""),
            timeout_sec=int(read("TIMEOUT_SEC", "60")),
            provider=read("PROVIDER", "auto"),
            skip_ssl_verify=read("SKIP_SSL_VERIFY", "false").lower() in ("true", "1", "yes"),
            max_output_tokens=int(read("MAX_OUTPUT_TOKENS", "4096")),
            resolve_failure_ttl_sec=float(read("RESOLVE_FAILURE_TTL_SEC", "30")),
        )

    @classmethod
    def warmup_from_env(cls, prefix: str = "SAGE_LLM", fallback_prefix: str | None = "SAGE_LLM") -> bool:
        client = cls.from_env(prefix=prefix, fallback_prefix=fallback_prefix)
        if not client._is_local_base_url(client.base_url):
            return False
        client._ensure_provider_running(prefix=prefix, fallback_prefix=fallback_prefix)
        return True

    def _openai_chat_url(self, base_url: str | None = None) -> str:
        target = base_url or self.base_url
        return f"{target.rstrip('/')}/chat/completions"

    def _openai_responses_url(self, base_url: str | None = None) -> str:
        target = base_url or self.base_url
        return f"{target.rstrip('/')}/responses"

    def _ollama_chat_url(self, base_url: str | None = None) -> str:
        target = base_url or self.base_url
        return f"{target.rstrip('/')}/api/chat"

    def _anthropic_messages_url(self, base_url: str | None = None) -> str:
        target = base_url or self.base_url
        return f"{target.rstrip('/')}/messages"

    @staticmethod
    def _extract_json_object(text: str) -> dict[str, Any]:
        text = text.strip()
        if text.startswith("{") and text.endswith("}"):
            try:
                return json.loads(text)
            except json.JSONDecodeError as exc:
                raise LLMClientError(f"model response contained invalid JSON: {exc}") from exc
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end == -1 or start >= end:
            raise LLMClientError("model response did not contain a JSON object")
        try:
            return json.loads(text[start : end + 1])
        except json.JSONDecodeError as exc:
            raise LLMClientError(f"model response contained invalid JSON: {exc}") from exc

    def _request_json(self, url: str, payload: dict[str, Any], headers: dict[str, str] | None = None) -> dict[str, Any]:
        if self.usage_ledger is not None and not self.usage_ledger.can_start():
            raise LLMClientError("LLM cost budget exhausted")
        request_headers = {"Content-Type": "application/json", **(headers or {})}
        if self.api_key and "Authorization" not in request_headers and "x-api-key" not in request_headers:
            request_headers["Authorization"] = f"Bearer {self.api_key}"
        encoded_payload = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        started = time.perf_counter()
        try:
            response = self._session.post(
                url,
                data=encoded_payload,
                headers=request_headers,
                timeout=self.timeout_sec,
                verify=not self.skip_ssl_verify,
            )
            response.raise_for_status()
        except requests.Timeout as exc:
            self._record_usage(None, payload, started, "timeout", str(exc))
            raise LLMClientError(f"llm request timed out after {self.timeout_sec}s") from exc
        except requests.HTTPError as exc:
            response = exc.response
            detail = str(response.text or "") if response is not None else ""
            code = response.status_code if response is not None else "unknown"
            self._record_usage(None, payload, started, f"http_{code}", f"HTTP {code}")
            if detail:
                raise LLMClientError(f"llm request failed: HTTP {code}: {detail}") from exc
            raise LLMClientError(f"llm request failed: HTTP {code}") from exc
        except requests.RequestException as exc:
            self._record_usage(None, payload, started, "request_error", str(exc))
            raise LLMClientError(f"llm request failed: {exc}") from exc

        try:
            parsed = response.json()
        except Exception as exc:
            self._record_usage(None, payload, started, "invalid_envelope", str(exc))
            raise LLMClientError(f"invalid llm response envelope: {exc}") from exc
        if not isinstance(parsed, dict):
            self._record_usage(None, payload, started, "invalid_envelope", "expected JSON object")
            raise LLMClientError("invalid llm response envelope: expected a JSON object")
        self._record_usage(parsed, payload, started, "ok")
        return parsed

    def _record_usage(self, envelope: dict[str, Any] | None, payload: dict[str, Any], started: float, status: str, error: str = "") -> None:
        if self.usage_ledger is None:
            return
        self.usage_ledger.record(
            envelope=envelope,
            provider=self._ledger_provider(),
            model=str(payload.get("model", self.model)),
            role=self.usage_role,
            latency_ms=(time.perf_counter() - started) * 1000.0,
            status=status,
            error=error,
        )

    def _ledger_provider(self) -> str:
        """Name the provider the request actually went to, not the configured label.

        A role may be configured `provider=openai` while pointing at
        api.anthropic.com, in which case the configured label sends the rate-card
        lookup to the wrong key and the call is recorded with no cost.
        """
        if self._resolved_config is not None:
            provider, base_url, _ = self._resolved_config
            if base_url:
                return self._infer_provider_from_url(base_url)
            return provider
        if self.base_url:
            return self._infer_provider_from_url(self.base_url)
        return self.provider

    def attach_usage_ledger(self, ledger: Any, role: str = "unspecified") -> "LLMClient":
        self.usage_ledger = ledger
        self.usage_role = role
        return self

    def _request_get_json(self, url: str) -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        timeout = max(2, min(self.timeout_sec, 5))
        try:
            response = self._session.get(
                url,
                headers=headers,
                timeout=timeout,
                verify=not self.skip_ssl_verify,
            )
            response.raise_for_status()
        except requests.RequestException as exc:
            raise LLMClientError(f"probe failed: {exc}") from exc
        try:
            parsed = response.json()
        except Exception as exc:
            raise LLMClientError(f"probe returned invalid JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise LLMClientError("probe returned invalid JSON: expected a JSON object")
        return parsed

    @staticmethod
    def _infer_provider_from_url(base_url: str) -> str:
        normalized = base_url.strip().lower().rstrip("/")
        if "api.anthropic.com" in normalized:
            return "anthropic"
        if ":11434" in normalized and not normalized.endswith("/v1"):
            return "ollama"
        return "openai"

    @staticmethod
    def _is_anthropic_compat_base_url(base_url: str) -> bool:
        normalized = base_url.strip().lower()
        return "api.anthropic.com" in normalized

    @staticmethod
    def _is_huggingface_router_base_url(base_url: str) -> bool:
        normalized = base_url.strip().lower()
        return "router.huggingface.co" in normalized

    @staticmethod
    def _prefers_responses_api(base_url: str, model: str) -> bool:
        if LLMClient._is_anthropic_compat_base_url(base_url):
            return False
        if LLMClient._is_huggingface_router_base_url(base_url):
            return False
        normalized = model.strip().lower()
        return normalized.startswith(_REASONING_MODEL_PREFIXES)

    @staticmethod
    def _uses_max_completion_tokens(model: str) -> bool:
        """True when the model rejects `max_tokens` and wants `max_completion_tokens`.

        gpt-6 answers 400 "Unsupported parameter: 'max_tokens' is not supported with this
        model." Verified against the live API 2026-10-13.
        """
        return model.strip().lower().startswith(_REASONING_MODEL_PREFIXES)

    @staticmethod
    def _supports_temperature(base_url: str, model: str) -> bool:
        normalized = model.strip().lower()
        if LLMClient._is_anthropic_compat_base_url(base_url):
            # Claude 5-family models answer 400 "`temperature` is deprecated for this
            # model." Verified 2026-10-10: claude-sonnet-5-5 rejects it, claude-sonnet-4-6
            # accepts it.
            return not normalized.startswith(
                ("claude-sonnet-5", "claude-opus-5", "claude-fable-5")
            )
        if normalized.startswith(_REASONING_MODEL_PREFIXES):
            return False
        return True

    @staticmethod
    def _extract_responses_output_text(parsed: dict[str, Any]) -> str:
        direct = parsed.get("output_text")
        if isinstance(direct, str) and direct.strip():
            return direct.strip()

        chunks: list[str] = []
        for item in parsed.get("output", []) if isinstance(parsed.get("output"), list) else []:
            if not isinstance(item, dict):
                continue
            content = item.get("content", [])
            if not isinstance(content, list):
                continue
            for part in content:
                if not isinstance(part, dict):
                    continue
                if part.get("type") in {"output_text", "text"} and isinstance(part.get("text"), str):
                    chunks.append(part["text"])
        return "\n".join(chunk.strip() for chunk in chunks if chunk and chunk.strip()).strip()

    def _provider_kind(self) -> str:
        provider = self.provider.strip().lower()
        if provider in {"openai", "ollama", "anthropic"}:
            return provider
        if provider != "auto":
            raise LLMClientError(f"unsupported llm provider: {self.provider}")
        return self._infer_provider_from_url(self.base_url)

    def _candidate_configs(self) -> list[tuple[str, str, str]]:
        provider = self.provider.strip().lower()
        candidates: list[tuple[str, str, str]] = []

        if provider in {"openai", "ollama", "anthropic"}:
            return [(provider, self.base_url, self.model)]

        if self.base_url.strip():
            candidates.append((self._infer_provider_from_url(self.base_url), self.base_url, self.model))

        candidates.extend(
            [
                ("ollama", "http://127.0.0.1:11434", self.model),
                ("openai", "http://127.0.0.1:8000/v1", self.model),
            ]
        )

        deduped: list[tuple[str, str, str]] = []
        seen: set[tuple[str, str]] = set()
        for item in candidates:
            key = (item[0], item[1])
            if key in seen:
                continue
            seen.add(key)
            deduped.append(item)
        return deduped

    @staticmethod
    def _start_command_from_env(prefix: str, fallback_prefix: str | None = None) -> str:
        scoped_key = f"{prefix}_START_CMD"
        if scoped_key in os.environ:
            return os.environ[scoped_key].strip()
        if fallback_prefix:
            fallback_key = f"{fallback_prefix}_START_CMD"
            if fallback_key in os.environ:
                return os.environ[fallback_key].strip()
        return ""

    def _ensure_provider_running(self, prefix: str = "SAGE_LLM", fallback_prefix: str | None = "SAGE_LLM") -> None:
        provider = self._provider_kind()
        if provider == "ollama":
            self._ensure_ollama_running()
            return
        start_cmd = self._start_command_from_env(prefix=prefix, fallback_prefix=fallback_prefix)
        if not start_cmd:
            return
        try:
            self._resolve_openai_model(self.base_url, self.model)
            return
        except LLMClientError:
            pass
        try:
            subprocess.Popen(
                shlex.split(start_cmd),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
            time.sleep(1.0)
        except Exception:
            return

    def _ensure_ollama_running(self) -> None:
        if self._ollama_boot_attempted:
            return
        self._ollama_boot_attempted = True
        if not shutil.which("ollama"):
            return
        try:
            subprocess.Popen(
                ["ollama", "serve"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
            time.sleep(1.0)
        except Exception:
            return

    def _resolve_ollama_model(self, base_url: str, requested_model: str) -> str:
        payload = self._request_get_json(f"{base_url.rstrip('/')}/api/tags")
        models = payload.get("models", []) if isinstance(payload, dict) else []
        names = [str(item.get("name", "")).strip() for item in models if isinstance(item, dict)]
        names = [name for name in names if name]
        if requested_model:
            return requested_model
        return names[0] if names else requested_model

    def _resolve_openai_model(self, base_url: str, requested_model: str) -> str:
        if self._is_anthropic_compat_base_url(base_url):
            return requested_model
        if self._is_huggingface_router_base_url(base_url):
            return requested_model
        payload = self._request_get_json(f"{base_url.rstrip('/')}/models")
        models = payload.get("data", []) if isinstance(payload, dict) else []
        names = [str(item.get("id", "")).strip() for item in models if isinstance(item, dict)]
        names = [name for name in names if name]
        if requested_model and requested_model in names:
            return requested_model
        return names[0] if names else requested_model

    def _resolve_runtime_config(self) -> tuple[str, str, str]:
        if self._resolved_config is not None:
            return self._resolved_config
        if self._resolution_failure is not None:
            failed_at, message = self._resolution_failure
            if time.monotonic() - failed_at < max(0.0, self.resolve_failure_ttl_sec):
                raise LLMClientError(message)
            self._resolution_failure = None

        errors: list[str] = []
        for provider, base_url, requested_model in self._candidate_configs():
            try:
                if provider == "ollama":
                    self._ensure_ollama_running()
                    model = self._resolve_ollama_model(base_url, requested_model)
                elif provider == "anthropic":
                    model = requested_model
                else:
                    model = self._resolve_openai_model(base_url, requested_model)
                self._resolved_config = (provider, base_url, model)
                self.base_url = base_url
                self.model = model
                self.provider = provider
                self._resolution_failure = None
                return self._resolved_config
            except LLMClientError as exc:
                errors.append(f"{provider}@{base_url}: {exc}")

        if errors:
            message = "no reachable local LLM endpoint found; tried " + "; ".join(errors)
        else:
            message = "no LLM configuration candidates available"
        self._resolution_failure = (time.monotonic(), message)
        raise LLMClientError(message)

    def _generate_openai(
        self,
        system_prompt: str,
        user_prompt: str,
        *,
        as_json: bool,
        base_url: str | None = None,
        model: str | None = None,
    ) -> dict[str, Any] | str:
        target_base_url = base_url or self.base_url
        target_model = model or self.model
        if self._prefers_responses_api(target_base_url, target_model):
            via_responses = self._generate_openai_json_via_responses if as_json else self._generate_openai_text_via_responses
            return via_responses(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                base_url=target_base_url,
                model=target_model,
            )
        payload = {
            "model": target_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if self._supports_temperature(target_base_url, target_model):
            payload["temperature"] = 0.1 if as_json else 0.2
        if self.max_output_tokens > 0:
            key = "max_completion_tokens" if self._uses_max_completion_tokens(target_model) else "max_tokens"
            payload[key] = self.max_output_tokens
        if as_json and not self._is_anthropic_compat_base_url(target_base_url):
            payload["response_format"] = {"type": "json_object"}
        parsed = self._request_json(self._openai_chat_url(base_url), payload)
        content = parsed.get("choices", [{}])[0].get("message", {}).get("content", "")
        if not content:
            raise LLMClientError("empty llm response content")
        return self._extract_json_object(content) if as_json else str(content).strip()

    def _generate_openai_json(self, system_prompt: str, user_prompt: str, base_url: str | None = None, model: str | None = None) -> dict[str, Any]:
        return self._generate_openai(system_prompt, user_prompt, as_json=True, base_url=base_url, model=model)

    def _generate_openai_text(self, system_prompt: str, user_prompt: str, base_url: str | None = None, model: str | None = None) -> str:
        return self._generate_openai(system_prompt, user_prompt, as_json=False, base_url=base_url, model=model)

    def _generate_openai_json_via_responses(self, system_prompt: str, user_prompt: str, base_url: str, model: str) -> dict[str, Any]:
        payload = {
            "model": model,
            "input": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if self._supports_temperature(base_url, model):
            payload["temperature"] = 0.1
        if self.max_output_tokens > 0:
            payload["max_output_tokens"] = self.max_output_tokens
        parsed = self._request_json(self._openai_responses_url(base_url), payload)
        content = self._extract_responses_output_text(parsed)
        if not content:
            raise LLMClientError("empty llm response content")
        return self._extract_json_object(content)

    def _generate_openai_text_via_responses(self, system_prompt: str, user_prompt: str, base_url: str, model: str) -> str:
        payload = {
            "model": model,
            "input": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if self._supports_temperature(base_url, model):
            payload["temperature"] = 0.2
        if self.max_output_tokens > 0:
            payload["max_output_tokens"] = self.max_output_tokens
        parsed = self._request_json(self._openai_responses_url(base_url), payload)
        content = self._extract_responses_output_text(parsed)
        if not content:
            raise LLMClientError("empty llm response content")
        return content

    def _generate_ollama_json(self, system_prompt: str, user_prompt: str, base_url: str | None = None, model: str | None = None) -> dict[str, Any]:
        payload = {
            "model": model or self.model,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if self.max_output_tokens > 0:
            payload["options"]["num_predict"] = self.max_output_tokens
        parsed = self._request_json(self._ollama_chat_url(base_url), payload)
        content = parsed.get("message", {}).get("content", "")
        if not content:
            raise LLMClientError("empty llm response content")
        return self._extract_json_object(content)

    def _generate_ollama_text(self, system_prompt: str, user_prompt: str, base_url: str | None = None, model: str | None = None) -> str:
        payload = {
            "model": model or self.model,
            "stream": False,
            "options": {"temperature": 0.2},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if self.max_output_tokens > 0:
            payload["options"]["num_predict"] = self.max_output_tokens
        parsed = self._request_json(self._ollama_chat_url(base_url), payload)
        content = parsed.get("message", {}).get("content", "")
        if not content:
            raise LLMClientError("empty llm response content")
        return str(content).strip()

    def _generate_anthropic(self, system_prompt: str, user_prompt: str, *, as_json: bool, base_url: str, model: str) -> dict[str, Any] | str:
        payload: dict[str, Any] = {
            "model": model,
            "max_tokens": self.max_output_tokens or 4096,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        if self._supports_temperature(base_url, model):
            payload["temperature"] = 0.1 if as_json else 0.2
        parsed = self._request_json(
            self._anthropic_messages_url(base_url),
            payload,
            headers={"x-api-key": self.api_key, "anthropic-version": "2023-06-01"},
        )
        content = "".join(
            str(part.get("text", ""))
            for part in parsed.get("content", [])
            if isinstance(part, dict) and part.get("type") == "text"
        ).strip()
        if not content:
            raise LLMClientError("empty llm response content")
        return self._extract_json_object(content) if as_json else content

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        provider, base_url, model = self._resolve_runtime_config()
        if provider == "openai":
            return self._generate_openai_json(system_prompt=system_prompt, user_prompt=user_prompt, base_url=base_url, model=model)
        if provider == "anthropic":
            return self._generate_anthropic(system_prompt, user_prompt, as_json=True, base_url=base_url, model=model)
        return self._generate_ollama_json(system_prompt=system_prompt, user_prompt=user_prompt, base_url=base_url, model=model)

    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        provider, base_url, model = self._resolve_runtime_config()
        if provider == "openai":
            return self._generate_openai_text(system_prompt=system_prompt, user_prompt=user_prompt, base_url=base_url, model=model)
        if provider == "anthropic":
            return self._generate_anthropic(system_prompt, user_prompt, as_json=False, base_url=base_url, model=model)
        return self._generate_ollama_text(system_prompt=system_prompt, user_prompt=user_prompt, base_url=base_url, model=model)
