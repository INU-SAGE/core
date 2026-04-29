from __future__ import annotations

import json
import os
import socket
import shutil
import shlex
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse
from urllib import error, request


class LLMClientError(RuntimeError):
    pass


def _env_or_default(key: str, default: str) -> str:
    value = os.environ.get(key)
    return value if value is not None else default


@dataclass
class LLMClient:
    base_url: str = field(default_factory=lambda: _env_or_default("SAGE_LLM_BASE_URL", "http://127.0.0.1:8000/v1"))
    model: str = field(default_factory=lambda: _env_or_default("SAGE_LLM_MODEL", "qwen2.5-coder"))
    api_key: str = field(default_factory=lambda: _env_or_default("SAGE_LLM_API_KEY", ""))
    timeout_sec: int = field(default_factory=lambda: int(_env_or_default("SAGE_LLM_TIMEOUT_SEC", "60")))
    provider: str = field(default_factory=lambda: _env_or_default("SAGE_LLM_PROVIDER", "auto"))
    _resolved_config: tuple[str, str, str] | None = field(default=None, init=False, repr=False)
    _ollama_boot_attempted: bool = field(default=False, init=False, repr=False)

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
            model=read("MODEL", "qwen2.5-coder"),
            api_key=read("API_KEY", ""),
            timeout_sec=int(read("TIMEOUT_SEC", "60")),
            provider=read("PROVIDER", "auto"),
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

    def _ollama_chat_url(self, base_url: str | None = None) -> str:
        target = base_url or self.base_url
        return f"{target.rstrip('/')}/api/chat"

    @staticmethod
    def _extract_json_object(text: str) -> dict[str, Any]:
        text = text.strip()
        if text.startswith("{") and text.endswith("}"):
            return json.loads(text)
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end == -1 or start >= end:
            raise LLMClientError("model response did not contain a JSON object")
        return json.loads(text[start : end + 1])

    def _request_json(self, url: str, payload: dict[str, Any]) -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with request.urlopen(req, timeout=self.timeout_sec) as resp:
                body = resp.read().decode("utf-8")
        except error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8")
            except Exception:
                detail = ""
            if detail:
                raise LLMClientError(f"llm request failed: HTTP {exc.code}: {detail}") from exc
            raise LLMClientError(f"llm request failed: HTTP {exc.code}") from exc
        except error.URLError as exc:
            raise LLMClientError(f"llm request failed: {exc}") from exc
        except (TimeoutError, socket.timeout) as exc:
            raise LLMClientError(f"llm request timed out after {self.timeout_sec}s") from exc
        except OSError as exc:
            raise LLMClientError(f"llm request failed: {exc}") from exc

        try:
            return json.loads(body)
        except Exception as exc:
            raise LLMClientError(f"invalid llm response envelope: {exc}") from exc

    def _request_get_json(self, url: str) -> dict[str, Any]:
        req = request.Request(url, headers={"Content-Type": "application/json"}, method="GET")
        try:
            with request.urlopen(req, timeout=max(2, min(self.timeout_sec, 5))) as resp:
                body = resp.read().decode("utf-8")
        except Exception as exc:
            raise LLMClientError(f"probe failed: {exc}") from exc
        try:
            return json.loads(body)
        except Exception as exc:
            raise LLMClientError(f"probe returned invalid JSON: {exc}") from exc

    @staticmethod
    def _infer_provider_from_url(base_url: str) -> str:
        normalized = base_url.strip().lower().rstrip("/")
        if ":11434" in normalized and not normalized.endswith("/v1"):
            return "ollama"
        return "openai"

    def _provider_kind(self) -> str:
        provider = self.provider.strip().lower()
        if provider in {"openai", "ollama"}:
            return provider
        if provider != "auto":
            raise LLMClientError(f"unsupported llm provider: {self.provider}")
        return self._infer_provider_from_url(self.base_url)

    def _candidate_configs(self) -> list[tuple[str, str, str]]:
        provider = self.provider.strip().lower()
        explicit_base = os.environ.get("SAGE_LLM_BASE_URL")
        explicit_model = os.environ.get("SAGE_LLM_MODEL", self.model)
        candidates: list[tuple[str, str, str]] = []

        if provider in {"openai", "ollama"}:
            return [(provider, self.base_url, self.model)]

        if explicit_base:
            candidates.append((self._infer_provider_from_url(explicit_base), explicit_base, explicit_model))

        candidates.extend(
            [
                ("ollama", "http://127.0.0.1:11434", explicit_model),
                ("openai", "http://127.0.0.1:8000/v1", explicit_model),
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
        if requested_model and requested_model in names:
            return requested_model
        return names[0] if names else requested_model

    def _resolve_openai_model(self, base_url: str, requested_model: str) -> str:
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

        errors: list[str] = []
        for provider, base_url, requested_model in self._candidate_configs():
            try:
                if provider == "ollama":
                    self._ensure_ollama_running()
                    model = self._resolve_ollama_model(base_url, requested_model)
                else:
                    model = self._resolve_openai_model(base_url, requested_model)
                self._resolved_config = (provider, base_url, model)
                self.base_url = base_url
                self.model = model
                self.provider = provider
                return self._resolved_config
            except LLMClientError as exc:
                errors.append(f"{provider}@{base_url}: {exc}")

        if errors:
            raise LLMClientError("no reachable local LLM endpoint found; tried " + "; ".join(errors))
        raise LLMClientError("no LLM configuration candidates available")

    def _generate_openai_json(self, system_prompt: str, user_prompt: str, base_url: str | None = None, model: str | None = None) -> dict[str, Any]:
        payload = {
            "model": model or self.model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        parsed = self._request_json(self._openai_chat_url(base_url), payload)
        content = parsed.get("choices", [{}])[0].get("message", {}).get("content", "")
        if not content:
            raise LLMClientError("empty llm response content")
        return self._extract_json_object(content)

    def _generate_openai_text(self, system_prompt: str, user_prompt: str, base_url: str | None = None, model: str | None = None) -> str:
        payload = {
            "model": model or self.model,
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        parsed = self._request_json(self._openai_chat_url(base_url), payload)
        content = parsed.get("choices", [{}])[0].get("message", {}).get("content", "")
        if not content:
            raise LLMClientError("empty llm response content")
        return str(content).strip()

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
        parsed = self._request_json(self._ollama_chat_url(base_url), payload)
        content = parsed.get("message", {}).get("content", "")
        if not content:
            raise LLMClientError("empty llm response content")
        return str(content).strip()

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        provider, base_url, model = self._resolve_runtime_config()
        if provider == "openai":
            return self._generate_openai_json(system_prompt=system_prompt, user_prompt=user_prompt, base_url=base_url, model=model)
        return self._generate_ollama_json(system_prompt=system_prompt, user_prompt=user_prompt, base_url=base_url, model=model)

    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        provider, base_url, model = self._resolve_runtime_config()
        if provider == "openai":
            return self._generate_openai_text(system_prompt=system_prompt, user_prompt=user_prompt, base_url=base_url, model=model)
        return self._generate_ollama_text(system_prompt=system_prompt, user_prompt=user_prompt, base_url=base_url, model=model)
