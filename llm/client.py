from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any
from urllib import error, request


class LLMClientError(RuntimeError):
    pass


@dataclass
class LLMClient:
    base_url: str = field(default_factory=lambda: os.environ.get("SAGE_LLM_BASE_URL", "http://127.0.0.1:8000/v1"))
    model: str = field(default_factory=lambda: os.environ.get("SAGE_LLM_MODEL", "qwen2.5-coder"))
    api_key: str = field(default_factory=lambda: os.environ.get("SAGE_LLM_API_KEY", ""))
    timeout_sec: int = field(default_factory=lambda: int(os.environ.get("SAGE_LLM_TIMEOUT_SEC", "60")))
    provider: str = field(default_factory=lambda: os.environ.get("SAGE_LLM_PROVIDER", "auto"))

    def _openai_chat_url(self) -> str:
        return f"{self.base_url.rstrip('/')}/chat/completions"

    def _ollama_chat_url(self) -> str:
        return f"{self.base_url.rstrip('/')}/api/chat"

    def _provider_kind(self) -> str:
        provider = self.provider.strip().lower()
        if provider in {"openai", "ollama"}:
            return provider
        if provider != "auto":
            raise LLMClientError(f"unsupported llm provider: {self.provider}")

        # Auto-detect common local defaults. Ollama usually runs on :11434 and exposes /api/chat.
        normalized = self.base_url.strip().lower().rstrip("/")
        if ":11434" in normalized and not normalized.endswith("/v1"):
            return "ollama"
        return "openai"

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

        try:
            return json.loads(body)
        except Exception as exc:
            raise LLMClientError(f"invalid llm response envelope: {exc}") from exc

    def _generate_openai_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        payload = {
            "model": self.model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        parsed = self._request_json(self._openai_chat_url(), payload)
        content = parsed.get("choices", [{}])[0].get("message", {}).get("content", "")
        if not content:
            raise LLMClientError("empty llm response content")
        return self._extract_json_object(content)

    def _generate_ollama_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        payload = {
            "model": self.model,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.1},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        parsed = self._request_json(self._ollama_chat_url(), payload)
        content = parsed.get("message", {}).get("content", "")
        if not content:
            raise LLMClientError("empty llm response content")
        return self._extract_json_object(content)

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        provider = self._provider_kind()
        if provider == "openai":
            return self._generate_openai_json(system_prompt=system_prompt, user_prompt=user_prompt)
        return self._generate_ollama_json(system_prompt=system_prompt, user_prompt=user_prompt)
