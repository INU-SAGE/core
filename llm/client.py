from __future__ import annotations

import json
import os
from dataclasses import dataclass
from typing import Any
from urllib import error, request


class LLMClientError(RuntimeError):
    pass


@dataclass
class LLMClient:
    base_url: str = os.environ.get("SAGE_LLM_BASE_URL", "http://127.0.0.1:8000/v1")
    model: str = os.environ.get("SAGE_LLM_MODEL", "qwen2.5-coder")
    api_key: str = os.environ.get("SAGE_LLM_API_KEY", "")
    timeout_sec: int = int(os.environ.get("SAGE_LLM_TIMEOUT_SEC", "60"))

    def _chat_url(self) -> str:
        return f"{self.base_url.rstrip('/')}/chat/completions"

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

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        payload = {
            "model": self.model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        req = request.Request(
            self._chat_url(),
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with request.urlopen(req, timeout=self.timeout_sec) as resp:
                body = resp.read().decode("utf-8")
        except error.URLError as exc:
            raise LLMClientError(f"llm request failed: {exc}") from exc

        try:
            parsed = json.loads(body)
            content = (
                parsed.get("choices", [{}])[0]
                .get("message", {})
                .get("content", "")
            )
        except Exception as exc:
            raise LLMClientError(f"invalid llm response envelope: {exc}") from exc

        if not content:
            raise LLMClientError("empty llm response content")
        return self._extract_json_object(content)
