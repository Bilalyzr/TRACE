"""Constrained JSON LLM client supporting llama.cpp server and vLLM."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Literal, Protocol

import httpx


@dataclass(frozen=True)
class LLMResponse:
    """Raw completion result and token/latency accounting from inference backend."""

    content: str
    tokens_in: int
    tokens_out: int
    latency_ms: float
    model_version: str
    model_hash: str


class LLMClientProtocol(Protocol):
    async def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any],
        schema_name: str = "structured_output",
        grammar: str | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse: ...


class ConstrainedLLMClient:
    """OpenAI-compatible client supporting llama.cpp (JSON schema/GBNF) and vLLM guided_json."""

    def __init__(
        self,
        *,
        base_url: str = "http://llama-server:8081",
        backend: Literal["llamacpp", "vllm"] = "llamacpp",
        model_name: str = "qwen3-8b-instruct",
        model_hash: str = "unpinned-dev",
        timeout_seconds: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.backend = backend
        self.model_name = model_name
        self.model_hash = model_hash
        self.timeout_seconds = timeout_seconds

    def build_request_payload(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any],
        schema_name: str,
        grammar: str | None,
        temperature: float,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": self.model_name,
            "temperature": temperature,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": schema_name,
                    "strict": True,
                    "schema": json_schema,
                },
            },
        }
        if self.backend == "llamacpp":
            payload["json_schema"] = json_schema
            if grammar:
                payload["grammar"] = grammar
        elif self.backend == "vllm":
            del payload["response_format"]
            payload["guided_json"] = json_schema
        return payload

    async def generate_json(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        json_schema: dict[str, Any],
        schema_name: str = "structured_output",
        grammar: str | None = None,
        temperature: float = 0.0,
    ) -> LLMResponse:
        payload = self.build_request_payload(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            json_schema=json_schema,
            schema_name=schema_name,
            grammar=grammar,
            temperature=temperature,
        )
        t0 = time.perf_counter()
        async with httpx.AsyncClient(timeout=self.timeout_seconds, trust_env=False) as client:
            resp = await client.post(f"{self.base_url}/v1/chat/completions", json=payload)
            resp.raise_for_status()
            data = resp.json()
        latency_ms = (time.perf_counter() - t0) * 1000.0

        if len(self.model_hash) == 64 and data.get("model") != self.model_name:
            raise ValueError("Inference response model does not match the approved model")
        choices = data.get("choices") or []
        content = ""
        if choices:
            content = str(choices[0].get("message", {}).get("content", ""))
        usage = data.get("usage") or {}
        return LLMResponse(
            content=content,
            tokens_in=int(usage.get("prompt_tokens", 0)),
            tokens_out=int(usage.get("completion_tokens", 0)),
            latency_ms=round(latency_ms, 2),
            model_version=str(data.get("model") or self.model_name),
            model_hash=self.model_hash,
        )
