import json
import runpy
from dataclasses import replace
from pathlib import Path

import httpx
import pytest
from trace_agents.ner import NEREntity
from trace_worker_core.workflows.worker import inference_client

import trace_agents

probe = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/b3_inference.py"))


def test_ner_acceptance_requires_real_backend_and_correct_offsets():
    class Fixture:
        backend = "gliner"
        shift = 0

        def extract_entities(self, text, *, labels):
            start = text.index("NovaPay") + self.shift
            return [NEREntity("NovaPay", labels[0], start, start + 7, 0.9, self.backend)]

    adapter = Fixture()
    assert probe["check_entities"](adapter) == 3
    for adapter.backend, adapter.shift in (("fallback", 0), ("gliner", 1)):
        with pytest.raises(ValueError, match="GLiNER"):
            probe["check_entities"](adapter)


@pytest.mark.parametrize(
    "fault",
    [None, "identity", "label", "constant", "dimension", "embedding_id", "redirect", "vision"],
)
def test_inference_contract(fault):
    labels = iter(["payment", "weather", "payment", "weather", "payment", "weather", "red", "blue"])

    def reply(request):
        assert request.url.host == "127.0.0.1"
        if fault == "redirect":
            return httpx.Response(302, headers={"location": "https://invalid.invalid"})
        if request.url.path == "/info":
            return httpx.Response(
                200, json={"model_id": "wrong" if fault == "embedding_id" else "/models/bge-m3"}
            )
        body = json.loads(request.content)
        if request.url.path == "/embed":
            vectors = []
            for i in range(len(body["inputs"])):
                v = [0.0] * (3 if fault == "dimension" else 1024)
                v[0 if fault == "constant" else i % 2] = 1.0
                vectors.append(v)
            return httpx.Response(200, json=vectors)
        label = next(labels)
        assert label in body["guided_json"]["properties"]["label"]["enum"]
        if label in ("red", "blue"):
            assert body["messages"][0]["content"][1]["image_url"]["url"].startswith(
                "data:image/png;base64,"
            )
            if fault == "vision":
                label = "blue"
        return httpx.Response(
            200,
            json={
                "model": "wrong" if fault == "identity" else body["model"],
                "choices": [
                    {
                        "finish_reason": "stop",
                        "message": {
                            "content": json.dumps({"label": "wrong" if fault == "label" else label})
                        },
                    }
                ],
            },
        )

    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        if fault:
            with pytest.raises((ValueError, httpx.HTTPStatusError)):
                probe["evaluate"](client, "Qwen3-14B")
        else:
            assert probe["evaluate"](client, "Qwen3-32B")["retrieval"] == 6


def test_worker_requires_reviewed_model(monkeypatch):
    monkeypatch.setenv("TRACE_LLM_BASE_URL", "http://qwen:8000")
    monkeypatch.setenv("TRACE_LLM_MODEL", "Qwen3-14B")
    monkeypatch.setenv("TRACE_LLM_BACKEND", "vllm")
    entry = next(m for m in trace_agents.load_model_manifest() if m.id == "Qwen3-14B")
    approved = replace(
        entry,
        version="1",
        quantization="fp16",
        weights_sha256="a" * 64,
        revision="b" * 40,
        reviewer="synthetic",
    )
    monkeypatch.setattr(trace_agents, "load_model_manifest", lambda: [approved])
    assert inference_client().model_hash == "a" * 64
    for changes in (
        {"weights_sha256": ""},
        {"revision": "main"},
        {"quantization": "pending-hardware-profile"},
        {"reviewer": "pending"},
        {"runtime": "tei"},
    ):
        monkeypatch.setattr(
            trace_agents,
            "load_model_manifest",
            lambda changes=changes: [replace(approved, **changes)],
        )
        with pytest.raises(RuntimeError, match="Unapproved"):
            inference_client()

    monkeypatch.setenv("TRACE_LLM_BASE_URL", "https://external.invalid")
    with pytest.raises(RuntimeError, match="private"):
        inference_client()


@pytest.mark.asyncio
async def test_mismatched_response_cannot_inherit_pin(monkeypatch):
    async def wrong_model(self, url, **kwargs):
        assert "guided_json" in kwargs["json"] and "response_format" not in kwargs["json"]
        return httpx.Response(200, request=httpx.Request("POST", url), json={"model": "wrong"})

    monkeypatch.setattr(httpx.AsyncClient, "post", wrong_model)
    client = trace_agents.ConstrainedLLMClient(
        backend="vllm", model_name="Qwen3-32B", model_hash="a" * 64
    )
    with pytest.raises(ValueError, match="approved model"):
        await client.generate_json(
            system_prompt="test", user_prompt="synthetic", json_schema={"type": "object"}
        )
