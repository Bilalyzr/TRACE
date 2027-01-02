"""Synthetic acceptance requests for isolated, loopback-forwarded vLLM and TEI."""

import argparse
import base64
import json
import math
import os
import struct
import zlib
from pathlib import Path

import httpx

VISION = "Qwen2.5-VL-7B-Instruct"
TEXT = (
    ("Payment requested", "payment"),
    ("வானிலை அறிக்கை", "weather"),
    ("भुगतान करें", "payment"),
    ("Weather forecast", "weather"),
    ("பணம் செலுத்தவும்", "payment"),
    ("मौसम का पूर्वानुमान", "weather"),
)


def square(rgb):
    def chunk(kind, data):
        return (
            struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
        )

    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 112, 112, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress((b"\0" + rgb * 112) * 112))
        + chunk(b"IEND", b"")
    )
    return "data:image/png;base64," + base64.b64encode(png).decode("ascii")


def evaluate(client, model):
    def post(port, path, payload):
        response = client.post(f"http://127.0.0.1:{port}/{path}", json=payload)
        response.raise_for_status()
        return response.json()

    def classify(name, content, labels, expected):
        schema = {
            "type": "object",
            "properties": {"label": {"type": "string", "enum": labels}},
            "required": ["label"],
            "additionalProperties": False,
        }
        data = post(
            8001 if name == VISION else 8000,
            "v1/chat/completions",
            {
                "model": name,
                "messages": [{"role": "user", "content": content}],
                "temperature": 0,
                "guided_json": schema,
            },
        )
        if data.get("model") != name or len(data["choices"]) != 1:
            raise ValueError("Unexpected inference model or choices")
        choice = data["choices"][0]
        if choice.get("finish_reason") != "stop" or json.loads(choice["message"]["content"]) != {
            "label": expected
        }:
            raise ValueError("Invalid or incorrect guided classification")

    for text, label in TEXT:
        classify(
            model,
            "Classify as payment or weather. Return JSON with key label. /no_think\n" + text,
            ["payment", "weather"],
            label,
        )
    for label, rgb in (("red", b"\xff\0\0"), ("blue", b"\0\0\xff")):
        classify(
            VISION,
            [
                {
                    "type": "text",
                    "text": "Identify the square color as red or blue. Return JSON with key label.",
                },
                {"type": "image_url", "image_url": {"url": square(rgb)}},
            ],
            ["red", "blue"],
            label,
        )
    info = client.get("http://127.0.0.1:8082/info")
    info.raise_for_status()
    if info.json()["model_id"] not in ("bge-m3", "/models/bge-m3", "BAAI/bge-m3"):
        raise ValueError("Unexpected embedding model")
    vectors = post(8082, "embed", {"inputs": [t for t, _ in TEXT], "normalize": True})
    if len(vectors) != len(TEXT):
        raise ValueError("Missing embeddings")
    for v in vectors:
        if (
            len(v) != 1024
            or not all(type(x) in (float, int) and math.isfinite(x) for x in v)
            or not math.isclose(math.hypot(*v), 1, abs_tol=0.01)
        ):
            raise ValueError("Invalid embedding")
    for i, v in enumerate(vectors):
        scores = [
            (sum(a * b for a, b in zip(v, w, strict=True)), label)
            for j, (w, (_, label)) in enumerate(zip(vectors, TEXT, strict=True))
            if i != j
        ]
        if max(s for s, label in scores if label == TEXT[i][1]) <= max(
            s for s, label in scores if label != TEXT[i][1]
        ):
            raise ValueError("Cross-language retrieval failed")
    return {
        "language_model": model,
        "classifications": len(TEXT),
        "vision": 2,
        "retrieval": len(TEXT),
    }


def check_entities(adapter):
    samples = ("The company is NovaPay.", "நிறுவனத்தின் பெயர் NovaPay.", "कंपनी का नाम NovaPay है।")
    for text in samples:
        spans = adapter.extract_entities(text, labels=("company",))
        if not any(
            span.backend == "gliner"
            and span.label == "company"
            and 0 <= span.start < span.end <= len(text)
            and text[span.start : span.end] == span.text == "NovaPay"
            and 0.45 <= span.score <= 1
            for span in spans
        ):
            raise ValueError("GLiNER missing grounded company or using fallback")
    return len(samples)


if __name__ == "__main__":
    from check_release_inputs import check_models

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("model", choices=("Qwen3-14B", "Qwen3-32B"))
    parser.add_argument("--gliner", type=Path, required=True)
    args = parser.parse_args()
    check_models(args.inputs)
    if not args.gliner.is_dir():
        parser.error("Expected an extracted local GLiNER directory")
    os.environ.update(HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1", HF_HUB_DISABLE_TELEMETRY="1")
    from trace_agents.ner import GLiNERAdapter

    entities = check_entities(GLiNERAdapter(str(args.gliner.resolve())))
    with httpx.Client(trust_env=False, follow_redirects=False, timeout=120) as client:
        print(json.dumps(dict(evaluate(client, args.model), gliner=entities)))
