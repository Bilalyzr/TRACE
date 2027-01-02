"""Versioned Model & Prompt Registry with SHA-256 content pinning (MDL-1, MDL-2)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class ModelManifestEntry:
    id: str
    name: str
    version: str
    quantization: str
    runtime: str
    license: str
    weights_sha256: str
    task_assignment: tuple[str, ...]
    purpose: str
    revision: str = ""
    reviewer: str = ""
    tokenizer: str = ""
    weight_format: str = ""


@dataclass(frozen=True)
class PromptTemplateVersion:
    name: str
    version: str
    template_text: str
    schema: dict[str, Any]
    prompt_hash: str


def load_model_manifest(path: str | Path | None = None) -> list[ModelManifestEntry]:
    candidates = [
        Path(path) if path else None,
        Path("models/manifest.yaml"),
        Path(__file__).resolve().parents[4] / "models" / "manifest.yaml",
    ]
    for cand in candidates:
        if cand is not None and cand.exists():
            raw = yaml.safe_load(cand.read_text(encoding="utf-8")) or {}
            out: list[ModelManifestEntry] = []
            for m in raw.get("models", []):
                out.append(
                    ModelManifestEntry(
                        id=str(m["id"]),
                        name=str(m["name"]),
                        version=str(m.get("version", "1.0.0")),
                        quantization=str(m.get("quantization", "unknown")),
                        runtime=str(m.get("runtime", "unknown")),
                        license=str(m.get("license", "unknown")),
                        weights_sha256=str(m.get("weights_sha256") or m.get("sha256", "")),
                        task_assignment=tuple(str(t) for t in m.get("task_assignment", [])),
                        revision=str(m.get("revision") or ""),
                        reviewer=str(m.get("reviewer") or ""),
                        tokenizer=str(m.get("tokenizer") or ""),
                        weight_format=str(m.get("weight_format") or ""),
                        purpose=str(m.get("purpose", "")),
                    )
                )
            return out
    return []


class PromptRegistry:
    """Loads versioned prompt templates + JSON schemas and computes SHA-256 hashes."""

    def __init__(self, prompts_dir: str | Path | None = None) -> None:
        if prompts_dir is not None:
            self.prompts_dir = Path(prompts_dir)
        else:
            self.prompts_dir = Path(__file__).resolve().parent / "prompts"

    def load(self, name: str, version: str = "v1") -> PromptTemplateVersion:
        md_path = self.prompts_dir / f"{name}.{version}.md"
        schema_path = self.prompts_dir / f"{name}.{version}.schema.json"
        if not md_path.exists():
            raise FileNotFoundError(f"Prompt template not found: {md_path}")
        if not schema_path.exists():
            raise FileNotFoundError(f"Prompt schema not found: {schema_path}")

        template_text = md_path.read_text(encoding="utf-8")
        schema_raw = schema_path.read_text(encoding="utf-8")
        schema = json.loads(schema_raw)
        canonical_schema = json.dumps(schema, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(
            (template_text + "\n" + canonical_schema).encode("utf-8")
        ).hexdigest()
        return PromptTemplateVersion(
            name=name,
            version=version,
            template_text=template_text,
            schema=schema,
            prompt_hash=digest,
        )

    def list_versions(self) -> list[PromptTemplateVersion]:
        out: list[PromptTemplateVersion] = []
        for md_path in sorted(self.prompts_dir.glob("*.md")):
            parts = md_path.stem.rsplit(".", 1)
            if len(parts) == 2:
                out.append(self.load(parts[0], parts[1]))
        return out
