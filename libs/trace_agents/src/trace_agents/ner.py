"""GLiNER zero-shot NER adapter for unpatterned sites, apps, and brand mentions (EXT-3)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any

DEFAULT_NER_LABELS = (
    "scam website",
    "fraud app",
    "impersonated brand",
    "payment handle",
    "phone number",
)

# Deterministic zero-shot fallback patterns for offline Core Zone / CPU-mock operation
_BRAND_CUE_RE = re.compile(
    r"\b(State Bank of India|SBI|HDFC Bank|HDFC|ICICI Bank|ICICI|Axis Bank|"
    r"Indian Bank|PNB|UIDAI|Income Tax|NPCI|PhonePe|Paytm|Razorpay|Google Pay|"
    r"Amazon|Flipkart|Tamil Nadu Govt|TN Police|Cyber Crime)\b",
    re.IGNORECASE,
)
_APP_CUE_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9_-]{2,24}(?:\s+(?:Loan|Trade|FX|Pro|Pay|KYC|Cash|Gold|Wallet))?\s*"
    r"(?:App|APK|Portal|Club|Desk))\b"
)
_UNPATTERNED_SITE_RE = re.compile(
    r"\b([a-z0-9][a-z0-9-]{2,32}(?:\s+dot\s+|\.)(?:com|in|xyz|top|vip|online|site|app))\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class NEREntity:
    """Single zero-shot NER span grounded in source text."""

    text: str
    label: str
    start: int
    end: int
    score: float
    backend: str


class GLiNERAdapter:
    """Uses local GLiNER weights when configured, or deterministic zero-shot span fallback."""

    def __init__(self, model_path: str | None = None) -> None:
        self.model_path = model_path or os.environ.get("TRACE_GLINER_MODEL_PATH", "")
        self._model: Any = None
        self._load_attempted = False

    def _try_load_gliner(self) -> Any:
        if self._load_attempted:
            return self._model
        self._load_attempted = True
        if not self.model_path:
            return None
        try:
            from gliner import GLiNER  # type: ignore[import-not-found]

            self._model = GLiNER.from_pretrained(self.model_path, local_files_only=True)
        except Exception:
            self._model = None
        return self._model

    def extract_entities(
        self,
        text: str,
        *,
        labels: tuple[str, ...] = DEFAULT_NER_LABELS,
        threshold: float = 0.45,
    ) -> list[NEREntity]:
        if not text:
            return []

        model = self._try_load_gliner()
        if model is not None:
            raw = model.predict_entities(text, list(labels), threshold=threshold)
            return [
                NEREntity(
                    text=str(ent["text"]),
                    label=str(ent["label"]),
                    start=int(ent["start"]),
                    end=int(ent["end"]),
                    score=round(float(ent.get("score", 0.5)), 4),
                    backend="gliner",
                )
                for ent in raw
            ]

        # Deterministic offline fallback capturing unpatterned brands, apps, and sites
        seen: set[tuple[int, int, str]] = set()
        results: list[NEREntity] = []

        for regex, label, score in (
            (_BRAND_CUE_RE, "impersonated brand", 0.82),
            (_APP_CUE_RE, "fraud app", 0.76),
            (_UNPATTERNED_SITE_RE, "scam website", 0.75),
        ):
            for match in regex.finditer(text):
                val = match.group(1)
                start, end = match.start(1), match.end(1)
                key = (start, end, label)
                if key not in seen:
                    seen.add(key)
                    results.append(
                        NEREntity(
                            text=val,
                            label=label,
                            start=start,
                            end=end,
                            score=score,
                            backend="deterministic-fallback",
                        )
                    )

        results.sort(key=lambda e: e.start)
        return results
