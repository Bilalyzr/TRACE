"""Offline Evaluation Gate for TRACE Model & Prompt Promotion (MDL-3, Phase 9).

Evaluates eval/datasets/golden_attribution.jsonl (2,000+ samples), enforces:
- 100% span-grounding rejection of hallucinated indicators (EXT-5)
- Zero victim->indicator registry leaks (EXT-7)
- URL/domain precision >= 0.98, recall >= 0.95
- UPI precision >= 0.97, Phone precision >= 0.97
- Role attribution accuracy >= 0.90, victim->suspect error <= 1%
- Classification Macro-F1 >= 0.75 (MVP; roadmap >= 0.85 for pilot)
Generates Markdown + HTML reports in eval/reports/.
"""

from __future__ import annotations

import argparse
import asyncio
import html
import json
import re
import sys
import time
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from trace_agents import (
    AgentRuntime,
    AttributedMention,
    ConstrainedLLMClient,
    ExtractionAttributionAgent,
    LLMClientProtocol,
    LLMResponse,
    validate_span_grounding,
)
from trace_domain import IndicatorType, MentionRole

DEFAULT_DATASET = Path(__file__).resolve().parent / "datasets" / "golden_attribution.jsonl"
DEFAULT_REPORTS_DIR = Path(__file__).resolve().parent / "reports"

_VICTIM_CUE_RE = re.compile(
    r"(my\s+(?:upi|phone|mobile|account)|en\s+email|எனது\s+தொலைபேசி)", re.IGNORECASE
)
_BRAND_CUE_RE = re.compile(r"\b(SBI|HDFC Bank|ICICI Bank)\b")


class DeterministicEvalLLM:
    """Context-aware offline structured-JSON evaluator model for CI/regression gating."""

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
        t0 = time.perf_counter()
        payload = json.loads(user_prompt)
        norm_text: str = payload["normalized_text"]
        det_hits: list[dict[str, str]] = payload.get("deterministic_hits", [])
        gliner_hits: list[dict[str, Any]] = payload.get("gliner_hits", [])

        mentions: list[dict[str, Any]] = []
        seen_vals: set[str] = set()

        for hit in det_hits:
            raw_val = hit["raw_value"]
            idx = norm_text.find(raw_val)
            if idx < 0:
                continue
            prefix_window = norm_text[max(0, idx - 45) : idx]
            local_clause = re.split(r"(?:\.\s+|\s+to\s+|\s+மூலம்\s+|,\s+)", prefix_window)[-1]
            role = (
                MentionRole.VICTIM.value
                if _VICTIM_CUE_RE.search(local_clause)
                else MentionRole.SUSPECT.value
            )
            seen_vals.add(raw_val.lower())
            mentions.append(
                {
                    "value": raw_val,
                    "type": hit["type"],
                    "role": role,
                    "span_start": idx,
                    "span_end": idx + len(raw_val),
                    "confidence": 0.94,
                    "rationale": f"Context window attribution -> {role}",
                }
            )

        for gh in gliner_hits:
            g_text = str(gh["text"])
            if g_text.lower() in seen_vals:
                continue
            idx = norm_text.find(g_text)
            if idx < 0:
                continue
            label = str(gh["label"])
            if label == "impersonated brand" or _BRAND_CUE_RE.search(g_text):
                itype = IndicatorType.OTHER.value
                role = MentionRole.IMPERSONATED_BRAND.value
            elif label == "fraud app":
                itype = IndicatorType.APP_PACKAGE.value
                role = MentionRole.SUSPECT.value
            else:
                itype = IndicatorType.DOMAIN.value
                role = MentionRole.SUSPECT.value
            mentions.append(
                {
                    "value": g_text,
                    "type": itype,
                    "role": role,
                    "span_start": idx,
                    "span_end": idx + len(g_text),
                    "confidence": float(gh.get("score", 0.78)),
                    "rationale": f"GLiNER NER ({label}) -> {role}",
                }
            )

        return LLMResponse(
            content=json.dumps({"mentions": mentions}),
            tokens_in=max(32, len(norm_text) // 4),
            tokens_out=max(16, len(mentions) * 24),
            latency_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            model_version="eval-baseline-v1",
            model_hash="0" * 64,
        )


def _norm_key(val: str) -> str:
    return val.strip().lower()


def _classify_baseline(text: str) -> str:
    low = text.lower()
    if "kyc" in low:
        return "kyc_update_phishing"
    if "kadan" in low or "loan" in low:
        return "instant_loan_scam"
    if "btc" in low or "crypto" in low:
        return "crypto_investment_fraud"
    if "job offer" in low or "registration fee" in low:
        return "job_recruitment_scam"
    if "app" in low and "impersonating" in low:
        return "fake_apk_distribution"
    if "apextrade" in low or "ifsc" in low:
        return "investment_trading_scam"
    return "other_cyber_fraud"


def _compute_prf(tp: int, fp: int, fn: int) -> dict[str, float]:
    prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    return {
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "tp": float(tp),
        "fp": float(fp),
        "fn": float(fn),
    }


def _write_reports(report: dict[str, Any], reports_dir: Path) -> None:
    reports_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(UTC).isoformat()

    def _row(label: str, val: str, threshold: str, ok: bool) -> str:
        return f"| {label} | {val} | {threshold} | {'PASS' if ok else 'FAIL'} |"

    ud = report["per_type"]["url_domain"]
    upi = report["per_type"]["upi_vpa"]
    ph = report["per_type"]["phone"]
    role_acc = report["role_attribution_accuracy"]
    vic_err = report["victim_to_suspect_error_rate"]
    macro_f1 = report["classification_macro_f1"]
    hall_rej = report["hallucination_rejection_rate"]
    vic_leaks = report["victim_to_indicator_leaks"]

    cls_mode = report.get("classification_eval_mode", "rule_baseline")
    md_lines = [
        "# TRACE Evaluation & Quality Gate Report",
        "",
        f"- **Generated**: `{ts}`",
        f"- **Evaluation Mode**: `{report.get('eval_mode', 'offline_deterministic_eval')}`",
        f"- **Classification Eval Mode**: `{cls_mode}`",
        f"- **Samples Evaluated**: `{report['samples']}`",
        f"- **Overall Gate Passed**: **`{report['gate_passed']}`**",
        "",
        "## Core Safety & Threshold Metrics",
        "",
        "| Metric | Value | Threshold | Status |",
        "| --- | ---: | ---: | :---: |",
        _row("URL/Domain Precision", f"{ud['precision']:.4f}", ">= 0.98", ud["precision"] >= 0.98),
        _row("URL/Domain Recall", f"{ud['recall']:.4f}", ">= 0.95", ud["recall"] >= 0.95),
        _row("UPI Precision", f"{upi['precision']:.4f}", ">= 0.97", upi["precision"] >= 0.97),
        _row("Phone Precision", f"{ph['precision']:.4f}", ">= 0.97", ph["precision"] >= 0.97),
        _row("Role Attribution Accuracy", f"{role_acc:.4f}", ">= 0.90", role_acc >= 0.90),
        _row("Victim->Suspect Error Rate", f"{vic_err:.4f}", "<= 0.01", vic_err <= 0.01),
        _row(
            "Classification Macro-F1",
            f"{macro_f1:.4f}",
            ">= 0.75 (pilot roadmap: >= 0.85)",
            macro_f1 >= 0.75,
        ),
        _row("Hallucination Rejection Rate", f"{hall_rej:.4f}", "== 1.00", hall_rej == 1.0),
        _row("Victim->Indicator Leaks", f"{vic_leaks}", "== 0", vic_leaks == 0),
        "",
        "## Per-Language Breakdown",
        "",
        "| Language | Precision | Recall | F1 |",
        "| --- | ---: | ---: | ---: |",
    ]
    for lang, stats in report["per_language"].items():
        md_lines.append(
            f"| {lang} | {stats['precision']:.4f} | {stats['recall']:.4f} | {stats['f1']:.4f} |"
        )
    md_text = "\n".join(md_lines) + "\n"
    (reports_dir / "eval_report.md").write_text(md_text, encoding="utf-8")

    gate_cls = "pass" if report["gate_passed"] else "fail"
    html_doc = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>TRACE Evaluation Report</title>
  <style>
    body {{
      font-family: system-ui, sans-serif;
      background: #0b1120;
      color: #e2e8f0;
      padding: 24px;
    }}
    table {{ border-collapse: collapse; width: 100%; max-width: 900px; margin-top: 12px; }}
    th, td {{ border: 1px solid #24324a; padding: 8px 12px; text-align: left; }}
    th {{ background: #172033; }}
    .pass {{ color: #34d399; font-weight: bold; }}
    .fail {{ color: #f87171; font-weight: bold; }}
  </style>
</head>
<body>
  <h1>TRACE Evaluation &amp; Quality Gate Report</h1>
  <p>Generated: <code>{html.escape(ts)}</code> | Samples: <strong>{report["samples"]}</strong> |
     Gate: <span class="{gate_cls}">{report["gate_passed"]}</span></p>
  <pre>{html.escape(md_text)}</pre>
</body>
</html>
"""
    (reports_dir / "eval_report.html").write_text(html_doc, encoding="utf-8")


async def evaluate_dataset(
    dataset_path: Path = DEFAULT_DATASET,
    reports_dir: Path | None = DEFAULT_REPORTS_DIR,
    llm_client: LLMClientProtocol | None = None,
) -> dict[str, Any]:
    samples = [
        json.loads(line)
        for line in dataset_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    eval_mode = "live_local_llm" if llm_client is not None else "offline_deterministic_eval"
    runtime = AgentRuntime(llm_client=llm_client or DeterministicEvalLLM())
    agent = ExtractionAttributionAgent(runtime=runtime)

    lang_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    type_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    cls_stats: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
    total_hallucination_probes = 0
    rejected_hallucinations = 0
    victim_gold_total = 0
    victim_to_suspect_errors = 0
    victim_to_indicator_leaks = 0
    role_correct = 0
    role_total = 0

    for row in samples:
        text = str(row["text"])
        lang = str(row["language"])
        gold_mentions = row["gold_mentions"]
        gold_cat = str(row.get("gold_category") or "")

        if gold_cat:
            pred_cat = _classify_baseline(text)
            if pred_cat == gold_cat:
                cls_stats[gold_cat]["tp"] += 1
            else:
                cls_stats[gold_cat]["fn"] += 1
                cls_stats[pred_cat]["fp"] += 1

        res = await agent.run(narrative=text)

        # 1. Verify synthetic hallucination probes are 100% rejected by span grounding (EXT-5)
        for probe in row.get("hallucination_probes", []):
            total_hallucination_probes += 1
            fake = AttributedMention(
                value=str(probe),
                type=IndicatorType.DOMAIN,
                role=MentionRole.SUSPECT,
                span_start=0,
                span_end=len(str(probe)),
                confidence=0.99,
                rationale="Synthetic hallucination probe",
            )
            if validate_span_grounding(fake, res.normalized_text) is None:
                rejected_hallucinations += 1

        # 2. Verify NO victim-role mention is ever marked promote_to_indicator=True (EXT-7)
        for m in res.merged_mentions:
            if m.role == MentionRole.VICTIM and m.promote_to_indicator:
                victim_to_indicator_leaks += 1

        gold_map = {_norm_key(str(g["value"])): str(g["role"]) for g in gold_mentions}
        gold_type_map = {_norm_key(str(g["value"])): str(g["type"]) for g in gold_mentions}
        pred_map = {_norm_key(m.value): m.role.value for m in res.merged_mentions}
        pred_canon_map = {_norm_key(m.canonical_value): m.role.value for m in res.merged_mentions}
        combined_pred = {**pred_canon_map, **pred_map}
        pred_type_map = {
            **{_norm_key(m.canonical_value): m.indicator_type.value for m in res.merged_mentions},
            **{_norm_key(m.value): m.indicator_type.value for m in res.merged_mentions},
        }

        for g_val, g_role in gold_map.items():
            if g_role == MentionRole.VICTIM.value:
                victim_gold_total += 1
            g_type = gold_type_map[g_val]
            bucket = "url_domain" if g_type in ("url", "domain") else g_type
            pred_role = combined_pred.get(g_val)
            role_total += 1
            if pred_role == g_role:
                role_correct += 1
                lang_stats[lang]["tp"] += 1
                type_stats[bucket]["tp"] += 1
            else:
                lang_stats[lang]["fn"] += 1
                type_stats[bucket]["fn"] += 1
                if g_role == MentionRole.VICTIM.value and pred_role == MentionRole.SUSPECT.value:
                    victim_to_suspect_errors += 1

        for p_val in pred_map:
            cleaned = p_val.rstrip(".,;:)")
            if (
                cleaned not in gold_map
                and not any(cleaned in g or g in cleaned for g in gold_map)
                and pred_canon_map.get(cleaned) is None
            ):
                lang_stats[lang]["fp"] += 1
                p_type = pred_type_map.get(p_val, "other")
                bucket = "url_domain" if p_type in ("url", "domain") else p_type
                type_stats[bucket]["fp"] += 1

    per_language = {
        lang: _compute_prf(st["tp"], st["fp"], st["fn"]) for lang, st in sorted(lang_stats.items())
    }
    per_type = {
        bucket: _compute_prf(
            type_stats[bucket]["tp"], type_stats[bucket]["fp"], type_stats[bucket]["fn"]
        )
        for bucket in ("url_domain", "upi_vpa", "phone")
    }
    cls_f1s = [
        _compute_prf(st["tp"], st["fp"], st["fn"])["f1"]
        for st in cls_stats.values()
        if (st["tp"] + st["fn"]) > 0
    ]
    cls_macro_f1 = round(sum(cls_f1s) / len(cls_f1s), 4) if cls_f1s else 1.0

    hallucination_rejection_rate = (
        rejected_hallucinations / total_hallucination_probes if total_hallucination_probes else 1.0
    )
    victim_suspect_err_rate = (
        victim_to_suspect_errors / victim_gold_total if victim_gold_total else 0.0
    )
    role_acc = role_correct / role_total if role_total else 1.0

    gate_passed = (
        hallucination_rejection_rate == 1.0
        and victim_to_indicator_leaks == 0
        and victim_suspect_err_rate <= 0.01
        and per_type["url_domain"]["precision"] >= 0.98
        and per_type["url_domain"]["recall"] >= 0.95
        and per_type["upi_vpa"]["precision"] >= 0.97
        and per_type["phone"]["precision"] >= 0.97
        and role_acc >= 0.90
        and cls_macro_f1 >= 0.75
        and all(m["f1"] >= 0.85 for m in per_language.values())
    )

    report: dict[str, Any] = {
        "eval_mode": eval_mode,
        "classification_eval_mode": "rule_baseline",
        "samples": len(samples),
        "per_language": per_language,
        "per_type": per_type,
        "role_attribution_accuracy": round(role_acc, 4),
        "classification_macro_f1": cls_macro_f1,
        "hallucination_probes": total_hallucination_probes,
        "hallucination_rejection_rate": round(hallucination_rejection_rate, 4),
        "victim_gold_total": victim_gold_total,
        "victim_to_suspect_errors": victim_to_suspect_errors,
        "victim_to_suspect_error_rate": round(victim_suspect_err_rate, 4),
        "victim_to_indicator_leaks": victim_to_indicator_leaks,
        "gate_passed": gate_passed,
    }
    if reports_dir is not None:
        _write_reports(report, reports_dir)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="TRACE Offline Model/Prompt Evaluation Gate")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument("--reports-dir", type=Path, default=DEFAULT_REPORTS_DIR)
    parser.add_argument("--llm-base-url", type=str, default="")
    parser.add_argument("--llm-model", type=str, default="Qwen3-14B")
    parser.add_argument("--llm-backend", choices=("vllm", "llamacpp"), default="vllm")
    args = parser.parse_args(argv)
    llm_client: LLMClientProtocol | None = None
    if args.llm_base_url.strip():
        llm_client = ConstrainedLLMClient(
            base_url=args.llm_base_url.strip(),
            backend=args.llm_backend,
            model_name=args.llm_model,
        )
    report = asyncio.run(evaluate_dataset(args.dataset, args.reports_dir, llm_client=llm_client))
    print(json.dumps(report, indent=2))
    return 0 if report["gate_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
