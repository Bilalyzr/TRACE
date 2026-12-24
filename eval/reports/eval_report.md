# TRACE Evaluation & Quality Gate Report

- **Generated**: `2026-12-24T04:31:09.526041+00:00`
- **Samples Evaluated**: `2000`
- **Overall Gate Passed**: **`True`**

## Core Safety & Threshold Metrics

| Metric | Value | Threshold | Status |
| --- | ---: | ---: | :---: |
| URL/Domain Precision | 1.0000 | >= 0.98 | PASS |
| URL/Domain Recall | 1.0000 | >= 0.95 | PASS |
| UPI Precision | 1.0000 | >= 0.97 | PASS |
| Phone Precision | 1.0000 | >= 0.97 | PASS |
| Role Attribution Accuracy | 1.0000 | >= 0.90 | PASS |
| Victim->Suspect Error Rate | 0.0000 | <= 0.01 | PASS |
| Classification Macro-F1 | 1.0000 | >= 0.75 (pilot roadmap: >= 0.85) | PASS |
| Hallucination Rejection Rate | 1.0000 | == 1.00 | PASS |
| Victim->Indicator Leaks | 0 | == 0 | PASS |

## Per-Language Breakdown

| Language | Precision | Recall | F1 |
| --- | ---: | ---: | ---: |
| english | 1.0000 | 1.0000 | 1.0000 |
| mixed | 1.0000 | 1.0000 | 1.0000 |
| tamil | 1.0000 | 1.0000 | 1.0000 |
