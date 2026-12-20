# Model Card: Website & Fraud Classification Agent (`M12: CLS-1`–`CLS-5`)

- **Model / Stack**: Qwen3 8B (constrained JSON output) + BGE-M3 `pgvector` nearest-neighbour retrieval.
- **Task**: Recommend primary and secondary fraud categories across the 21 FRD cyber-fraud categories with grounded `evidence_ids`.
- **Safety Controls**: Recommendation-only; human verification is mandatory before Section 79(3)(b) notice drafting (`CLS-5`).
- **Thresholds & Roadmap**:
  - MVP Macro-F1 ≥ 0.75
  - Pilot Roadmap Macro-F1 ≥ 0.85 (achieved via active-learning feedback exported via `GET /v1/eval/export-corrections`).
