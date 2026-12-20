# Model Card: Extraction & Role Attribution Agent (`EXT-3`–`EXT-9`)

- **Model / Stack**: Qwen3 8B (GGUF quantized, constrained JSON grammar) + GLiNER zero-shot NER + deterministic regex extractors.
- **Task**: Extract candidate fraud indicators from Tamil, English, and Tanglish complaint narratives and attribute mention roles (`suspect`, `victim`, `impersonated_brand`, `platform_reference`, `unknown`).
- **Safety Controls**:
  - Mandatory span-grounding validator (`EXT-5`): 100% of hallucinated indicators not present in normalized source text are rejected.
  - Victim PII Segregation (`EXT-7`): `victim`-role mentions are encrypted with `pgcrypto` and never promoted to the `indicator` registry.
- **MVP Evaluation Thresholds**:
  - URL/domain precision ≥ 0.98, recall ≥ 0.95
  - UPI precision ≥ 0.97; Phone precision ≥ 0.97
  - Role attribution accuracy ≥ 0.90; Victim → Suspect error ≤ 1%
- **Limitations**: Sarcastic/ambiguous Tanglish narratives without explicit pronoun cues route to analyst review.
