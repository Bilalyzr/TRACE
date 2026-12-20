# Model Card: Notice Justification Drafting Agent (`M17: NTC-7`)

- **Model / Stack**: Qwen3 8B (constrained JSON output, read-only tool policy).
- **Task**: Draft `{justification_facts}` paragraph for IT Act Section 79(3)(b) notices strictly from human-verified fields and grounded evidence SHA-256 hashes.
- **Safety Controls**:
  - Zero access to victim PII or unverified AI guesses.
  - Rejects any cited hash absent from the verified evidence hash set.
  - Draft-only: requires human edit/review and four-eyes Supervisor/Legal approval (`REQ-RBAC-3`) + recent auth (`AUTH-3`).
