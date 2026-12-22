# AWS private zones and GPU baseline

See [Phase 10 deployment](../PHASE10.md) for inputs, boundaries and validation.

Replace `az` with an ordered list `azs` of three distinct zones. Keep the original zone first. Subnet outputs are lists. Set `gpu_count` to a multiple of three, minimum nine. Review subnet address changes and GPU replacements in a saved plan before migrating. See the [B5 runbook](../../docs/phase10_b5.md).
