# B7.4 graph investigation and hypothesis review

## Deployment and behavior

Apply Alembic migration `0008_graph_review` before deploying the updated API and core worker. Deploy the corresponding OPA policy and web build together. Existing edges receive a review version. Evidence changes replace that version. Existing graph edges that lack a suppression evaluation display an unavailable count until the next worker evaluation.

The graph traversal authorizes the center indicator and restricts both endpoints of every returned edge to its unit and district. A supervisor may approve or reject a weak or similarity edge using its current version and a rationale of 5–1000 characters. Other roles retain their existing graph read permissions.

Review records contain the decision, reviewer, evidence references, rationale, version and time. They survive browser reload and repeated worker graph generation. Exact edges remain machine-generated correlations. Rejected hypotheses remain visible for review history but their links are excluded from the displayed graph. Computed cluster membership remains an automated correlation result. Approval does not convert a correlation into proof or increase its weight.

The worker evaluates CDN suppression for the latest signal bundles in the scope, records the count and removes obsolete generated edges. The scope count is an estimate at the recorded evaluation time and reflects suppressed pairs rather than individual IP addresses.

## Validation commands

Run from the repository with the virtual environment and the disposable B7 lab prerequisites described in [B7.1 and B7.2](phase10_b7.md).

- `python scripts/b7_api_lab.py --graph` verifies PostgreSQL migration, graph API scope, OPA role enforcement, concurrent decisions, evidence version changes, graph regeneration and CDN suppression.
- `python scripts/b7_api_lab.py --live` exercises the production web build with Keycloak MFA and saved graph decisions.
- Run the graph library tests, web unit and Chromium demo suites, Ruff, mypy, web lint, typecheck and build.

Site acceptance remains subject to the full B7 release gate.

## Local results

| Check | Result |
| --- | --- |
| PostgreSQL and OPA integration | 2 passed |
| Graph extraction and clustering | 1 passed |
| Vitest | 22 passed |
| Demo Chromium | 10 passed |
| Live Keycloak Chromium | 1 passed |
| Temporal/NATS worker restart drill | Passed, including monitoring change and intentional evidence failures |
| Ruff, mypy, ESLint, TypeScript, production build | Passed |

The integration tests confirmed an approved and rejected decision across independent database sessions and worker graph regeneration, stale and duplicate decision conflicts, cross-scope denial, and removal of a previously generated CDN link. The browser scenario verified a supervisor's approval and rationale after reloading the graph. All test data was synthetic. Vite continues to report large output chunks.
