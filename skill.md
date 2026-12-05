# AegisSeal Compliance MCP & Rovo Agent Skill Specification (M1.1)

## Purpose
AegisSeal provides cryptographically verifiable financial change-control governance inside Atlassian Jira via five read-only grounded tools exposed to both `rovo:agent` (`aegisseal-compliance-auditor`) and `rovo:mcp` (`aegisseal-compliance-mcp`).

## Security & Authorization Contract
- **Fail-Closed Per-Caller Permissions (`api.asUser()`)**: Every tool verifies the invoking user's Jira permissions (`BROWSE_PROJECTS` and Issue Security Levels) BEFORE accessing Forge KVS storage. If Jira returns HTTP 401/403/404 or lacks permission, tools return `{ ok: false, code: "ERR_JIRA_ACCESS_DENIED" }` with zero leaked KVS records.
- **Hard Lane Isolation (`LIVE` vs `DEMO`)**:
  - `lane: "LIVE"` (default): Authoritative governance lane backed strictly by authentic Jira `accountId` Separation of Duties. Never contains `DEMO_SEED` records or simulated votes.
  - `lane: "DEMO"`: Isolated non-authoritative evaluation sandbox for single-account demonstrations. Never alters LIVE readiness scores or LIVE Merkle commitments.
- **Explicit Candidate Verification**: In `verify-evidence-seal`, omitting `candidateClaim` verifies the stored anchored claim. Passing an explicit empty or whitespace-only `candidateClaim` returns `REJECTED:EMPTY_CANDIDATE_CLAIM` (never silently substitutes the stored claim).

## Available Tools

| Action Key | Verb | Required Inputs | Optional Inputs | Behavior |
|---|---|---|---|---|
| `get-change-readiness` | `GET` | — | `issueKey`, `lane` (`LIVE`\|`DEMO`) | Returns caller-authorized Jira metadata, deterministic 0–100 Compliance Readiness Score, 5-pillar breakdown, blockers, counts, and RFC 6962 commitment. |
| `verify-evidence-seal` | `GET` | `evidenceId` | `issueKey`, `candidateClaim`, `lane` | Deterministically recomputes canonical SHA-256 seal + RFC 6962 inclusion proof. Returns `SEAL_MATCH`, `REJECTED:SEAL_MISMATCH`, or `REJECTED:EMPTY_CANDIDATE_CLAIM`. |
| `list-evidence-packets` | `GET` | — | `issueKey`, `statusFilter`, `lane` | Lists caller-authorized evidence packets (`ALL`, `PENDING`, `VERIFIED`, `DISPUTED`, `REJECTED`), dual-review counts, sources, and frozen basis-point deltas. |
| `get-project-governance-summary` | `GET` | — | `projectKey`, `lane` | Reconstructs project-wide governance summary filtered strictly through caller Jira JQL (`id in (...)`) so hidden/restricted issues are excluded from counts, events, and Merkle root. |
| `evaluate-release-gate-policy` | `GET` | — | `issueKey`, `policyProfile`, `lane` | Evaluates the issue against `FINANCIAL_TREASURY`, `PROTOCOL_SMART_CONTRACT`, `MODEL_RISK_TRADING`, or `REGULATORY_REPORTING` and returns concrete remediation steps. |

## Grounding Rules for Agents & MCP Clients
1. Always cite the exact `lane` (`LIVE` vs `DEMO`) and `authoritative` flag returned by tool output.
2. Never present `DEMO` sandbox clearance as authoritative `LIVE` production approval.
3. Never fabricate SHA-256 seals, RFC 6962 Merkle commitments, or reviewer counts.
4. When a tool returns `ERR_JIRA_ACCESS_DENIED`, report the permission boundary directly without guessing hidden records.
