# AegisSeal — Tamper-Evident Financial Change-Control & Compliance Evidence Gate

**Built for Atlassian Codegeist 2026** · **Apps for Specialized Industries** · **`Best App with Atlassian MCP` (`rovo:mcp`)** · **`Best Agents` (`rovo:agent`)**

AegisSeal brings institutional cryptographic change-control directly inside Atlassian Jira and Rovo. Regulated financial, treasury, custody, and fintech teams seal compliance attestations with deterministic **SHA-256 canonical envelopes (`aegisseal-evidence-v1`)**, anchor them in **RFC 6962 binary Merkle trees**, enforce **2-of-2 independent Separation of Duties (SoD)** and **non-overlapping dual-challenge rollbacks**, compute **exact integer-basis-point release readiness scores**, and expose every verification step as grounded **Rovo Agent & Atlassian MCP (`rovo:mcp`)** read-only tools — with **zero external LLM calls**, **zero external backend servers**, and **zero copyleft dependencies**.

---

## Architecture

```text
+----------------------------------------------------------------------------------+
|                       Atlassian Jira Cloud + Rovo Cloud                          |
|  +-------------------------+   +-----------------------+   +------------------+  |
|  | Jira Issue Panel        |   | Jira Project Page     |   | Rovo Agent &     |  |
|  | AegisSeal Compliance    |   | AegisSeal Governance  |   | rovo:mcp Server  |  |
|  | Gate (@forge/react 12)  |   | Ledger (@forge/react) |   | (5 GET actions)  |  |
|  +------------+------------+   +-----------+-----------+   +--------+---------+  |
|               | trusted req.context        |                        |            |
+---------------+----------------------------+------------------------+------------+
                v                            v                        v
+----------------------------------------------------------------------------------+
|                    Atlassian Forge Backend (nodejs22.x)                          |
|  1. Fail-Closed Per-Caller Jira Auth (api.asUser(): issue/project/mypermissions) |
|  2. Hard LIVE vs DEMO Storage Lane Isolation (disjoint KVS partitions)           |
|  3. Deterministic Crypto Core: SHA-256 Canonical Seal + RFC 6962 O(log N) Merkle |
|  4. Conservative Integer-BPS Scoring (signed floorDiv toward -Infinity)          |
|  5. Strongly-Consistent Sharded Custom Entities + Dual-Entity Atomic CAS         |
|     - issue-meta     (<lane>:<issueId>)         [by-project-lane]                |
|     - evidence-item  (<lane>:<issueId>:<evId>)  [by-issue]                       |
|     - audit-chunk    (<lane>:<issueId>:<chunk>) [by-issue, 25 events/chunk]      |
+----------------------------------------------------------------------------------+
```

---

## 60-Second Judge Evaluation Guide

1. **Install via Forge Sharing Link** onto any Jira Cloud site (requires only 3 least-privilege scopes: `storage:app`, `read:jira-work`, `write:jira-work`).
2. **Open any Jira Issue → View app actions → `AegisSeal Compliance Gate`**:
   - Confirm **`LIVE Governance`** opens clean (`50.0 / 100 · BLOCKED`, 0 records, simulated personas disabled server-side).
   - Click **`Open & Seed DEMO Sandbox`** — immediately populates 6 institutional financial controls (`78.7 / 100 · CONDITIONAL`) in the isolated `DEMO` lane with zero impact on `LIVE`.
3. **Run Interactive 1-Byte Tamper & RFC 6962 Proof Check (`Tamper Lab` tab)**:
   - Select `ev-000002` → click **`Simulate 1-Byte Tamper`** → instant red **`REJECTED:SEAL_MISMATCH · REJECTED:MERKLE_MISMATCH`**.
   - Clear the text and click **`Verify Seal & Merkle Proof`** → explicit **`REJECTED:EMPTY_CANDIDATE_CLAIM`**.
   - Click **`Restore Authentic Payload`** → green **`SEAL_MATCH · MERKLE_ANCHORED`** plus full canonical payload & offline proof metadata.
4. **Execute Independent 2-of-2 Separation of Duties (`Evidence Vault` tab)**:
   - Toggle the **`DEMO Only`** sandbox reviewer persona (`Compliance Reviewer 2`), approve pending `ev-000004` → readiness jumps live from **`78.7 / 100 · CONDITIONAL`** to **`85.9 / 100 · CLEARED`**!
   - Click **`Post Verifiable Governance Digest Comment`** twice → Jira comments receive **exactly 1** deduplicated SHA-256 governance digest (`[aegisseal-op:<id>]`), and switching back to **`LIVE Governance`** confirms `LIVE` remains 100% isolated (`0` records).
5. **Cross-Verify in Project Page & Rovo Agent (`AegisSeal Compliance Auditor`)**:
   - Open Project Sidebar → **`AegisSeal Governance Ledger`** (`LIVE` vs `DEMO`).
   - Open **Ask Rovo → `AegisSeal Compliance Auditor`** on the same issue and ask it to check readiness (`LIVE` vs `DEMO`) and verify `ev-000002` — observe the **byte-identical SHA-256 seal & 6-leaf RFC 6962 Merkle root** returned live!

---

## Grounded Rovo Agent & Atlassian MCP (`rovo:mcp`) Tools

All 5 read-only (`GET`) tools execute strictly under the invoking caller's Jira permissions (`api.asUser()`), accept both `rovo:agent` (`payload.*`) and `rovo:mcp` (`payload.input.*`) argument envelopes, and default to authoritative `lane: "LIVE"`:

| Tool Key | Function Key | Purpose |
|---|---|---|
| `get-change-readiness` | `fn-get-readiness` | Returns caller-authorized Jira metadata, 0–100 score, 5-pillar breakdown, blockers, and RFC 6962 Merkle commitment. |
| `verify-evidence-seal` | `fn-verify-seal` | Recomputes canonical SHA-256 seal + RFC 6962 inclusion proof (supports live tamper test via `candidateClaim`). |
| `list-evidence-packets` | `fn-list-evidence` | Lists sealed evidence records filtered by `ALL \| PENDING \| VERIFIED \| DISPUTED \| REJECTED`. |
| `get-project-governance-summary` | `fn-proj-summary` | Reconstructs project-wide ledger filtered by caller visibility, Issue Security Levels, and current project membership. |
| `evaluate-release-gate-policy` | `fn-eval-policy` | Evaluates issue against `FINANCIAL_TREASURY`, `PROTOCOL_SMART_CONTRACT`, `MODEL_RISK_TRADING`, or `REGULATORY_REPORTING`. |

---

## Frozen Cross-Language Cryptographic & Scoring Contracts

- **Canonical Evidence Seal (`aegisseal-evidence-v1`)**: Length-prefixed UTF-8 lines (`field=<byteLen>:<value>`), immutable `issueKeyAtSeal`, strict RFC-3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`), WHATWG URL + IPv4/userinfo/surrogate validation preserving trimmed original URL spelling so independent verifiers never drift across URL serializers.
- **RFC 6962 Binary Merkle Tree (`rfc6962-v1`)**: `SHA-256(0x00 || seal32)` leaf hashes, `SHA-256(0x01 || left32 || right32)` internal nodes, `SHA-256("")` empty root, safe-integer proof math with explicit `MAX_MERKLE_LEAVES = 1_000_000`.
- **Conservative Integer-BPS Scoring (`v1.2`)**: Every verdict delta and weighted aggregate applies exact mathematical `floorDiv(num, 10000)` toward $-\infty$ (`CONFIRMED: +38%`, `CAUTION: -12%`, `BLOCKED: -35%`; e.g., `confidenceBps = 7777` yields `+2955 / -934 / -2722` bps).
- **Zero-Trust Offline Verifier**: Run `node scripts/verify-seal-offline.mjs --self-test` (or pass `--canonical-file`, `--expected-seal`, `--leaf-index`, `--tree-size`, `--root`, `--audit-path`) to independently verify any Jira/Rovo seal completely offline using only Node.js `node:crypto`.

---

## Forge CLI 16.0.0 (`@forge/manifest 13.9.1`) & `app.rovo` Transition Plan

Atlassian's `rovo:mcp` specification announces `app.rovo` metadata (`tag`, `description`, `keywords`) becomes mandatory on **2027-01-05**, while Forge CLI `16.0.0` (`@forge/manifest 13.9.1`) currently rejects `app.rovo` as an additional property. AegisSeal omits `app.rovo` for Forge CLI `16.0.0` compliance during Codegeist 2026 judging; before `2027-01-05`, upgrade Forge CLI and uncomment:

```yaml
  rovo:
    tag: aegisseal
    description: Tamper-evident financial change-control & compliance evidence gate for Jira.
    keywords:
      - compliance
      - audit
      - merkle
      - governance
```

---

## Local Verification & Compliance Commands

```bash
npm install
npm test                  # 8 Node.js 22 suites (crypto/merkle, scoring/SoD, strong-consistency KVS/Jira/Rovo, SPDX license gate)
npm run lint              # ESLint 9 + eslint-plugin-react (0 errors / 0 warnings)
npm run check:licenses    # Fail-closed SPDX 2.3.1 + multi-file legal + package-lock.json 1:1 audit (0 copyleft)
npm run verify:offline    # Standalone zero-dependency SHA-256 + RFC 6962 offline verifier
forge lint                # Forge CLI 16.0.0 manifest validation
```


## Scope & Trust Boundary

A CLEARED score means that the evidence in the selected lane meets the configured readiness threshold. Jira workflow transitions, release authorization and regulatory certification remain separate decisions. LIVE uses the authenticated reviewer’s Jira identity. DEMO stores its sample evidence and simulated reviews separately. A digest posted from DEMO is visibly labeled in the Jira issue.

The offline verifier hashes the canonical UTF-8 evidence and checks its RFC 6962-style inclusion path against the expected root. Obtain the root independently from Jira or Rovo, or retain a previously recorded digest. Replacing both the evidence and its only reference root defeats that check. Retain an independently controlled archive when immutable retention is required.

Rovo and the five MCP actions enforce the caller’s Jira permissions. Enabling external MCP access can make permitted tool results available to the connected client. See the [privacy policy](PRIVACY.md) for the records and identifiers the app uses.

## Code Provenance

The original application package comprises the 23 files identified below. This distribution also includes its dependency lock, privacy policy, license and Git ignore rules.

| Scope | What Was Reused vs Authored New During Codegeist 2026 |
|---|---|
| **Conceptual Lineage (Prior Open Experiments)** | Canonical length-prefixed evidence serialization pattern and domain-separated RFC 6962-style Merkle frontier concept evolved from our prior open compliance prototypes (`leefanqing/aegisweb`, `leefanqing/aegisledger`). |
| **100% Newly Authored for Codegeist 2026 (All 23 Repository Files)** | • **Manifest & Tooling (7)**: `manifest.yml`, `package.json`, `eslint.config.mjs`, `README.md`, `skill.md`, `scripts/check-licenses.mjs`, `scripts/verify-seal-offline.mjs`<br>• **Node.js 22 Crypto, Merkle & Governance Engine (5)**: `src/core/crypto.js`, `src/core/merkle.js`, `src/core/scoring.js`, `src/core/governance.js`, `src/core/demo-seed.js`<br>• **Forge Backend, Dual-Entity KVS CAS & Rovo/MCP Handlers (5)**: `src/index.js`, `src/storage/kvs-store.js`, `src/services/jira-context.js`, `src/services/ledger-service.js`, `src/services/rovo-actions.js`<br>• **Forge UI Kit 2 Panels (2)**: `src/frontend/issue-panel.jsx`, `src/frontend/project-page.jsx`<br>• **Automated Verification Suites (4)**: `tests/crypto-merkle.test.mjs`, `tests/governance-scoring.test.mjs`, `tests/license-gate.test.mjs`, `tests/service-rovo.test.mjs` |

## Production Sharing Install Link

Jira Cloud administrators can [install AegisSeal from Atlassian](https://developer.atlassian.com/console/install/221382fa-6306-43c8-bd69-c027c7e47ea9?signature=AYABePG0X4ZfYFNunYG0uy9Q9TIAAAADAAdhd3Mta21zAEthcm46YXdzOmttczp1cy13ZXN0LTI6NzA5NTg3ODM1MjQzOmtleS83MDVlZDY3MC1mNTdjLTQxYjUtOWY5Yi1lM2YyZGNjMTQ2ZTcAuAECAQB4CxqLTo9l4lqXuFjNim1xJM%2Bp%2F3TVP9xHS2BrU5DRRucBe9wouKVW72ouVI0MC5x0yAAAAH4wfAYJKoZIhvcNAQcGoG8wbQIBADBoBgkqhkiG9w0BBwEwHgYJYIZIAWUDBAEuMBEEDJ882TdJlEmsE6MeTgIBEIA7IKUJxWrPgDfO6U5A%2FwTm3b84%2FEm2DDGXRhMkGvups5JU%2FKjyF1G3iNxn70bj7SPYsvP6JvtdBG4qd7MAB2F3cy1rbXMAS2Fybjphd3M6a21zOmV1LXdlc3QtMTo3MDk1ODc4MzUyNDM6a2V5LzQ2MzBjZTZiLTAwYzMtNGRlMi04NzdiLTYyN2UyMDYwZTVjYwC4AQICAHi9bVMAkme4qVQX1fQHo6ePw3H40A7cGfz7yrmSfBWMXgGD1grqZLjT7%2FijZA4QFoyWAAAAfjB8BgkqhkiG9w0BBwagbzBtAgEAMGgGCSqGSIb3DQEHATAeBglghkgBZQMEAS4wEQQMwb%2F8uG%2Fm4b3PEyILAgEQgDve3T7bkbDjFccFhiuqjmhDCE0E%2BM%2FUd%2FEaU5kQ7dkzeP7EpRgGChugyAWsDWdELuA%2F4I9V7JQ7D6T9YQAHYXdzLWttcwBLYXJuOmF3czprbXM6dXMtZWFzdC0xOjcwOTU4NzgzNTI0MzprZXkvNmMxMjBiYTAtNGNkNS00OTg1LWI4MmUtNDBhMDQ5NTJjYzU3ALgBAgIAeDYASx0XCjkny4iLV6vz%2BKtEGSGT6kdt0QRpkn6D%2FlVEAY99boTziUBkhujL8Ee7eRAAAAB%2BMHwGCSqGSIb3DQEHBqBvMG0CAQAwaAYJKoZIhvcNAQcBMB4GCWCGSAFlAwQBLjARBAyOCoy6fpqxAtx672ECARCAO0n1FELKeBg4F7nqJnA2pwJVcQ%2FCLYeL1UFDJcT6SJhrtD86%2F4P5BS6TSE7r6%2B3QgFOAOGp4PMwjUaNvAgAAAAAMAAAQAAAAAAAAAAAAAAAAAOZZHeYxWBOK8IdBX%2Fp8iv3%2F%2F%2F%2F%2FAAAAAQAAAAAAAAAAAAAAAQAAADILQoitHgrNwPeotyKTG0IW18osxde1M%2BNxuZM1BcGLMod41cVELMzgjcXcLgpy3FKuQuLqLpBU86mSMGWDc4O0mm0%3D&product=jira). The manifest in this repository uses a placeholder App ID for independent development.
