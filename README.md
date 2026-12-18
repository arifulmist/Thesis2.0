# Bormo — AI-Based Continuous Compliance Monitoring & Explainable Risk Scoring

**Continuous FinTech compliance monitoring, explainable mathematical risk scoring, agentic evidence collection, bounded autonomous zero-day containment, and vulnerability exposure triage.**

Bormo combines a continuous cybersecurity & financial compliance platform (**Phase 1 Traditional Mode A** + **Phase 2 Agentic AI Mode B**) with an asset-level SOC Command Center, a live banking gateway attack sensor (`/bank/*`), and **Sentinel**, an AI security analyst backed by deterministic guardrails, configurable autonomous bounds, and human-in-the-loop approvals.

---

## Key Capabilities & Features

### 1. SOC Command Center Overview (`/`)
- **Unified Live Telemetry (`GET /api/soc-overview`):** Interactive time-window selector (`15m`, `1h`, `6h`, `24h`) with live gateway, asset connectivity, and active attack/rule status pills.
- **5-KPI Strip:** Total SOC Events, Critical Issues (Non-Compliant controls + Exposed CVEs), High Risk Items, Active Assets (`online / total`), and Overall Risk Score (`General IT` vs `FinTech`).
- **Interactive Security & Compliance Graphs:**
  - **Alert & Audit Event Volume / Compliance Risk Score Evolution:** Toggle between chronological event/attack volume and multi-series risk score trajectories (`Overall`, `General IT`, `FinTech / FATF`) across recent Mode A/B compliance runs.
  - **Severity Breakdown:** Clickable Critical, High, Medium, and Low horizontal breakdown bars across compliance controls and host CVE findings.
  - **Gateway Traffic (`Flagged vs Mitigated Over Time`):** Dual-series time-bucket chart comparing live external attack attempts against Prohori-blocked/mitigated events.
  - **Top Attack Vectors & Compliance Control Posture:** Interactive donut chart tracking gateway attack vectors (`BRUTE_FORCE`, `INJECTION_XSS`, `PRIVILEGE_ESCALATION`, `AML_STRUCTURING`) or compliance status distribution alongside gateway enforcement verdicts.
  - **Priority Triage Queue, Recent Activity, Monitored Assets & CVE Detections:** Ranks highest-risk non-compliant controls and exposed CVEs with direct links to remediate or investigate.

### 2. Two-Layer FinTech Compliance Framework Repository (13 Controls)
Separates general cybersecurity controls (applicable across all organizations) from domain-specific FinTech financial compliance recommendations:

| Scope & Framework | Control ID | Control Name | Evaluation Focus |
|---|---|---|---|
| **ISO/IEC 27001** (General IT) | `IT-AC-01` | Least-Privilege Role-Based Access Control (RBAC) | Unauthorized Super Users, dormant admins, `/bank/api/admin` probes |
| **NIST CSF 2.0** (General IT) | `IT-AC-02` | Authentication Hardening & Brute-Force Protection | Failed-login lockouts, SSH root login posture, login bursts |
| **ISO/IEC 27001** (General IT) | `IT-VM-01` | Exposed Vulnerability & Patch Management | Network-reachable Critical / CISA KEV CVEs via `osquery` + OSV |
| **NIST CSF 2.0** (General IT) | `IT-NS-01` | Network Segmentation & Port Exposure Hygiene | Public `0.0.0.0` DB/internal ports (`5432`, `3306`, `6379`, `27017`) |
| **ISO/IEC 27001** (General IT) | `IT-LM-01` | Audit Logging Completeness & Integrity | Missing actors or unlogged administrative mutations |
| **ISO/IEC 27001** (General IT) | `IT-DP-01` | Data Protection & Encryption Controls | TLS posture, security headers (`HSTS`/`CSP`/`XFO`), SQLi/XSS WAF |
| **NIST CSF 2.0** (General IT) | `IT-BC-01` | Backup Recency & Recovery Verification | Database backup age (`<= 24h`) and checksum verification |
| **FATF Rec. 10** (FinTech) | `FT-CDD-01` | Customer Due Diligence & KYC Verification | Active transacting accounts lacking verified KYC |
| **FATF Rec. 10 & 12** (FinTech) | `FT-CDD-02` | Enhanced Due Diligence (EDD) for PEPs | High-risk / PEP accounts without senior EDD approval |
| **FATF Rec. 11** (FinTech) | `FT-RK-01` | Transaction & CDD Record Keeping Completeness | Ledger records missing client linkage or audit references |
| **FATF Rec. 10 & 20** (FinTech) | `FT-TM-01` | Large Transaction & Structuring Monitoring | Single high-value & 24h smurfing/structuring bursts |
| **FATF Rec. 20** (FinTech) | `FT-TM-02` | High-Velocity & Dormant Account Escalation | Unescalated dormant-account or rapid transfer anomalies |
| **FATF Rec. 15 & 18** (FinTech) | `FT-GOV-01` | Maker-Checker Separation of Duties | High-value commands where `makerId === checkerId` |

### 3. Dual Evidence Collection Modes & Benchmarking (`/compliance`)
Both collection modes feed the **exact same deterministic rule engine and risk scorer** so Mode A and Mode B can be compared fairly:
- **Mode A — Traditional / Manual Collector (`apps/brain/src/evidence/traditional.ts`):** Deterministically pulls snapshots from Apache Fineract / live XBank (`https://xbank.web.app`) or the deterministic 600-client / 25-employee / 2,400+ transaction synthetic banking baseline, plus host daemon telemetry (`osquery` + OSV/KEV) and `/bank/*` gateway attack telemetry, hashing every `EvidenceRecord` with SHA-256.
- **Mode B — Agentic AI Collector (`apps/brain/src/evidence/agentic.ts` & `validator.ts`):** A read-only Mastra AI agent (`sentinel-evidence-agent`) autonomously selects authorized read-only tools (`queryBankEmployees`, `queryBankClientsKyc`, `queryBankTransactions`, `queryBankAuditCommands`, `queryBankSecurityPosture`, `queryHostTelemetry`), captures grounded tool call logs, and passes outputs through `validateAndNormalizeAgentEvidence` (rejecting fabricated claims and prompt-injection patterns). Zero write tools; the LLM never issues the final compliance verdict directly.
- **Experimental Mode A vs Mode B Comparison (`/api/compliance/benchmark`):** Computes Evidence Completeness, Evidence Accuracy, Precision, Recall, F1-Score, FPR, FNR, Latency, Token Usage, Estimated Cost (USD), Status Agreement Rate, and Risk Score Consistency.

### 4. Explainable Mathematical Risk Scoring (`apps/brain/src/risk/scorer.ts`)
Uses a deterministic, NIST SP 800-30 & AHP-aligned formula bounded to `[0, 100]`:

$$R_c = 100 \times \text{BaseRisk} \times \text{EffectivenessFactor} \times \text{FrequencyFactor} \times \text{ReliabilityFactor}$$

- **BaseRisk:** $0.35 \cdot S + 0.25 \cdot L + 0.25 \cdot I + 0.15 \cdot B$ (Severity, Likelihood, Impact, Business Criticality)
- **EffectivenessFactor:** $1 - 0.90 \cdot E$ ($E \in \{1.0, 0.5, 0.25, 0.0\}$ mapped from compliance status)
- **FrequencyFactor:** $1 + 0.25 \cdot \min(1, \ln(1 + F) / \ln(1 + 10))$ (violation frequency scaling)
- **ReliabilityFactor:** $0.85 + 0.15 \cdot (1 - Q)$ (conservatively increases score when evidence reliability $Q$ drops)

Every control evaluation persists factor-by-factor contributions, plain-language explanations, and remediation steps.

### 5. Live External Attack Detection, Manual/Agentic Solving & Real Gateway Blocking (`/bank/*`)
- **Attack Sensor (`apps/brain/src/compliance/attacks.ts`):** Inspects HTTP traffic hitting `/bank/*` for `BRUTE_FORCE` (`IT-AC-02`), `INJECTION_XSS` (`IT-DP-01`), `PRIVILEGE_ESCALATION` (`IT-AC-01`), and `AML_STRUCTURING` (`FT-TM-01`), raising affected compliance controls to `Non-Compliant` and updating risk scores in real time.
- **Continuous External Attack Script (`scripts/demo_attack.py`):** Runs outside the UI until `Ctrl+C` (`--mode continuous`, `brute-force`, `header-probe`, `rbac-probe`, `reset`).
- **Actionable Remediation (Both Modes Enforce Real Blocks):**
  - **Solve Manually (`POST /api/compliance/solve` `{ mode: "manual" }`):** Closes exposed host ports (where applicable), writes persistent containment rules into SQLite `gateway_mitigations`, updates synthetic baseline state, logs to the audit trail, and re-runs scoring.
  - **Solve via Agentic Mode (`mode: "agentic"` -> `POST /api/compliance/approve-and-verify`):** `sentinel-compliance-solver` inspects live telemetry via read-only tools (`getAttackTelemetry`, `listHosts`, `runHostQuery`, `listActions`) and proposes remediation/containment. Only after human approval (**Approve Containment & Verify (Mode B)**) does Prohori enforce gateway blocks and re-verify compliance:
    - `lock_account` (`IT-AC-02`): Locks brute-forced `userId` accounts on `/bank/api/auth/login` with **`HTTP 423`**.
    - `block_injection_waf` (`IT-DP-01`): Blocks URL-encoded and raw SQLi/XSS payloads with **`HTTP 403`** and injects hardened HSTS/CSP/XFO/nosniff security headers on `/bank/*`.
    - `strict_rbac_lock` (`IT-AC-01`): Blocks unauthorized `/bank/api/admin` and `/bank/api/compliance` requests with **`HTTP 403`**.
    - `freeze_aml_client` (`FT-TM-01`): Freezes flagged structuring `clientId` transfers with **`HTTP 403`**.
  - **Reset Blocks (`POST /api/compliance/mitigations/reset`):** Clears active gateway rules and restores the local baseline so attack demos can be re-run cleanly.

### 6. Asset-Centric Banking Audits & Exposure Triage (`/hosts/[id]`, `/findings`, `/chat`, `/approvals`, `/events`)
- **Per-Asset Bank Logs & Audits (`/hosts/[id]`):** Clicking any enrolled banking asset (such as `xbank-web` / `xbank.web.app` or `bank-web-01`) reveals its **Audits & Bank Logs** tab (HTTP security header audit, live banking client/employee/transaction/command telemetry, and host audit events) without cluttering the sidebar.
- **Asset–CVE Triage (`/findings`, `/wild`) & Sentinel Chat (`/chat`):** Matches Linux `osquery` package inventories against OSV.dev and CISA KEV, runs the multi-step Mastra CVE workflow, and isolates asset-CVE findings on `/findings`.
- **Multi-Provider LLM Pool (`apps/brain/src/llm.ts`):** Interleaves **Groq** and **Google Gemini** API keys with automatic cooldown & fallback to **OpenRouter** (or any Anthropic/OpenAI-compatible endpoint).

---

## Architecture

```
 External Python Attack (scripts/demo_attack.py)
        │  HTTP -> /bank/* (Brute-Force, SQLi/XSS, RBAC Probe, AML Burst)
        ▼
 ┌─ Sentinel Brain (apps/brain, Bun :4400) ────────────────────────────────────────┐
 │ • Gateway Sensor & Enforcer (/bank/* -> 423 lock_account / 403 WAF/RBAC/AML)    │
 │ • Banking Connectors: Live XBank (xbank.web.app) / Apache Fineract + Synthetic  │
 │ • Mode A Collector (Traditional + SHA-256) & Mode B Agent (Mastra + Validator)  │
 │ • Deterministic Rule Engine + NIST SP 800-30 / AHP Explainable Risk Scorer      │
 │ • SQLite Store (prohori.db) + Mastra Memory (mastra.db) + Host WS (/agent)      │
 └───────────────────────────────┬───────────────────────────────┬─────────────────┘
                                 │ WSS (/agent)                  │ HTTP (/api/*)
                                 ▼                               ▼
 ┌─ Host Telemetry (fake-daemons / prohori-daemon) ─┐   ┌─ Next.js Dashboard (:3000) ───────────┐
 │ • osquery packages, sockets, firewall, sshd_config│   │ • SOC Command Center (/)              │
 │ • Allow-listed, human-approved host actions       │   │ • Compliance & Risk (/compliance)     │
 └───────────────────────────────────────────────────┘   │ • Hosts + Audits & Bank Logs (/hosts) │
                                                         │ • Findings (/findings) · Chat (/chat) │
                                                         └───────────────────────────────────────┘
```

---

## Local Setup & Running (Without Docker)

### Prerequisites
- **[Bun](https://bun.sh)** `1.4+`
- **Python 3** (standard library only, for `scripts/demo_attack.py`)
- At least one configured LLM provider key in `.env` (Gemini, Groq, OpenRouter, or OpenCode Anthropic endpoint)

### 1. Install Dependencies & Configure `.env`
```bash
bun install
cp .env.example .env
```
Configure `.env` with your API keys (for example `GEMINI_API_KEYS`, `GROQ_API_KEYS`, `OPENROUTER_API_KEYS`, and `ADMIN_USERS`). If your banking test password contains `#`, wrap it in double quotes (`XBANK_PASSWORD="A#123456"`).

### 2. Start Services Locally (3 Terminals)
```bash
# Terminal 1 — Sentinel Brain API & Banking Gateway (:4400)
bun run brain

# Terminal 2 — Simulated Linux & Bank Host Daemons (connects over ws://127.0.0.1:4400/agent)
bun --env-file=.env run apps/brain/scripts/fake-daemons.ts ws://127.0.0.1:4400/agent

# Terminal 3 — Next.js SOC & Compliance Dashboard (:3000)
bun run web
```
*(For production builds use `bun run web:prod`. Docker lab targets remain optionally available via `bun run targets:up` and `./start-demo.sh`.)*

Open **[http://localhost:3000](http://localhost:3000)** and sign in with your configured admin user (defaults in `.env.example`: `ariful` / `prohori-admin`).

### 3. Run a Continuous External Attack & Mitigation Demo
1. Open **[http://localhost:3000/compliance](http://localhost:3000/compliance)** and **[http://localhost:3000](http://localhost:3000)**.
2. Start a continuous attack against the monitored banking gateway (stops when you press `Ctrl+C`):
   ```bash
   python scripts/demo_attack.py --mode continuous
   ```
   Other attack script modes:
   ```bash
   python scripts/demo_attack.py --mode brute-force
   python scripts/demo_attack.py --mode header-probe
   python scripts/demo_attack.py --mode rbac-probe
   python scripts/demo_attack.py --mode reset
   ```
3. Watch `/compliance` and the Overview **SOC Command Center** flag active vectors (`IT-AC-02`, `IT-DP-01`, `IT-AC-01`, `FT-TM-01`) and raise risk scores.
4. Expand any impacted control and click either:
   - **Solve Manually**, or
   - **Solve via Agentic Mode** → **Approve Containment & Verify (Mode B)**.
5. Prohori activates persistent gateway blocks (`lock_account` `HTTP 423`, `block_injection_waf` `HTTP 403`, etc.) and re-evaluates compliance, reducing both control risk and overall risk score. Use **Reset Blocks** in `/compliance` before repeating the demo.

---

## Testing & Verification Commands

| Command | Purpose |
|---|---|
| `BRAIN_DB_PATH=./data/test-prohori.db bun --env-file=.env test apps/brain/src/compliance/compliance.test.ts` | Run the 5 Phase 1 & Phase 2 compliance, scorer, and validator unit tests against an isolated SQLite DB |
| `cd apps/web && bunx tsc --noEmit` | Type-check the Next.js dashboard |
| `bun run healthcheck` | Pre-flight environment and brain health check |
| `bun run eval` | Replay CVE scenarios (`PHP2Shell`, `regreSSHion`) and check verdict accuracy |
| `bun run prompt-audit` | Verify zero hard-coded CVE/product leakage in prompts or scan logic |

---

## Project Layout

```text
apps/
  brain/
    src/
      compliance/     # 13-control catalog, deterministic engine, attacks sensor/enforcer, Mode A vs B benchmark, SQLite store
      connectors/     # Live XBank connector + security header audit, Apache Fineract & synthetic 600-client baseline
      evidence/       # Mode A traditional collector, Mode B Mastra collector, evidence validator & anti-injection normalizer
      risk/           # Explainable NIST SP 800-30 / AHP risk scoring engine
      agent/          # Sentinel conversational Mastra agent & tools
      scan/           # 10-step Mastra CVE triage, advisory extraction, investigation & guardrail pipeline
      api.ts          # HTTP router (/api/soc-overview, /api/compliance/*, /bank/* gateway, /api/hosts/*, /api/findings)
      llm.ts          # Multi-provider Groq / Gemini / OpenRouter failover pool
    scripts/          # fake-daemons.ts local asset telemetry simulator
  daemon/             # Standalone Linux host daemon wrapping osquery + allow-listed actions with rollback
  web/                # Next.js 16 + Tailwind dashboard (SOC Command Center /, /compliance, /hosts/[id], /findings, /chat)
packages/
  shared/             # Zod schemas & shared TypeScript types (compliance, risk, host inventory, WebSocket protocol, actions)
scripts/
  demo_attack.py      # Continuous & single-vector external FinTech attack demonstration CLI
  benchmark.ts        # Mode A vs Mode B benchmark helper
  eval.ts             # CVE scenario evaluation harness
  prompt-audit.ts     # Static prompt generalization audit
infra/                # Optional Docker Compose lab & Linux systemd daemon installer
```
