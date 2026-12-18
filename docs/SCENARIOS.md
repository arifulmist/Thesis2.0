# Prohori + XBank Thesis Demonstration Scenarios

Complete reference of **Python Terminal Scenario Commands** (scripted attack/anomaly injection) and **Manual UI / Infrastructure Steps** (bank configuration, KYC/PEP/EDD, exposed ports, and zero-day CVE triage).

> Ensure Prohori services are running first: `bun run brain` (`:4400`), `fake-daemons.ts`, and `bun run web` (`:3000`).  
> Open **[http://localhost:3000](http://localhost:3000)** (SOC Command Center) and **[http://localhost:3000/compliance](http://localhost:3000/compliance)** (Compliance & Risk).

---

## Part 1 — Python Terminal Attack & Breakdown Scenarios (`scripts/demo_attack.py`)

Run any scenario individually from the repository root (`F:\team_MIST_Strelitzia-master`):

### 1. Brute-Force Login Burst (`IT-AC-02`)
```powershell
python scripts/demo_attack.py --mode brute-force --user-id 00003 --attempts 6
```
- **Observed Breakdown:** `BRUTE_FORCE` flagged in `/compliance` & SOC Overview; `IT-AC-02` turns `Non-Compliant`.
- **Solve (Manual or Agentic):** Enforces `lock_account` for `00003` + `enforce_password_policy`. Re-running returns **`HTTP 423 Locked`** and drops `IT-AC-02` risk.

### 2. DDoS / HTTP Rate Flood (`IT-NS-01`)
```powershell
python scripts/demo_attack.py --mode ddos --attempts 30
```
- **Observed Breakdown:** High-rate burst (`>= 15 req/10s` per IP) triggers `DDOS_FLOOD` under `IT-NS-01`.
- **Solve (Manual or Agentic):** Activates `rate_limit` gateway shield. Re-running blocks bursts with **`HTTP 429 Too Many Requests`** (`Retry-After: 30`) and drops `IT-NS-01` risk.

### 3. Weak Password Submission (`IT-AC-02`)
```powershell
python scripts/demo_attack.py --mode weak-password
```
- **Observed Breakdown:** Submitting `123456`, `00003`, or `password` to `/bank/api/auth/register` or `/password` triggers `WEAK_PASSWORD` under `IT-AC-02`.
- **Solve (Manual or Agentic):** Activates `enforce_password_policy` (12+ chars, 3 character classes). Re-running rejects weak passwords with **`HTTP 400 Bad Request`**.

### 4. Huge Disproportionate Transfer vs. Current Balance (`FT-TM-02`)
```powershell
python scripts/demo_attack.py --mode huge-transfer --client-id CLT-55428 --balance 10000 --amount 9600
```
- **Observed Breakdown:** Sending `96%` of current balance (`>= 80%` threshold or `> balance`) triggers `BALANCE_ANOMALY` under `FT-TM-02`.
- **Solve (Manual or Agentic):** Places `freeze_aml_client` hold on `CLT-55428` and escalates STR anomaly. Re-running blocks transfer attempts with **`HTTP 403 Forbidden`**.

### 5. AML Structuring / Smurfing Burst (`FT-TM-01`)
```powershell
python scripts/demo_attack.py --mode structuring --client-id CLT-55428
```
- **Observed Breakdown:** Multiple rapid sub-threshold transfers trigger `AML_STRUCTURING` under `FT-TM-01`.
- **Solve (Manual or Agentic):** Places `freeze_aml_client` hold on `CLT-55428` (`HTTP 403`).

### 6. SQL Injection & XSS Attack (`IT-DP-01`)
```powershell
python scripts/demo_attack.py --mode sqli-xss
```
- **Observed Breakdown:** `' OR 1=1--` and `<script>alert(1)</script>` trigger `INJECTION_XSS` under `IT-DP-01`.
- **Solve (Manual or Agentic):** Activates `block_injection_waf` (`HTTP 403`) and enforces HSTS, CSP, XFO, and `nosniff` headers.

### 7. Unauthorized Admin Escalation Probe (`IT-AC-01`)
```powershell
python scripts/demo_attack.py --mode priv-esc
```
- **Observed Breakdown:** `X-XBank-Role: client` probing `/bank/api/admin/users` triggers `PRIVILEGE_ESCALATION` under `IT-AC-01`.
- **Solve (Manual or Agentic):** Activates `strict_rbac_lock` (`HTTP 403`).

### 8. Continuous Multi-Vector Attack Loop (Live SOC Demo)
```powershell
python scripts/demo_attack.py --mode continuous
```
- Runs until `Ctrl+C`, streaming live events into `/` (**SOC Command Center** area/donut charts) and `/compliance`.

### 9. Live XBank Probes (`https://xbank.web.app`)
```powershell
# Audit live XBank security headers (HSTS, CSP, X-Frame-Options, x-powered-by)
python scripts/demo_attack.py --mode header-probe

# Verify real customer RBAC isolation on XBank Render backend
python scripts/demo_attack.py --mode rbac-probe --user-id 55428 --password "Asdfghjkl;'"

# Clear Render's failed-login counter after brute-force test
python scripts/demo_attack.py --mode reset --role employee --user-id 00003 --password "A#123456"
```

*(Click **Reset Blocks** in `/compliance` between demos to clear active rules and restore the unmitigated baseline.)*

---

## Part 2 — Manual Scenarios (UI & Server Steps Without Attack Scripts)

1. **Wrong Password Brute-Force Directly on Live XBank Web App (`IT-AC-02`):**
   - Open `https://xbank.web.app` -> enter employee `00003` with an invalid password 6 times.
   - Open `http://localhost:3000/hosts/xbank-web` (**Audits & Bank Logs**) or `/compliance` -> run Mode A / Mode B -> Prohori flags `00003` (`failedLoginCount > 5 && !locked`).
   - Solve via Manual or Agentic mode to lock the account & lower `IT-AC-02` risk.

2. **Customer Transacting Without Verified KYC (`FT-CDD-01`), PEP/EDD (`FT-CDD-02`) & Maker-Checker (`FT-GOV-01`):**
   - Stage via XBank (`https://xbank.web.app` customer transfer before Compliance Officer `00002` approves KYC) or inspect the pre-seeded Fineract violations (`CLT-0101..0104`, `CLT-0017..0018`, `CMD-00019..00020`).
   - On `/compliance`, compare **Mode A (Manual/Traditional)** vs **Mode B (Agentic AI)** -> expand each control -> click **Solve Manually** or **Solve via Agentic Mode** → **Approve Containment & Verify (Mode B)**.

3. **Exposed Internal Database Port on Bank Linux Asset (`IT-NS-01`):**
   - Simulated host `bank-web-01` (`fake-daemons.ts`) exposes port `5432` on `0.0.0.0` without an iptables rule.
   - On `/compliance`, expand **`IT-NS-01`** -> solve Manually (closes `5432/tcp` immediately) or via Agentic Mode (Sentinel inspects `listening_ports` & `firewall_rules`, proposes `firewall_port` close, and executes on human **Approve & Verify**).

4. **Zero-Day / CISA KEV CVE Triage — `PHP2Shell` & `regreSSHion` (`IT-VM-01` & `/findings`):**
   - Go to **Settings -> Demonstration Controls** -> click **Replay PHP2Shell Disclosure** (or **Replay regreSSHion**).
   - Click **Run CVE Scan** on `/`. Watch Sentinel classify `bank-web-01` as **Exposed**, `bank-web-02` as **Not Affected** (patched backport), and `bank-batch-01` as **Vulnerable · Unreachable**.
   - Open `/findings/[id]` or `/approvals` -> approve `upgrade_packages` or `set_config_directive` -> verified re-scan resolves `IT-VM-01`.
