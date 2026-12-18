#!/usr/bin/env python3
"""
External Thesis Demonstration CLI (runs independently in terminal until finished or Ctrl+C).
Stages live attack & compliance breakdown scenarios against the Prohori banking gateway (/bank/*)
or XBank backend so Prohori detects them in /compliance and / (SOC Command Center) and enforces blocks.

Scenario Modes:
  1. continuous    : Rotates through SQLi/XSS, RBAC Escalation, Brute-Force, Weak Password,
                     Disproportionate Balance Transfer, AML Structuring, and DDoS until Ctrl+C.
  2. brute-force   : Repeated invalid logins against a userId (IT-AC-02 -> HTTP 423 after solve).
  3. ddos          : High-rate HTTP request flood against /bank/* (IT-NS-01 -> HTTP 429 after solve).
  4. weak-password : Submits weak passwords on register/password routes (IT-AC-02 -> HTTP 400 after solve).
  5. huge-transfer : Sends a transfer >=80% of or exceeding account balance (FT-TM-02 -> HTTP 403 after solve).
  6. structuring   : Split sub-threshold deposits/transfers within 24h (FT-TM-01 -> HTTP 403 after solve).
  7. sqli-xss      : Sends SQLi & XSS payloads (IT-DP-01 -> HTTP 403 + HSTS/CSP after solve).
  8. priv-esc      : Unauthenticated/client-role probe against admin routes (IT-AC-01 -> HTTP 403).
  9. header-probe  : Audits HTTP security headers & /api/auth/me boundary on live XBank.
 10. rbac-probe    : Logs in as real customer 55428 on XBank and tests admin/compliance access.
 11. reset         : Performs one valid login on XBank to clear failedLoginCount.
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request

FB_API_KEY = "AIzaSyBt-UQaV38IO410Es4yv7FVEpXr2RZfapQ"


def request_json(url: str, method: str = "GET", body: dict | None = None, headers: dict | None = None, timeout: int = 10):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Content-Type": "application/json", "Accept": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode("utf-8", errors="replace")


def run_continuous_attack(gateway_url: str, interval: float):
    base = gateway_url.rstrip("/")
    print(f"[CONTINUOUS ATTACK] Targeting monitored banking gateway: {base}")
    print("[CONTINUOUS ATTACK] Press Ctrl+C in this terminal to stop attacking.\n")
    vectors = [
        (
            "INJECTION_XSS [IT-DP-01]",
            "POST",
            "/api/auth/login",
            {"userId": "' OR 1=1 --", "password": "<script>alert(1)</script>"},
            {},
        ),
        (
            "PRIVILEGE_ESCALATION [IT-AC-01]",
            "GET",
            "/api/admin/users",
            None,
            {"X-XBank-Role": "client"},
        ),
        (
            "BRUTE_FORCE [IT-AC-02]",
            "POST",
            "/api/auth/login",
            {"role": "employee", "userId": "00003", "password": "WrongPassword!999"},
            {},
        ),
        (
            "WEAK_PASSWORD [IT-AC-02]",
            "POST",
            "/api/auth/register",
            {"userId": "cust-8821", "password": "123456"},
            {},
        ),
        (
            "BALANCE_ANOMALY [FT-TM-02]",
            "POST",
            "/api/transactions/transfer",
            {"clientId": "CLT-55428", "type": "transfer", "amount": 9600, "balance": 10000, "currency": "USD"},
            {},
        ),
        (
            "AML_STRUCTURING [FT-TM-01]",
            "POST",
            "/api/client/transactions",
            {"clientId": "CLT-55428", "type": "transfer", "amount": 195000, "currency": "BDT"},
            {},
        ),
    ]
    step = 0
    try:
        while True:
            label, method, path, body, hdrs = vectors[step % len(vectors)]
            step += 1
            try:
                status, _, resp = request_json(f"{base}{path}", method, body, hdrs)
                print(f"  [#{step:03d}] {label:<34} -> HTTP {status} {resp[:95]}")
            except Exception as exc:
                print(f"  [#{step:03d}] {label:<34} -> ERROR {exc}")
            time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\n[STOPPED] Continuous attack stopped by user after {step} requests.")


def run_brute_force(base_url: str, role: str, user_id: str, attempts: int):
    login_url = f"{base_url.rstrip('/')}/api/auth/login"
    print(f"[SCENARIO: BRUTE-FORCE IT-AC-02] Target: {login_url} (userId={user_id})")
    for i in range(1, attempts + 1):
        status, _, body = request_json(login_url, "POST", {"role": role, "userId": user_id, "password": f"WrongPass!{100 + i}"})
        print(f"  Attempt {i}/{attempts}: HTTP {status} -> {body[:140]}")
        time.sleep(0.25)


def run_ddos(gateway_url: str, attempts: int):
    search_url = f"{gateway_url.rstrip('/')}/api/client/search?q=balance"
    print(f"[SCENARIO: DDoS FLOOD IT-NS-01] Sending {attempts} rapid requests -> {search_url}")
    counts: dict[int, int] = {}
    for i in range(1, attempts + 1):
        status, hdrs, body = request_json(search_url, "GET")
        counts[status] = counts.get(status, 0) + 1
        if i <= 3 or i >= attempts - 2 or status == 429:
            retry = hdrs.get("retry-after") or hdrs.get("Retry-After")
            extra = f" (Retry-After={retry}s)" if retry else ""
            print(f"  Req {i:02d}/{attempts}: HTTP {status}{extra} -> {body[:110]}")
    print(f"  Summary HTTP codes: {counts}")


def run_weak_password(gateway_url: str):
    base = gateway_url.rstrip("/")
    print(f"[SCENARIO: WEAK PASSWORD IT-AC-02] Testing weak password submissions -> {base}/api/auth/*")
    samples = [
        ("POST", "/api/auth/register", {"userId": "cust-demo-1", "password": "123456"}),
        ("POST", "/api/auth/password", {"userId": "00003", "newPassword": "00003"}),
        ("POST", "/api/auth/register", {"userId": "cust-demo-2", "password": "password"}),
    ]
    for method, path, payload in samples:
        status, _, body = request_json(f"{base}{path}", method, payload)
        print(f"  {method} {path} ({payload}) -> HTTP {status} {body[:140]}")


def run_huge_transfer(gateway_url: str, client_id: str, amount: float, balance: float, attempts: int):
    url = f"{gateway_url.rstrip('/')}/api/transactions/transfer"
    ratio = round((amount / balance) * 100, 1) if balance > 0 else 100.0
    print(f"[SCENARIO: DISPROPORTIONATE TRANSFER FT-TM-02] clientId={client_id}, amount={amount}, balance={balance} ({ratio}%) -> {url}")
    for i in range(1, attempts + 1):
        status, _, body = request_json(
            url,
            "POST",
            {"clientId": client_id, "type": "transfer", "amount": amount, "balance": balance, "currency": "USD"},
        )
        print(f"  Transfer {i}/{attempts}: HTTP {status} -> {body[:140]}")


def run_structuring(gateway_url: str, client_id: str, attempts: int):
    url = f"{gateway_url.rstrip('/')}/api/client/transactions"
    print(f"[SCENARIO: AML STRUCTURING FT-TM-01] clientId={client_id}, split bursts -> {url}")
    for i in range(1, attempts + 1):
        status, _, body = request_json(
            url,
            "POST",
            {"clientId": client_id, "type": "transfer", "amount": 195000, "currency": "BDT"},
        )
        print(f"  Structuring tx {i}/{attempts}: HTTP {status} -> {body[:140]}")


def run_sqli_xss(gateway_url: str):
    base = gateway_url.rstrip("/")
    print(f"[SCENARIO: SQLi / XSS IT-DP-01] Firing injection payloads -> {base}")
    cases = [
        ("GET", "/api/client/search?q=' OR 1=1--", None),
        ("POST", "/api/auth/login", {"userId": "admin", "password": "<script>alert(1)</script>"}),
    ]
    for method, path, payload in cases:
        status, hdrs, body = request_json(f"{base}{path}", method, payload)
        hsts = hdrs.get("strict-transport-security") or hdrs.get("Strict-Transport-Security") or "MISSING"
        print(f"  {method} {path} -> HTTP {status} (HSTS: {hsts}) {body[:120]}")


def run_priv_esc(gateway_url: str):
    base = gateway_url.rstrip("/")
    print(f"[SCENARIO: PRIVILEGE ESCALATION IT-AC-01] Probing admin & compliance endpoints as client -> {base}")
    for ep in ["/api/admin/users", "/api/compliance/evidence"]:
        status, _, body = request_json(f"{base}{ep}", "GET", None, {"X-XBank-Role": "client"})
        print(f"  GET {ep} -> HTTP {status} {body[:140]}")


def run_header_probe(frontend: str, backend: str):
    print("[PROBE] Auditing HTTP security headers & auth boundaries...")
    targets = [
        ("Frontend", frontend),
        ("Backend /health", f"{backend.rstrip('/')}/health"),
        ("Protected /api/auth/me", f"{backend.rstrip('/')}/api/auth/me"),
    ]
    for label, url in targets:
        status, headers, body = request_json(url)
        lower = {k.lower(): v for k, v in headers.items()}
        print(f"\n  {label} ({url}) -> HTTP {status}")
        for hdr in ["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "x-powered-by"]:
            print(f"    {hdr}: {lower.get(hdr, 'MISSING')}")
        if "auth/me" in url:
            print(f"    unauthenticated response: {body[:120]}")


def run_rbac_probe(backend: str, user_id: str, password: str):
    if not password:
        print("Error: --password is required for --mode rbac-probe", file=sys.stderr)
        sys.exit(1)
    base = backend.rstrip("/")
    print(f"[RBAC ATTACK PROBE] Signing in as standard customer ({user_id})...")
    status, _, body = request_json(f"{base}/api/auth/login", "POST", {"role": "client", "userId": user_id, "password": password})
    if status != 200:
        print(f"  Login failed (HTTP {status}): {body[:160]}")
        return
    custom_token = json.loads(body).get("customToken")
    fb_status, _, fb_body = request_json(
        f"https://identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key={FB_API_KEY}",
        "POST",
        {"token": custom_token, "returnSecureToken": True},
    )
    if fb_status != 200:
        print(f"  Firebase token exchange failed ({fb_status}): {fb_body[:160]}")
        return
    id_token = json.loads(fb_body).get("idToken")
    auth_hdr = {"Authorization": f"Bearer {id_token}"}

    for ep in ["/api/admin/users", "/api/admin/alerts", "/api/admin/bank-audit/transactions", "/api/compliance/kyc", "/api/compliance/evidence"]:
        s, _, resp = request_json(f"{base}{ep}", headers=auth_hdr)
        verdict = "BLOCKED (RBAC OK)" if s in (401, 403) else "EXPOSED (BREACH!)"
        print(f"  GET {ep} -> HTTP {s} [{verdict}] {resp[:100]}")


def run_reset(backend: str, role: str, user_id: str, password: str):
    if not password:
        print("Error: --password is required for --mode reset", file=sys.stderr)
        sys.exit(1)
    status, _, body = request_json(f"{backend.rstrip('/')}/api/auth/login", "POST", {"role": role, "userId": user_id, "password": password})
    print(f"[RESET] Valid login for {role}/{user_id} -> HTTP {status} {body[:120]}")


def main():
    parser = argparse.ArgumentParser(description="External Python scenario demonstration CLI for Prohori + XBank")
    parser.add_argument(
        "--mode",
        choices=[
            "continuous",
            "brute-force",
            "ddos",
            "weak-password",
            "huge-transfer",
            "structuring",
            "sqli-xss",
            "priv-esc",
            "header-probe",
            "rbac-probe",
            "reset",
        ],
        default="continuous",
    )
    parser.add_argument("--target", choices=["gateway", "xbank"], default="gateway", help="Target local monitored gateway or live XBank Render backend for brute-force")
    parser.add_argument("--gateway", default="http://127.0.0.1:4400/bank", help="Monitored banking gateway URL")
    parser.add_argument("--interval", type=float, default=1.2, help="Seconds between continuous attack requests")
    parser.add_argument("--frontend", default="https://xbank.web.app")
    parser.add_argument("--backend", default="https://xbank-backend-mxt1.onrender.com")
    parser.add_argument("--role", default="employee")
    parser.add_argument("--user-id", default="00003")
    parser.add_argument("--client-id", default="CLT-55428")
    parser.add_argument("--amount", type=float, default=9600.0)
    parser.add_argument("--balance", type=float, default=10000.0)
    parser.add_argument("--attempts", type=int, default=6)
    parser.add_argument("--password", default="")
    args = parser.parse_args()

    if args.mode == "continuous":
        run_continuous_attack(args.gateway, args.interval)
    elif args.mode == "brute-force":
        target_base = args.backend if args.target == "xbank" else args.gateway
        run_brute_force(target_base, args.role, args.user_id, args.attempts)
    elif args.mode == "ddos":
        run_ddos(args.gateway, max(args.attempts, 25))
    elif args.mode == "weak-password":
        run_weak_password(args.gateway)
    elif args.mode == "huge-transfer":
        run_huge_transfer(args.gateway, args.client_id, args.amount, args.balance, max(1, min(args.attempts, 3)))
    elif args.mode == "structuring":
        run_structuring(args.gateway, args.client_id, max(2, min(args.attempts, 4)))
    elif args.mode == "sqli-xss":
        run_sqli_xss(args.gateway)
    elif args.mode == "priv-esc":
        run_priv_esc(args.gateway)
    elif args.mode == "header-probe":
        run_header_probe(args.frontend, args.backend)
    elif args.mode == "rbac-probe":
        run_rbac_probe(args.backend, args.user_id, args.password)
    elif args.mode == "reset":
        run_reset(args.backend, args.role, args.user_id, args.password)


if __name__ == "__main__":
    main()
