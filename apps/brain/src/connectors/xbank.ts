// Live XBank (https://xbank.web.app + https://xbank-backend-mxt1.onrender.com) Connector & Security Policy Auditor.
// 1. Audits live HTTP/TLS/header/CORS/auth-boundary security policies on XBank frontend & backend.
// 2. Authenticates read-only using configured XBank credentials (admin + compliance officer)
//    via Firebase customToken exchange and pulls live users, KYC, alerts, transactions, rules, and evidence.
import type { BankAuditCommand, BankClient, BankEmployee, BankTransaction } from "./fineract";

export interface XbankSecurityFinding {
  target: string;
  controlId: "IT-DP-01" | "IT-NS-01" | "IT-AC-02";
  issue: string;
  severity: "high" | "medium" | "low";
  recommendation: string;
}

export interface XbankSecurityAudit {
  checkedAt: string;
  frontendUrl: string;
  backendUrl: string;
  frontendStatus: number;
  backendHealthStatus: number;
  authBoundaryEnforced: boolean;
  tlsEnabled: boolean;
  hstsFrontend: boolean;
  hstsBackend: boolean;
  missingSecurityHeaders: string[];
  exposedServerHeaders: string[];
  corsAllowOrigin: string | null;
  findings: XbankSecurityFinding[];
}

export interface XbankLiveBundle {
  authenticated: boolean;
  authError: string | null;
  securityAudit: XbankSecurityAudit;
  clients: BankClient[];
  employees: BankEmployee[];
  transactions: BankTransaction[];
  auditCommands: BankAuditCommand[];
  frameworkSummary?: { name: string; pass: number; fail: number; needsReview: number }[];
}

const FB_API_KEY = "AIzaSyBt-UQaV38IO410Es4yv7FVEpXr2RZfapQ";
const tokenCache = new Map<string, { token: string; expiresAt: number }>();

function fbTimeToIso(v: unknown): string {
  if (typeof v === "string") return v;
  if (v && typeof v === "object" && typeof (v as any)._seconds === "number") {
    return new Date((v as any)._seconds * 1000).toISOString();
  }
  return new Date().toISOString();
}

async function loginXbankToken(backendUrl: string, role: string, userId: string, password: string): Promise<string> {
  const cacheKey = `${backendUrl}:${role}:${userId}`;
  const cached = tokenCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) return cached.token;

  const loginRes = await fetch(`${backendUrl}/api/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ role, userId, password }),
    signal: AbortSignal.timeout(15000),
  });
  if (!loginRes.ok) {
    throw new Error(`XBank login (${role}/${userId}) failed ${loginRes.status}: ${(await loginRes.text()).slice(0, 120)}`);
  }
  const loginJson = (await loginRes.json()) as { customToken?: string; pendingApproval?: boolean };
  if (!loginJson.customToken) {
    throw new Error(loginJson.pendingApproval ? "XBank login requires admin approval" : "No customToken returned");
  }
  const fbRes = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:signInWithCustomToken?key=${FB_API_KEY}`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token: loginJson.customToken, returnSecureToken: true }),
      signal: AbortSignal.timeout(10000),
    },
  );
  const fbJson = (await fbRes.json()) as { idToken?: string; error?: { message?: string } };
  if (!fbRes.ok || !fbJson.idToken) {
    throw new Error(`Firebase token exchange failed: ${fbJson.error?.message ?? fbRes.status}`);
  }
  tokenCache.set(cacheKey, { token: fbJson.idToken, expiresAt: Date.now() + 50 * 60_000 });
  return fbJson.idToken;
}

export async function auditXbankSecurityPolicies(): Promise<XbankSecurityAudit> {
  const frontendUrl = (process.env.XBANK_BASE_URL ?? "https://xbank.web.app").replace(/\/$/, "");
  const backendUrl = (process.env.XBANK_BACKEND_URL ?? "https://xbank-backend-mxt1.onrender.com").replace(/\/$/, "");

  const findings: XbankSecurityFinding[] = [];
  const missingSecurityHeaders: string[] = [];
  const exposedServerHeaders: string[] = [];

  let frontendStatus = 0;
  let backendHealthStatus = 0;
  let authBoundaryEnforced = false;
  let hstsFrontend = false;
  let hstsBackend = false;
  let corsAllowOrigin: string | null = null;

  try {
    const fRes = await fetch(frontendUrl, { signal: AbortSignal.timeout(8000) });
    frontendStatus = fRes.status;
    hstsFrontend = fRes.headers.has("strict-transport-security");

    const requiredFrontendHeaders: [string, string, XbankSecurityFinding["severity"], string][] = [
      ["content-security-policy", "Missing Content-Security-Policy (CSP) header on banking frontend", "high", "Add a strict Content-Security-Policy header in firebase.json hosting headers to mitigate XSS."],
      ["x-frame-options", "Missing X-Frame-Options header on banking frontend (clickjacking risk)", "high", "Set X-Frame-Options: DENY (or CSP frame-ancestors 'none') in firebase.json."],
      ["x-content-type-options", "Missing X-Content-Type-Options: nosniff on banking frontend", "medium", "Set X-Content-Type-Options: nosniff in firebase.json hosting headers."],
      ["referrer-policy", "Missing Referrer-Policy header on banking frontend", "low", "Set Referrer-Policy: strict-origin-when-cross-origin in firebase.json."],
      ["permissions-policy", "Missing Permissions-Policy header on banking frontend", "low", "Add Permissions-Policy restricting camera/microphone/geolocation."],
    ];
    for (const [hdr, issue, severity, recommendation] of requiredFrontendHeaders) {
      if (!fRes.headers.has(hdr)) {
        missingSecurityHeaders.push(`${frontendUrl}:${hdr}`);
        findings.push({ target: frontendUrl, controlId: "IT-DP-01", issue, severity, recommendation });
      }
    }
  } catch (e) {
    findings.push({
      target: frontendUrl,
      controlId: "IT-NS-01",
      issue: `Frontend unreachable: ${(e as Error).message}`,
      severity: "high",
      recommendation: "Verify Firebase Hosting availability and DNS.",
    });
  }

  try {
    const [bHealth, bAuth] = await Promise.all([
      fetch(`${backendUrl}/health`, { signal: AbortSignal.timeout(12000) }),
      fetch(`${backendUrl}/api/auth/me`, { signal: AbortSignal.timeout(12000) }),
    ]);
    backendHealthStatus = bHealth.status;
    authBoundaryEnforced = bAuth.status === 401;
    hstsBackend = bHealth.headers.has("strict-transport-security");
    corsAllowOrigin = bHealth.headers.get("access-control-allow-origin");

    if (!hstsBackend) {
      missingSecurityHeaders.push(`${backendUrl}:strict-transport-security`);
      findings.push({
        target: backendUrl,
        controlId: "IT-DP-01",
        issue: "Missing Strict-Transport-Security (HSTS) header on banking backend API",
        severity: "medium",
        recommendation: "Enable helmet() HSTS middleware in Express on xbank-backend.",
      });
    }
    if (!bHealth.headers.has("x-content-type-options")) {
      missingSecurityHeaders.push(`${backendUrl}:x-content-type-options`);
      findings.push({
        target: backendUrl,
        controlId: "IT-DP-01",
        issue: "Missing X-Content-Type-Options: nosniff on banking backend API",
        severity: "medium",
        recommendation: "Enable helmet() in Express to send X-Content-Type-Options: nosniff.",
      });
    }
    const poweredBy = bHealth.headers.get("x-powered-by");
    if (poweredBy) {
      exposedServerHeaders.push(`x-powered-by: ${poweredBy}`);
      findings.push({
        target: backendUrl,
        controlId: "IT-NS-01",
        issue: `Backend leaks server technology header (x-powered-by: ${poweredBy})`,
        severity: "low",
        recommendation: "Call app.disable('x-powered-by') or enable helmet() in Express.",
      });
    }
    if (!authBoundaryEnforced) {
      findings.push({
        target: `${backendUrl}/api/auth/me`,
        controlId: "IT-AC-02",
        issue: `Unauthenticated /api/auth/me returned HTTP ${bAuth.status} instead of 401`,
        severity: "high",
        recommendation: "Ensure bearer token verification middleware rejects unauthenticated requests with 401.",
      });
    }
  } catch (e) {
    findings.push({
      target: backendUrl,
      controlId: "IT-NS-01",
      issue: `Backend API probe failed: ${(e as Error).message}`,
      severity: "high",
      recommendation: "Verify xbank-backend service availability.",
    });
  }

  return {
    checkedAt: new Date().toISOString(),
    frontendUrl,
    backendUrl,
    frontendStatus,
    backendHealthStatus,
    authBoundaryEnforced,
    tlsEnabled: frontendUrl.startsWith("https://") && backendUrl.startsWith("https://"),
    hstsFrontend,
    hstsBackend,
    missingSecurityHeaders,
    exposedServerHeaders,
    corsAllowOrigin,
    findings,
  };
}

export async function fetchXbankLiveBundle(): Promise<XbankLiveBundle> {
  const securityAudit = await auditXbankSecurityPolicies();
  const backendUrl = securityAudit.backendUrl;
  const role = (process.env.XBANK_ROLE ?? "").trim();
  const userId = (process.env.XBANK_USER_ID ?? "").trim();
  const password = (process.env.XBANK_PASSWORD ?? "").trim();
  const compRole = (process.env.XBANK_COMPLIANCE_ROLE ?? "").trim();
  const compUserId = (process.env.XBANK_COMPLIANCE_USER_ID ?? "").trim();

  if (!role || !userId || !password) {
    return {
      authenticated: false,
      authError: "XBANK_ROLE / XBANK_USER_ID / XBANK_PASSWORD not set in .env",
      securityAudit,
      clients: [],
      employees: [],
      transactions: [],
      auditCommands: [],
    };
  }

  try {
    const adminToken = await loginXbankToken(backendUrl, role, userId, password);
    const adminHeaders = { Authorization: `Bearer ${adminToken}` };

    let compHeaders = adminHeaders;
    if (compRole && compUserId && (compRole !== role || compUserId !== userId)) {
      try {
        const compToken = await loginXbankToken(backendUrl, compRole, compUserId, password);
        compHeaders = { Authorization: `Bearer ${compToken}` };
      } catch {
        // fall back to primary token
      }
    }

    const getJson = async (path: string, hdrs: Record<string, string>) => {
      const r = await fetch(`${backendUrl}${path}`, { headers: hdrs, signal: AbortSignal.timeout(15000) });
      return r.ok ? r.json() : null;
    };

    const [usersRaw, txAuditRaw, alertsRaw, kycRaw, frameworksRaw] = await Promise.all([
      getJson("/api/admin/users", adminHeaders),
      getJson("/api/admin/bank-audit/transactions", adminHeaders),
      getJson("/api/admin/alerts", adminHeaders),
      getJson("/api/compliance/kyc", compHeaders),
      getJson("/api/compliance/frameworks", compHeaders),
    ]);

    const rawUsers: any[] = Array.isArray(usersRaw) ? usersRaw : [];
    const rawTx: any[] = Array.isArray(txAuditRaw) ? txAuditRaw : [];
    const rawAlerts: any[] = Array.isArray(alertsRaw) ? alertsRaw : [];
    const rawKyc: any[] = Array.isArray(kycRaw) ? kycRaw : [];
    const rawFrameworks: any[] = Array.isArray(frameworksRaw) ? frameworksRaw : [];

    const kycByCustId = new Map<string, any>();
    for (const k of rawKyc) {
      if (k.customerId) kycByCustId.set(String(k.customerId), k);
    }

    // Build BankClient[] from client users + KYC records
    const clientUsers = rawUsers.filter((u) => String(u.role ?? "").toLowerCase() === "client");
    const clientIdByName = new Map<string, string>();
    const clients: BankClient[] = clientUsers.map((u, idx) => {
      const cid = String(u.customerId ?? u.id ?? `XCLT-${idx + 1}`);
      const fullName = String(u.fullName ?? u.email ?? `Customer ${idx + 1}`).trim();
      clientIdByName.set(fullName.toLowerCase(), cid);
      const kyc = kycByCustId.get(cid);
      const kycStatRaw = String(kyc?.status ?? "pending").toLowerCase();
      const kycStatus: BankClient["kycStatus"] =
        kycStatRaw === "verified" || kycStatRaw === "approved"
          ? "verified"
          : !kyc ? "missing" : "pending";
      const acctNo = String(u.accounts?.[0]?.accountNumber ?? u.userId ?? cid);
      const balance = Number(u.accounts?.[0]?.balance ?? 0);
      return {
        id: cid,
        accountNo: acctNo,
        displayName: fullName,
        active: String(u.status ?? "active").toLowerCase() === "active",
        kycStatus,
        isPep: false,
        riskTier: "low",
        eddApproved: true,
        dormant: String(u.status ?? "").toLowerCase() === "dormant",
        balance,
        avgTxAmount: Math.max(100, Math.round(balance * 0.1)),
        weakPassword: Boolean(u.weakPassword),
        openedAt: fbTimeToIso(u.createdAt),
      };
    });

    // Build BankEmployee[] from ALL users for failedLoginCount audit + staff RBAC roles
    const employees: BankEmployee[] = rawUsers.map((u, idx) => {
      const r = String(u.role ?? "client").toLowerCase();
      const mappedRole: BankEmployee["role"] =
        r === "admin" ? "super_admin"
          : r === "compliance_officer" || r === "compliance" ? "compliance_officer"
            : r === "employee" ? "branch_manager"
              : "teller";
      return {
        id: String(u.userId ?? u.id ?? `XUSR-${idx + 1}`),
        username: `${String(u.fullName ?? u.userId)} (${r})`,
        role: mappedRole,
        authorizedAdmin: mappedRole !== "super_admin" || String(u.userId) === "00001",
        active: String(u.status ?? "active").toLowerCase() === "active",
        lastLoginAt: fbTimeToIso(u.lastLoginAt),
        consecutiveFailedLogins: Number(u.failedLoginCount ?? 0),
        locked: Boolean(u.locked),
        weakPassword: Boolean(u.weakPassword) || (String(u.userId ?? "").length > 0 && String(u.userId) === String(password)),
        mfaEnabled: Boolean(u.mfaEnabled),
      };
    });

    const alertByTxId = new Map<string, any>();
    for (const a of rawAlerts) {
      if (a.transactionId) alertByTxId.set(String(a.transactionId), a);
    }

    const transactions: BankTransaction[] = rawTx.map((t, idx) => {
      const id = String(t.id ?? `XTX-${idx + 1}`);
      const cName = String(t.customerName ?? "").trim().toLowerCase();
      const clientId = clientIdByName.get(cName) ?? String(t.customerName ?? "UNKNOWN");
      const alert = alertByTxId.get(id);
      const tStatus = String(t.status ?? "").toLowerCase();
      const cStatus = String(t.complianceStatus ?? "").toLowerCase();
      const flagged = Boolean(alert) || cStatus === "under_review" || cStatus === "flagged";
      const escalated = Boolean(alert && (alert.assignedTo || String(alert.status ?? "").toLowerCase() === "escalated"));

      return {
        id,
        clientId,
        type: String(t.type ?? "").includes("cash_in") ? "deposit"
          : String(t.type ?? "").includes("cash_out") ? "withdrawal" : "transfer",
        amount: Number(t.amount ?? 0),
        currency: String(t.currency ?? "BDT"),
        timestamp: fbTimeToIso(t.createdAt),
        counterpartyRef: t.channel ? String(t.channel) : null,
        auditRef: t.reference ? String(t.reference) : null,
        amlAlertGenerated: flagged,
        strEscalated: escalated,
      };
    });

    const auditCommands: BankAuditCommand[] = rawTx.map((t, idx) => ({
      id: String(t.reference ?? t.id ?? `XCMD-${idx + 1}`),
      actionName: String(t.type ?? "TRANSACTION").toUpperCase(),
      entityName: "TRANSACTION",
      entityId: String(t.id ?? ""),
      makerId: String(t.customerName ?? "customer"),
      checkerId: String(t.status ?? "") === "approved" ? "xbank-engine" : null,
      highValue: Number(t.amount ?? 0) >= 200_000,
      timestamp: fbTimeToIso(t.createdAt),
      logged: Boolean(t.reference),
    }));

    const frameworkSummary = rawFrameworks.map((f: any) => ({
      name: String(f.name ?? f.source ?? "Framework"),
      pass: Number(f.pass ?? 0),
      fail: Number(f.fail ?? 0),
      needsReview: Number(f.needsReview ?? 0),
    }));

    return {
      authenticated: true,
      authError: null,
      securityAudit,
      clients,
      employees,
      transactions,
      auditCommands,
      frameworkSummary,
    };
  } catch (e) {
    return {
      authenticated: false,
      authError: (e as Error).message,
      securityAudit,
      clients: [],
      employees: [],
      transactions: [],
      auditCommands: [],
    };
  }
}
