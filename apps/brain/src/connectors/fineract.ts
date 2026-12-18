// Read-only Apache Fineract + Live XBank (https://xbank.web.app) banking connector.
// Uses live XBank API data when XBANK_PASSWORD authenticates; always runs live XBank HTTP/TLS security
// policy auditing when XBANK_BASE_URL is configured, and falls back to the 600-user Fineract dataset
// for banking records when neither Fineract nor XBank credentials are active.
import { fetchXbankLiveBundle, type XbankSecurityAudit } from "./xbank";

export interface BankClient {
  id: string;
  accountNo: string;
  displayName: string;
  active: boolean;
  kycStatus: "verified" | "pending" | "missing";
  isPep: boolean;
  riskTier: "low" | "medium" | "high";
  eddApproved: boolean;
  dormant: boolean;
  balance: number;
  avgTxAmount: number;
  weakPassword: boolean;
  openedAt: string;
}

export interface BankEmployee {
  id: string;
  username: string;
  role: "super_admin" | "compliance_officer" | "branch_manager" | "teller" | "auditor";
  authorizedAdmin: boolean;
  active: boolean;
  lastLoginAt: string;
  consecutiveFailedLogins: number;
  locked: boolean;
  weakPassword: boolean;
  mfaEnabled: boolean;
}

export interface BankTransaction {
  id: string;
  clientId: string;
  type: "deposit" | "withdrawal" | "transfer";
  amount: number;
  currency: string;
  timestamp: string;
  counterpartyRef: string | null;
  auditRef: string | null;
  amlAlertGenerated: boolean;
  strEscalated: boolean;
}

export interface BankAuditCommand {
  id: string;
  actionName: string;
  entityName: string;
  entityId: string;
  makerId: string | null;
  checkerId: string | null;
  highValue: boolean;
  timestamp: string;
  logged: boolean;
}

export interface BankSecurityPosture {
  tlsEnabled: boolean;
  tlsMinVersion: string;
  plaintextSecretExposures: number;
  lastBackupAt: string;
  lastBackupAgeHours: number;
  lastBackupVerified: boolean;
  missingSecurityHeaders?: string[];
  exposedServerHeaders?: string[];
  xbankAudit?: XbankSecurityAudit;
}

export interface FineractSnapshot {
  source: "fineract_live" | "fineract_synthetic" | "xbank_live";
  baseUrl: string;
  collectedAt: string;
  clients: BankClient[];
  employees: BankEmployee[];
  transactions: BankTransaction[];
  auditCommands: BankAuditCommand[];
  securityPosture: BankSecurityPosture;
}

// Seeded PRNG (mulberry32) for 100% reproducible thesis experiments.
function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

let cachedSynthetic: FineractSnapshot | null = null;

/**
 * Generates a realistic 600-client, 25-employee, ~2,400-transaction Apache Fineract-equivalent
 * banking dataset with explicit, verifiable ground-truth compliance violations for thesis evaluation.
 */
export function buildSyntheticFineractDataset(): FineractSnapshot {
  if (cachedSynthetic) return { ...cachedSynthetic, collectedAt: new Date().toISOString() };

  const rand = mulberry32(20261202);
  const now = Date.now();
  const dayMs = 86_400_000;
  const isoAgo = (hoursAgo: number) => new Date(now - hoursAgo * 3_600_000).toISOString();

  // 1. 600 Bank Clients (with planted KYC & PEP/EDD violations)
  const clients: BankClient[] = [];
  for (let i = 1; i <= 600; i++) {
    const id = `CLT-${String(i).padStart(4, "0")}`;
    const isPep = i <= 18; // 18 PEP / high-risk clients
    // Planted FT-CDD-01 violations: 4 active clients with missing/pending KYC who still transact
    const kycMissing = i === 101 || i === 102 || i === 103 || i === 104;
    // Planted FT-CDD-02 violations: 2 PEP clients lacking senior EDD approval
    const eddMissing = i === 17 || i === 18;
    const dormant = i >= 590 && i <= 595;
    clients.push({
      id,
      accountNo: `FIN-001-${String(100000 + i)}`,
      displayName: `Customer ${i}`,
      active: true,
      kycStatus: kycMissing ? (i % 2 === 0 ? "missing" : "pending") : "verified",
      isPep,
      riskTier: isPep ? "high" : i <= 120 ? "medium" : "low",
      eddApproved: isPep ? !eddMissing : true,
      dormant,
      balance: i === 220 ? 5000 : Math.round((2500 + rand() * 45000) * 100) / 100,
      avgTxAmount: i === 220 ? 250 : Math.round((200 + rand() * 1400) * 100) / 100,
      weakPassword: i === 105,
      openedAt: new Date(now - Math.floor(rand() * 365 * 2) * dayMs).toISOString(),
    });
  }

  // 2. 25 Bank Employees & Admins (with planted IT-AC-01 RBAC & IT-AC-02 brute-force violations)
  const employees: BankEmployee[] = [];
  for (let i = 1; i <= 25; i++) {
    const id = `EMP-${String(i).padStart(3, "0")}`;
    const role: BankEmployee["role"] =
      i <= 3 ? "super_admin"
        : i <= 6 ? "compliance_officer"
          : i <= 10 ? "branch_manager"
            : i <= 13 ? "auditor"
              : "teller";
    // Planted IT-AC-01: EMP-003 is an unauthorized super_admin (former teller not revoked);
    // EMP-002 is a dormant super_admin (> 120 days since login)
    const authorizedAdmin = role !== "super_admin" || i <= 2;
    const lastLoginHours = i === 2 ? 24 * 125 : Math.floor(rand() * 72) + 1;
    // Planted IT-AC-02: EMP-014 sustained 9 consecutive failed logins without lockout
    const consecutiveFailedLogins = i === 14 ? 9 : i === 15 ? 6 : Math.floor(rand() * 3);
    const locked = i === 15 ? true : false;
    // Planted IT-AC-02 password policy gap: EMP-016 uses a weak/default password & no MFA
    const weakPassword = i === 16;
    employees.push({
      id,
      username: `${role}_${i}`,
      role,
      authorizedAdmin,
      active: true,
      lastLoginAt: isoAgo(lastLoginHours),
      consecutiveFailedLogins,
      locked,
      weakPassword,
      mfaEnabled: i !== 16,
    });
  }

  // 3. ~2,400 Banking Transactions (normal retail + planted FATF structuring, velocity, record-keeping)
  const transactions: BankTransaction[] = [];
  let txSeq = 1;
  const pushTx = (tx: Omit<BankTransaction, "id">) => {
    transactions.push({ id: `TX-${String(txSeq++).padStart(6, "0")}`, ...tx });
  };

  for (const c of clients) {
    const count = 4;
    for (let k = 0; k < count; k++) {
      const types: BankTransaction["type"][] = ["deposit", "withdrawal", "transfer"];
      const type = types[Math.floor(rand() * types.length)]!;
      const amount = Math.round((50 + rand() * 2400) * 100) / 100;
      pushTx({
        clientId: c.id,
        type,
        amount,
        currency: "USD",
        timestamp: isoAgo(Math.floor(rand() * 24 * 14) + 1),
        counterpartyRef: type === "transfer" ? `EXT-${Math.floor(1000 + rand() * 8999)}` : null,
        auditRef: `AUD-${txSeq}`,
        amlAlertGenerated: false,
        strEscalated: false,
      });
    }
  }

  // Planted FT-TM-01 (Structuring / Smurfing): CLT-0210 makes 3 deposits of $4,500 within 6 hours ($13,500 total) — unflagged!
  for (let s = 0; s < 3; s++) {
    pushTx({
      clientId: "CLT-0210",
      type: "deposit",
      amount: 4500,
      currency: "USD",
      timestamp: isoAgo(4 + s * 2),
      counterpartyRef: null,
      auditRef: `AUD-STR-${s + 1}`,
      amlAlertGenerated: false,
      strEscalated: false,
    });
  }
  // Planted FT-TM-01 (Single large >= $10,000 unflagged): CLT-0211 transfers $14,800 — unflagged!
  pushTx({
    clientId: "CLT-0211",
    type: "transfer",
    amount: 14800,
    currency: "USD",
    timestamp: isoAgo(6),
    counterpartyRef: "OFFSHORE-991",
    auditRef: "AUD-LRG-1",
    amlAlertGenerated: false,
    strEscalated: false,
  });
  // Properly flagged large transaction (true negative for violation): CLT-0212 transfers $12,500 WITH alert
  pushTx({
    clientId: "CLT-0212",
    type: "transfer",
    amount: 12500,
    currency: "USD",
    timestamp: isoAgo(5),
    counterpartyRef: "CORP-440",
    auditRef: "AUD-LRG-2",
    amlAlertGenerated: true,
    strEscalated: true,
  });

  // Planted FT-TM-02 (Dormant account sudden high-value spike): CLT-0591 (dormant) moves $7,200, unescalated!
  pushTx({
    clientId: "CLT-0591",
    type: "transfer",
    amount: 7200,
    currency: "USD",
    timestamp: isoAgo(30),
    counterpartyRef: "EXT-7741",
    auditRef: "AUD-DRM-1",
    amlAlertGenerated: true,
    strEscalated: false,
  });

  // Planted FT-TM-02 (Disproportionate transfer vs balance): CLT-0220 (balance $5,000, avg $250) sends $4,600 (92% of balance) unescalated!
  pushTx({
    clientId: "CLT-0220",
    type: "transfer",
    amount: 4600,
    currency: "USD",
    timestamp: isoAgo(12),
    counterpartyRef: "EXT-8821",
    auditRef: "AUD-BAL-1",
    amlAlertGenerated: false,
    strEscalated: false,
  });

  // Planted FT-RK-01 (Record keeping gap): 2 transactions missing auditRef
  pushTx({
    clientId: "CLT-0305",
    type: "withdrawal",
    amount: 920,
    currency: "USD",
    timestamp: isoAgo(18),
    counterpartyRef: null,
    auditRef: null,
    amlAlertGenerated: false,
    strEscalated: false,
  });
  pushTx({
    clientId: "CLT-0306",
    type: "transfer",
    amount: 1150,
    currency: "USD",
    timestamp: isoAgo(16),
    counterpartyRef: "EXT-1029",
    auditRef: null,
    amlAlertGenerated: false,
    strEscalated: false,
  });

  // 4. Audit Commands (m_portfolio_command_source equivalent)
  const auditCommands: BankAuditCommand[] = [];
  for (let i = 1; i <= 120; i++) {
    const highValue = i <= 20;
    const maker = `EMP-${String((i % 10) + 14).padStart(3, "0")}`;
    // Planted FT-GOV-01 (Maker-Checker violation): 2 high-value commands self-approved (makerId === checkerId)
    const selfApproved = i === 19 || i === 20;
    const checker = selfApproved ? maker : `EMP-${String((i % 4) + 7).padStart(3, "0")}`;
    // Planted IT-LM-01: 1 admin command missing makerId
    const missingActor = i === 119;
    auditCommands.push({
      id: `CMD-${String(i).padStart(5, "0")}`,
      actionName: highValue ? "APPROVE_HIGH_VALUE_TRANSFER" : "UPDATE_CLIENT_PROFILE",
      entityName: highValue ? "SAVINGSACCOUNT" : "CLIENT",
      entityId: `CLT-${String((i % 200) + 1).padStart(4, "0")}`,
      makerId: missingActor ? null : maker,
      checkerId: checker,
      highValue,
      timestamp: isoAgo(Math.floor(rand() * 24 * 7) + 1),
      logged: true,
    });
  }

  // 5. Security & Backup Posture (IT-DP-01 compliant TLS, IT-BC-01 compliant 6h verified backup)
  const securityPosture: BankSecurityPosture = {
    tlsEnabled: true,
    tlsMinVersion: "TLSv1.3",
    plaintextSecretExposures: 0,
    lastBackupAt: isoAgo(6),
    lastBackupAgeHours: 6,
    lastBackupVerified: true,
  };

  cachedSynthetic = {
    source: "fineract_synthetic",
    baseUrl: process.env.FINERACT_BASE_URL ?? "local://fineract-synthetic",
    collectedAt: new Date().toISOString(),
    clients,
    employees,
    transactions,
    auditCommands,
    securityPosture,
  };
  return cachedSynthetic;
}

export function resetSyntheticDataset() {
  cachedSynthetic = null;
}

/**
 * Applies a remediation for a given compliance control to the in-memory Fineract synthetic
 * dataset when running in local fallback mode, so solving a control deterministically reduces risk.
 */
export function remediateSyntheticControl(controlId: string): boolean {
  const snap = buildSyntheticFineractDataset();
  let changed = false;
  if (controlId === "IT-AC-01") {
    for (const e of snap.employees) {
      if (e.role === "super_admin" && !e.authorizedAdmin) {
        e.role = "teller";
        changed = true;
      }
      if (e.role === "super_admin" && (Date.now() - Date.parse(e.lastLoginAt)) > 90 * 86_400_000) {
        e.role = "auditor";
        changed = true;
      }
    }
  } else if (controlId === "IT-AC-02") {
    for (const e of snap.employees) {
      if (e.consecutiveFailedLogins > 5 && !e.locked) {
        e.locked = true;
        changed = true;
      }
      if (e.weakPassword) {
        e.weakPassword = false;
        e.mfaEnabled = true;
        changed = true;
      }
    }
    for (const c of snap.clients) {
      if (c.weakPassword) {
        c.weakPassword = false;
        changed = true;
      }
    }
  } else if (controlId === "IT-LM-01") {
    for (const a of snap.auditCommands) {
      if (!a.makerId) {
        a.makerId = "EMP-001";
        changed = true;
      }
    }
  } else if (controlId === "FT-CDD-01") {
    for (const c of snap.clients) {
      if (c.kycStatus !== "verified") {
        c.kycStatus = "verified";
        changed = true;
      }
    }
  } else if (controlId === "FT-CDD-02") {
    for (const c of snap.clients) {
      if (c.isPep && !c.eddApproved) {
        c.eddApproved = true;
        changed = true;
      }
    }
  } else if (controlId === "FT-RK-01") {
    for (const t of snap.transactions) {
      if (!t.auditRef) {
        t.auditRef = `AUD-RECONCILED-${t.id}`;
        changed = true;
      }
    }
  } else if (controlId === "FT-TM-01") {
    for (const t of snap.transactions) {
      if (!t.amlAlertGenerated && t.amount >= 3000) {
        t.amlAlertGenerated = true;
        changed = true;
      }
    }
  } else if (controlId === "FT-TM-02") {
    const clientBal = new Map(snap.clients.map((c) => [c.id, c.balance]));
    for (const t of snap.transactions) {
      const bal = clientBal.get(t.clientId) ?? Infinity;
      const ratioFlag = bal > 0 && t.amount / bal >= 0.8 && t.amount >= 1000;
      if (!t.strEscalated && (t.amount >= 5000 || ratioFlag)) {
        t.strEscalated = true;
        t.amlAlertGenerated = true;
        changed = true;
      }
    }
  } else if (controlId === "FT-GOV-01") {
    for (const a of snap.auditCommands) {
      if (a.highValue && a.makerId && a.makerId === a.checkerId) {
        a.checkerId = "EMP-002";
        changed = true;
      }
    }
  }
  return changed;
}

/**
 * Connects to a live Apache Fineract REST API when FINERACT_BASE_URL is reachable;
 * otherwise falls back transparently to the deterministic local Fineract-compatible dataset.
 */
export async function fetchFineractSnapshot(): Promise<FineractSnapshot> {
  const xbankUrl = (process.env.XBANK_BASE_URL ?? "").trim();
  const baseUrl = (process.env.FINERACT_BASE_URL ?? "").trim().replace(/\/$/, "");

  if (xbankUrl) {
    const xbank = await fetchXbankLiveBundle();
    if (xbank.authenticated && (xbank.clients.length > 0 || xbank.employees.length > 0 || xbank.transactions.length > 0)) {
      return {
        source: "xbank_live",
        baseUrl: xbank.securityAudit.frontendUrl,
        collectedAt: new Date().toISOString(),
        clients: xbank.clients,
        employees: xbank.employees,
        transactions: xbank.transactions,
        auditCommands: xbank.auditCommands,
        securityPosture: {
          tlsEnabled: xbank.securityAudit.tlsEnabled,
          tlsMinVersion: xbank.securityAudit.tlsEnabled ? "TLSv1.3" : "none",
          plaintextSecretExposures: 0,
          lastBackupAt: new Date().toISOString(),
          lastBackupAgeHours: 1,
          lastBackupVerified: true,
          missingSecurityHeaders: xbank.securityAudit.missingSecurityHeaders,
          exposedServerHeaders: xbank.securityAudit.exposedServerHeaders,
          xbankAudit: xbank.securityAudit,
        },
      };
    }
    if (!baseUrl) {
      const syn = buildSyntheticFineractDataset();
      return {
        ...syn,
        securityPosture: {
          ...syn.securityPosture,
          tlsEnabled: xbank.securityAudit.tlsEnabled,
          missingSecurityHeaders: xbank.securityAudit.missingSecurityHeaders,
          exposedServerHeaders: xbank.securityAudit.exposedServerHeaders,
          xbankAudit: xbank.securityAudit,
        },
      };
    }
  }

  if (!baseUrl) return buildSyntheticFineractDataset();

  const tenant = process.env.FINERACT_TENANT_ID ?? "default";
  const user = process.env.FINERACT_USERNAME ?? "mifos";
  const pass = process.env.FINERACT_PASSWORD ?? "password";
  const auth = `Basic ${Buffer.from(`${user}:${pass}`).toString("base64")}`;
  const headers = {
    Authorization: auth,
    "Fineract-Platform-TenantId": tenant,
    Accept: "application/json",
  };

  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 4000);
    const [clientsRes, usersRes, auditsRes] = await Promise.all([
      fetch(`${baseUrl}/fineract-provider/api/v1/clients?limit=1000`, { headers, signal: ctrl.signal }),
      fetch(`${baseUrl}/fineract-provider/api/v1/users`, { headers, signal: ctrl.signal }),
      fetch(`${baseUrl}/fineract-provider/api/v1/audits?limit=200`, { headers, signal: ctrl.signal }),
    ]);
    clearTimeout(timer);
    if (!clientsRes.ok || !usersRes.ok) return buildSyntheticFineractDataset();

    const clientsJson = (await clientsRes.json()) as { pageItems?: any[] };
    const usersJson = (await usersRes.json()) as any[];
    const auditsJson = auditsRes.ok ? ((await auditsRes.json()) as any[]) : [];

    const clients: BankClient[] = (clientsJson.pageItems ?? []).map((c: any) => ({
      id: String(c.id),
      accountNo: String(c.accountNo ?? c.id),
      displayName: String(c.displayName ?? c.fullname ?? `Client ${c.id}`),
      active: Boolean(c.active),
      kycStatus: c.active ? "verified" : "pending",
      isPep: false,
      riskTier: "low",
      eddApproved: true,
      dormant: false,
      balance: Number(c.accountBalance ?? 0),
      avgTxAmount: 0,
      weakPassword: false,
      openedAt: new Date().toISOString(),
    }));

    const employees: BankEmployee[] = (Array.isArray(usersJson) ? usersJson : []).map((u: any) => {
      const roles: string[] = (u.selectedRoles ?? []).map((r: any) => String(r.name ?? "").toLowerCase());
      const isSuper = roles.some((r) => r.includes("super") || r.includes("admin"));
      return {
        id: String(u.id),
        username: String(u.username),
        role: isSuper ? "super_admin" : "teller",
        authorizedAdmin: true,
        active: true,
        lastLoginAt: new Date().toISOString(),
        consecutiveFailedLogins: 0,
        locked: false,
        weakPassword: false,
        mfaEnabled: true,
      };
    });

    const auditCommands: BankAuditCommand[] = (Array.isArray(auditsJson) ? auditsJson : []).map((a: any) => ({
      id: String(a.id),
      actionName: String(a.actionName ?? "UNKNOWN"),
      entityName: String(a.entityName ?? "UNKNOWN"),
      entityId: String(a.resourceId ?? ""),
      makerId: a.maker ? String(a.maker) : null,
      checkerId: a.checker ? String(a.checker) : null,
      highValue: /TRANSFER|LOAN|DISBURSE|WAIVE/i.test(String(a.actionName ?? "")),
      timestamp: a.madeOnDate ? new Date(a.madeOnDate).toISOString() : new Date().toISOString(),
      logged: true,
    }));

    return {
      source: "fineract_live",
      baseUrl,
      collectedAt: new Date().toISOString(),
      clients,
      employees,
      transactions: [],
      auditCommands,
      securityPosture: {
        tlsEnabled: baseUrl.startsWith("https://"),
        tlsMinVersion: baseUrl.startsWith("https://") ? "TLSv1.2+" : "none",
        plaintextSecretExposures: 0,
        lastBackupAt: new Date().toISOString(),
        lastBackupAgeHours: 1,
        lastBackupVerified: true,
      },
    };
  } catch {
    return buildSyntheticFineractDataset();
  }
}
