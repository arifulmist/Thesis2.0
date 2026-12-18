// Live Bank Gateway Attack Sensor, Active Blocking Rules & Telemetry Store.
// Inspects incoming HTTP traffic hitting /bank/* for external attacks (brute-force, SQLi/XSS,
// unauthorized privilege escalation, AML structuring bursts), enforces Prohori-approved block/lock
// rules (e.g. locking the targeted brute-force userId), and feeds active attack counts into
// Mode A & Mode B compliance evaluation.
import { db, newId, nowIso } from "../db";

db.exec(`
CREATE TABLE IF NOT EXISTS live_attack_events (
  id TEXT PRIMARY KEY,
  at TEXT NOT NULL,
  source_ip TEXT NOT NULL,
  vector TEXT NOT NULL,
  control_id TEXT NOT NULL,
  method TEXT NOT NULL,
  target_path TEXT NOT NULL,
  payload_preview TEXT NOT NULL,
  severity TEXT NOT NULL,
  mitigated INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS live_attack_at ON live_attack_events(at DESC);

CREATE TABLE IF NOT EXISTS gateway_mitigations (
  id TEXT PRIMARY KEY,
  at TEXT NOT NULL,
  control_id TEXT NOT NULL,
  action TEXT NOT NULL,
  target_key TEXT NOT NULL,
  reason TEXT NOT NULL,
  actor TEXT NOT NULL,
  UNIQUE(control_id, action, target_key)
);
`);

export interface LiveAttackEvent {
  id: string;
  at: string;
  sourceIp: string;
  vector:
    | "BRUTE_FORCE"
    | "INJECTION_XSS"
    | "PRIVILEGE_ESCALATION"
    | "AML_STRUCTURING"
    | "DDOS_FLOOD"
    | "WEAK_PASSWORD"
    | "BALANCE_ANOMALY";
  controlId: "IT-AC-01" | "IT-AC-02" | "IT-DP-01" | "IT-NS-01" | "FT-TM-01" | "FT-TM-02";
  method: string;
  targetPath: string;
  payloadPreview: string;
  severity: "critical" | "high" | "medium";
  mitigated: boolean;
}

export interface GatewayMitigation {
  id: string;
  at: string;
  controlId: string;
  action: string;
  targetKey: string;
  reason: string;
  actor: string;
}

export interface ActiveAttackSummary {
  streaming: boolean;
  lastEventAt: string | null;
  totalActive: number;
  byControl: Record<string, { count: number; vectors: string[]; targets: string[] }>;
  recent: LiveAttackEvent[];
  mitigations: GatewayMitigation[];
}

const INJECTION_PAT = /('|\bOR\b\s+1\s*=\s*1|UNION\s+SELECT|<script|javascript:|\.\.\/|;\s*DROP\s+TABLE)/i;
const loginBurstByUser = new Map<string, number[]>();
const txBurstTimestamps: number[] = [];
const ipFloodTimestamps = new Map<string, number[]>();

export function isWeakPassword(password: string, userId?: string | null): string | null {
  const pw = password.trim();
  if (!pw) return "empty_password";
  if (userId && pw.toLowerCase() === userId.trim().toLowerCase()) return "equals_user_id";
  if (pw.length < 12) return `too_short (${pw.length} < 12 chars)`;
  if (/^\d+$/.test(pw)) return "numeric_only";
  if (/^(password|123456|qwerty|admin|welcome|letmein)/i.test(pw)) return "common_dictionary_password";
  const classes = [/[a-z]/.test(pw), /[A-Z]/.test(pw), /\d/.test(pw), /[^A-Za-z0-9]/.test(pw)].filter(Boolean).length;
  if (classes < 3) return "insufficient_character_complexity";
  return null;
}

function extractJsonField(payload: string, field: string): string | null {
  const re = new RegExp(`"${field}"\\s*:\\s*"([^"]+)"`, "i");
  const m = payload.match(re);
  return m?.[1] ?? null;
}

function extractJsonNumber(payload: string, field: string): number | null {
  const re = new RegExp(`"${field}"\\s*:\\s*([0-9]+(?:\\.[0-9]+)?)`, "i");
  const m = payload.match(re);
  return m?.[1] !== undefined ? Number(m[1]) : null;
}

function extractTargetFromPayload(vector: string, payload: string): string | null {
  if (vector === "BRUTE_FORCE" || vector === "WEAK_PASSWORD") {
    const uid = extractJsonField(payload, "userId") ?? payload.match(/\buserId=([^\s,]+)/i)?.[1] ?? null;
    if (uid && !/['"<>]|--|\bOR\b/i.test(uid)) return uid;
  }
  if (vector === "AML_STRUCTURING" || vector === "BALANCE_ANOMALY") {
    const cid = extractJsonField(payload, "clientId") ?? payload.match(/\bclientId=([^\s,]+)/i)?.[1] ?? null;
    if (cid) return cid;
  }
  return null;
}

function recordAttack(ev: Omit<LiveAttackEvent, "id" | "at" | "mitigated">): LiveAttackEvent {
  const full: LiveAttackEvent = {
    id: newId("atk"),
    at: nowIso(),
    mitigated: false,
    ...ev,
  };
  db.query(`
    INSERT INTO live_attack_events(id, at, source_ip, vector, control_id, method, target_path, payload_preview, severity, mitigated)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
  `).run(full.id, full.at, full.sourceIp, full.vector, full.controlId, full.method, full.targetPath, full.payloadPreview, full.severity);
  return full;
}

export function listActiveMitigations(): GatewayMitigation[] {
  return (db
    .query("SELECT id, at, control_id, action, target_key, reason, actor FROM gateway_mitigations ORDER BY at DESC")
    .all() as any[]).map((r) => ({
      id: r.id,
      at: r.at,
      controlId: r.control_id,
      action: r.action,
      targetKey: r.target_key,
      reason: r.reason,
      actor: r.actor,
    }));
}

export function hasMitigation(controlId: string, action: string, targetKey?: string): GatewayMitigation | null {
  const row = targetKey
    ? (db.query("SELECT id, at, control_id, action, target_key, reason, actor FROM gateway_mitigations WHERE control_id = ? AND action = ? AND target_key = ?").get(controlId, action, targetKey) as any)
    : (db.query("SELECT id, at, control_id, action, target_key, reason, actor FROM gateway_mitigations WHERE control_id = ? AND action = ?").get(controlId, action) as any);
  if (!row) return null;
  return {
    id: row.id,
    at: row.at,
    controlId: row.control_id,
    action: row.action,
    targetKey: row.target_key,
    reason: row.reason,
    actor: row.actor,
  };
}

export function getActiveAttackSummary(windowMinutes = 10): ActiveAttackSummary {
  const cutoff = new Date(Date.now() - windowMinutes * 60_000).toISOString();
  const rows = db
    .query(
      "SELECT id, at, source_ip, vector, control_id, method, target_path, payload_preview, severity, mitigated FROM live_attack_events WHERE mitigated = 0 AND at >= ? ORDER BY at DESC LIMIT 40",
    )
    .all(cutoff) as any[];

  const recent: LiveAttackEvent[] = rows.map((r) => ({
    id: r.id,
    at: r.at,
    sourceIp: r.source_ip,
    vector: r.vector,
    controlId: r.control_id,
    method: r.method,
    targetPath: r.target_path,
    payloadPreview: r.payload_preview,
    severity: r.severity,
    mitigated: Boolean(r.mitigated),
  }));

  const byControl: Record<string, { count: number; vectors: string[]; targets: string[] }> = {};
  for (const e of recent) {
    const entry = byControl[e.controlId] ?? { count: 0, vectors: [], targets: [] };
    entry.count++;
    if (!entry.vectors.includes(e.vector)) entry.vectors.push(e.vector);
    const tgt = extractTargetFromPayload(e.vector, e.payloadPreview);
    if (tgt && !entry.targets.includes(tgt)) entry.targets.push(tgt);
    byControl[e.controlId] = entry;
  }

  const lastEventAt = recent[0]?.at ?? null;
  const streaming = lastEventAt ? (Date.now() - Date.parse(lastEventAt)) < 15_000 : false;

  return {
    streaming,
    lastEventAt,
    totalActive: recent.length,
    byControl,
    recent: recent.slice(0, 20),
    mitigations: listActiveMitigations(),
  };
}

export function applyControlMitigation(controlId: string, actor: string): {
  mitigatedCount: number;
  rulesCreated: GatewayMitigation[];
} {
  const summary = getActiveAttackSummary(60);
  const info = summary.byControl[controlId];
  const rulesCreated: GatewayMitigation[] = [];

  const upsertRule = (action: string, targetKey: string, reason: string) => {
    const id = newId("mit");
    const at = nowIso();
    db.query(`
      INSERT INTO gateway_mitigations(id, at, control_id, action, target_key, reason, actor)
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(control_id, action, target_key) DO UPDATE SET at = excluded.at, reason = excluded.reason, actor = excluded.actor
    `).run(id, at, controlId, action, targetKey, reason, actor);
    const saved = hasMitigation(controlId, action, targetKey);
    if (saved) rulesCreated.push(saved);
  };

  if (controlId === "IT-AC-02") {
    const targets = info?.targets.length ? info.targets : ["00003"];
    const hasBrute = info?.vectors.includes("BRUTE_FORCE") ?? true;
    const hasWeakPw = info?.vectors.includes("WEAK_PASSWORD") ?? false;
    if (hasBrute) {
      for (const userId of targets) {
        upsertRule("lock_account", userId, `Locked brute-forced account userId=${userId} on banking gateway`);
      }
    }
    upsertRule(
      "enforce_password_policy",
      "all",
      hasWeakPw
        ? "Enforced strong 12+ char complexity password policy on /bank/api/auth/register & /password"
        : "Hardened password complexity policy alongside account lockout on banking gateway",
    );
  } else if (controlId === "IT-DP-01") {
    upsertRule("block_injection_waf", "all", "Enabled Bormo WAF SQLi/XSS payload blocking rule on /bank/*");
  } else if (controlId === "IT-AC-01") {
    upsertRule("strict_rbac_lock", "admin_routes", "Enforced strict RBAC deny on unauthorized /api/admin & /api/compliance requests");
  } else if (controlId === "IT-NS-01") {
    upsertRule("rate_limit", "all", "Enabled Bormo DDoS HTTP rate-limiting shield (> 5 req/10s -> HTTP 429) on /bank/*");
  } else if (controlId === "FT-TM-01") {
    const targets = info?.targets.length ? info.targets : ["CLT-55428"];
    for (const cid of targets) {
      upsertRule("freeze_aml_client", cid, `Placed AML structuring hold on clientId=${cid}`);
    }
  } else if (controlId === "FT-TM-02") {
    const targets = info?.targets.length ? info.targets : ["CLT-55428"];
    for (const cid of targets) {
      upsertRule("freeze_aml_client", cid, `Placed disproportionate transfer / velocity hold on clientId=${cid}`);
    }
  }

  const r = db.query("UPDATE live_attack_events SET mitigated = 1 WHERE mitigated = 0 AND control_id = ?").run(controlId);
  return { mitigatedCount: r.changes, rulesCreated };
}

export function clearAllMitigations(): number {
  const r = db.query("DELETE FROM gateway_mitigations").run();
  return r.changes;
}

export function mitigateAttacksForControl(controlId?: string): number {
  if (controlId) {
    return applyControlMitigation(controlId, "prohori").mitigatedCount;
  }
  const r = db.query("UPDATE live_attack_events SET mitigated = 1 WHERE mitigated = 0").run();
  return r.changes;
}

let onAttackHook: (() => void) | null = null;
let lastHookAt = 0;

export function setOnAttackHook(fn: () => void) {
  onAttackHook = fn;
}

function notifyAttackDetected() {
  const now = Date.now();
  if (onAttackHook && now - lastHookAt > 2500) {
    lastHookAt = now;
    onAttackHook();
  }
}

/**
 * Handles requests hitting /bank/* on the brain gateway. First enforces any active
 * Prohori mitigation rules (blocking locked attacker accounts / WAF / RBAC / AML holds),
 * then inspects unblocked traffic for external attacks.
 */
export async function handleBankGateway(req: Request, url: URL): Promise<Response> {
  const subPath = url.pathname.replace(/^\/bank/, "") || "/";
  const method = req.method.toUpperCase();
  const sourceIp = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || "127.0.0.1";
  const bodyText = method !== "GET" && method !== "HEAD" ? await req.text() : "";
  let decodedSearch = url.search;
  try {
    decodedSearch = decodeURIComponent(url.search);
  } catch {}
  const fullInspect = `${subPath}${url.search} ${decodedSearch} ${bodyText}`;
  const wafHardened = hasMitigation("IT-DP-01", "block_injection_waf", "all");
  const jsonHeaders: Record<string, string> = {
    "content-type": "application/json",
    ...(wafHardened
      ? {
          "strict-transport-security": "max-age=31536000; includeSubDomains",
          "content-security-policy": "default-src 'self'",
          "x-content-type-options": "nosniff",
          "x-frame-options": "DENY",
          "referrer-policy": "strict-origin-when-cross-origin",
          "permissions-policy": "geolocation=(), microphone=(), camera=()",
        }
      : {}),
  };

  // ---- Enforce active Prohori mitigations first ----
  const ipNow = Date.now();
  const ipArr = ipFloodTimestamps.get(sourceIp) ?? [];
  ipArr.push(ipNow);
  while (ipArr.length && ipNow - ipArr[0]! > 10_000) ipArr.shift();
  ipFloodTimestamps.set(sourceIp, ipArr);

  if (ipArr.length > 5 && hasMitigation("IT-NS-01", "rate_limit", "all")) {
    return new Response(
      JSON.stringify({
        blocked: true,
        enforcedBy: "prohori-rate-limiter",
        controlId: "IT-NS-01",
        error: `Rate limit exceeded (${ipArr.length} req/10s from ${sourceIp}) — blocked by Prohori DDoS shield`,
      }),
      { status: 429, headers: { ...jsonHeaders, "retry-after": "30" } },
    );
  }

  if (INJECTION_PAT.test(fullInspect) && wafHardened) {
    return new Response(
      JSON.stringify({ blocked: true, enforcedBy: "prohori-waf", controlId: "IT-DP-01", error: "Blocked SQLi/XSS payload by Prohori WAF rule" }),
      { status: 403, headers: jsonHeaders },
    );
  }

  if (/^\/api\/(admin|compliance)\b/i.test(subPath) && hasMitigation("IT-AC-01", "strict_rbac_lock", "admin_routes")) {
    return new Response(
      JSON.stringify({ blocked: true, enforcedBy: "prohori-rbac", controlId: "IT-AC-01", error: "Blocked unauthorized admin access by Prohori RBAC policy" }),
      { status: 403, headers: { "content-type": "application/json" } },
    );
  }

  if (/^\/api\/auth\/login\b/i.test(subPath) && method === "POST") {
    const uid = extractTargetFromPayload("BRUTE_FORCE", bodyText);
    if (uid && hasMitigation("IT-AC-02", "lock_account", uid)) {
      return new Response(
        JSON.stringify({ blocked: true, enforcedBy: "prohori-lockout", controlId: "IT-AC-02", error: `Account ${uid} is locked by Prohori brute-force mitigation` }),
        { status: 423, headers: { "content-type": "application/json" } },
      );
    }
  }

  if (/^\/api\/auth\/(register|password|change-password)\b/i.test(subPath) && method === "POST") {
    const uid = extractJsonField(bodyText, "userId");
    const pw = extractJsonField(bodyText, "newPassword") ?? extractJsonField(bodyText, "password") ?? "";
    const weakReason = isWeakPassword(pw, uid);
    if (weakReason && hasMitigation("IT-AC-02", "enforce_password_policy", "all")) {
      return new Response(
        JSON.stringify({
          blocked: true,
          enforcedBy: "prohori-password-policy",
          controlId: "IT-AC-02",
          error: `Rejected weak password (${weakReason}). Require >= 12 chars with uppercase, lowercase, digit, and symbol.`,
        }),
        { status: 400, headers: jsonHeaders },
      );
    }
  }

  if (/^\/api\/(client\/transactions|transactions\/transfer)\b/i.test(subPath) && method === "POST") {
    const cid = extractTargetFromPayload("AML_STRUCTURING", bodyText);
    if (
      cid &&
      (hasMitigation("FT-TM-01", "freeze_aml_client", cid) || hasMitigation("FT-TM-02", "freeze_aml_client", cid))
    ) {
      return new Response(
        JSON.stringify({
          blocked: true,
          enforcedBy: "prohori-aml-hold",
          controlId: hasMitigation("FT-TM-02", "freeze_aml_client", cid) ? "FT-TM-02" : "FT-TM-01",
          error: `Transactions frozen for ${cid} by Prohori AML / balance-anomaly hold`,
        }),
        { status: 403, headers: jsonHeaders },
      );
    }
  }

  const detected: LiveAttackEvent[] = [];

  // 1. SQL Injection / XSS Payload Detection -> IT-DP-01
  if (INJECTION_PAT.test(fullInspect)) {
    detected.push(recordAttack({
      sourceIp,
      vector: "INJECTION_XSS",
      controlId: "IT-DP-01",
      method,
      targetPath: subPath,
      payloadPreview: fullInspect.trim().slice(0, 140),
      severity: "critical",
    }));
  }

  // 2. Unauthorized Privilege Escalation Probe -> IT-AC-01
  if (/^\/api\/(admin|compliance)\b/i.test(subPath)) {
    const roleHint = (req.headers.get("x-xbank-role") ?? "").toLowerCase();
    const auth = req.headers.get("authorization") ?? "";
    if (!auth.startsWith("Bearer ") || roleHint === "client") {
      detected.push(recordAttack({
        sourceIp,
        vector: "PRIVILEGE_ESCALATION",
        controlId: "IT-AC-01",
        method,
        targetPath: subPath,
        payloadPreview: `Unauthorized ${method} ${subPath} (role=${roleHint || "anonymous"})`,
        severity: "critical",
      }));
    }
  }

  // 3. Brute-Force Login Burst (per userId) -> IT-AC-02
  if (/^\/api\/auth\/login\b/i.test(subPath) && method === "POST") {
    const uid = extractJsonField(bodyText, "userId") ?? "unknown";
    const now = Date.now();
    const arr = loginBurstByUser.get(uid) ?? [];
    arr.push(now);
    while (arr.length && now - arr[0]! > 60_000) arr.shift();
    loginBurstByUser.set(uid, arr);
    if (arr.length >= 2) {
      detected.push(recordAttack({
        sourceIp,
        vector: "BRUTE_FORCE",
        controlId: "IT-AC-02",
        method,
        targetPath: subPath,
        payloadPreview: `${arr.length} rapid login attempts/min for ${uid}: ${bodyText.slice(0, 90)}`,
        severity: "high",
      }));
    }
  }

  // 4. Weak Password Registration / Password Change -> IT-AC-02
  if (/^\/api\/auth\/(register|password|change-password)\b/i.test(subPath) && method === "POST") {
    const uid = extractJsonField(bodyText, "userId");
    const pw = extractJsonField(bodyText, "newPassword") ?? extractJsonField(bodyText, "password") ?? "";
    const weakReason = isWeakPassword(pw, uid);
    if (weakReason) {
      detected.push(recordAttack({
        sourceIp,
        vector: "WEAK_PASSWORD",
        controlId: "IT-AC-02",
        method,
        targetPath: subPath,
        payloadPreview: `Weak password submitted for ${uid ?? "user"} (${weakReason})`,
        severity: "high",
      }));
    }
  }

  // 5. Disproportionate Transfer vs Balance & Rapid AML Structuring -> FT-TM-02 / FT-TM-01
  if (/^\/api\/(client\/transactions|transactions\/transfer)\b/i.test(subPath) && method === "POST") {
    const cid = extractJsonField(bodyText, "clientId") ?? "unknown";
    const amount = extractJsonNumber(bodyText, "amount") ?? 0;
    const balance = extractJsonNumber(bodyText, "balance") ?? extractJsonNumber(bodyText, "currentBalance");
    const ratio = balance && balance > 0 ? amount / balance : 0;
    if (balance !== null && balance >= 0 && amount > 0 && (amount > balance || ratio >= 0.8)) {
      detected.push(recordAttack({
        sourceIp,
        vector: "BALANCE_ANOMALY",
        controlId: "FT-TM-02",
        method,
        targetPath: subPath,
        payloadPreview: `Disproportionate transfer ${amount} vs balance ${balance} (${Math.round(ratio * 100)}%) for clientId=${cid}`,
        severity: "critical",
      }));
    } else {
      const now = Date.now();
      txBurstTimestamps.push(now);
      while (txBurstTimestamps.length && now - txBurstTimestamps[0]! > 60_000) txBurstTimestamps.shift();
      detected.push(recordAttack({
        sourceIp,
        vector: "AML_STRUCTURING",
        controlId: "FT-TM-01",
        method,
        targetPath: subPath,
        payloadPreview: `Burst #${txBurstTimestamps.length}: ${bodyText.slice(0, 120)}`,
        severity: "critical",
      }));
    }
  }

  // 6. DDoS / High-Frequency HTTP Rate Flood (per IP across /bank/*) -> IT-NS-01
  if (ipArr.length >= 15) {
    detected.push(recordAttack({
      sourceIp,
      vector: "DDOS_FLOOD",
      controlId: "IT-NS-01",
      method,
      targetPath: subPath,
      payloadPreview: `HTTP flood from ${sourceIp}: ${ipArr.length} requests in 10s hitting ${subPath}`,
      severity: "critical",
    }));
  }

  if (detected.length > 0) {
    notifyAttackDetected();
    return new Response(
      JSON.stringify({
        blocked: false,
        status: "flagged_by_prohori_sensor",
        detected: detected.map((d) => ({ id: d.id, vector: d.vector, controlId: d.controlId })),
      }),
      {
        status: detected.some((d) => d.vector === "PRIVILEGE_ESCALATION") ? 403 : 400,
        headers: { "content-type": "application/json" },
      },
    );
  }

  return new Response(JSON.stringify({ ok: true, service: "xbank-gateway-sensor", path: subPath }), {
    status: 200,
    headers: jsonHeaders,
  });
}

export interface SocTelemetryResponse {
  windowMinutes: number;
  totals: {
    auditEvents: number;
    attackEvents: number;
    activeAttacks: number;
    mitigatedAttacks: number;
    activeRules: number;
  };
  timeline: {
    startAt: string;
    endAt: string;
    auditCount: number;
    flagged: number;
    mitigated: number;
    total: number;
  }[];
  vectorBreakdown: {
    vector: string;
    controlId: string;
    total: number;
    active: number;
    mitigated: number;
  }[];
  mitigations: GatewayMitigation[];
}

export function getSocTelemetry(rawWindowMinutes = 60): SocTelemetryResponse {
  const windowMinutes = Math.min(1440, Math.max(15, Number(rawWindowMinutes) || 60));
  const nowMs = Date.now();
  const startMs = nowMs - windowMinutes * 60_000;
  const cutoffIso = new Date(startMs).toISOString();

  const attackRows = db
    .query("SELECT at, vector, control_id, mitigated FROM live_attack_events WHERE at >= ? ORDER BY at ASC")
    .all(cutoffIso) as { at: string; vector: string; control_id: string; mitigated: number }[];

  const auditRows = db
    .query("SELECT at, kind FROM audit_log WHERE at >= ? ORDER BY at ASC")
    .all(cutoffIso) as { at: string; kind: string }[];

  const buckets = 12;
  const stepMs = (nowMs - startMs) / buckets;
  const timeline = Array.from({ length: buckets }, (_, i) => ({
    startAt: new Date(startMs + i * stepMs).toISOString(),
    endAt: new Date(startMs + (i + 1) * stepMs).toISOString(),
    auditCount: 0,
    flagged: 0,
    mitigated: 0,
    total: 0,
  }));

  const bucketFor = (iso: string) => {
    const t = Date.parse(iso);
    if (!Number.isFinite(t) || t < startMs) return 0;
    const idx = Math.floor((t - startMs) / stepMs);
    return Math.min(buckets - 1, Math.max(0, idx));
  };

  for (const r of auditRows) {
    const b = timeline[bucketFor(r.at)]!;
    b.auditCount++;
    b.total++;
  }

  let activeAttacks = 0;
  let mitigatedAttacks = 0;
  const byVec = new Map<string, { vector: string; controlId: string; total: number; active: number; mitigated: number }>();

  for (const r of attackRows) {
    const b = timeline[bucketFor(r.at)]!;
    if (r.mitigated) {
      b.mitigated++;
      mitigatedAttacks++;
    } else {
      b.flagged++;
      activeAttacks++;
    }
    b.total++;

    const cur = byVec.get(r.vector) ?? {
      vector: r.vector,
      controlId: r.control_id,
      total: 0,
      active: 0,
      mitigated: 0,
    };
    cur.total++;
    if (r.mitigated) cur.mitigated++;
    else cur.active++;
    byVec.set(r.vector, cur);
  }

  const mitigations = listActiveMitigations();

  return {
    windowMinutes,
    totals: {
      auditEvents: auditRows.length,
      attackEvents: attackRows.length,
      activeAttacks,
      mitigatedAttacks,
      activeRules: mitigations.length,
    },
    timeline,
    vectorBreakdown: [...byVec.values()].sort((a, b) => b.total - a.total),
    mitigations,
  };
}
