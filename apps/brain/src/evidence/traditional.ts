// Mode A: Traditional (Non-Agentic) Evidence Collector (Phase 1).
// Deterministically queries Apache Fineract + Prohori host daemon telemetry (osquery / OSV findings)
// and produces cryptographically hashed (SHA-256) normalized EvidenceRecord objects.
import type { EvidenceRecord } from "@prohori/shared";
import { getInventory, listFindings, listHostRows, newId, nowIso, sha256 } from "../db";
import { fetchFineractSnapshot, type FineractSnapshot } from "../connectors/fineract";
import { getActiveAttackSummary, hasMitigation } from "../compliance/attacks";

const INTERNAL_DB_PORTS = new Set([3306, 5432, 6379, 27017]);
const STRUCTURING_WINDOW_MS = 24 * 3_600_000;
const thresholdForCurrency = (currency?: string) => (currency === "BDT" ? 200_000 : 10_000);

function makeRecord(params: {
  runId: string;
  controlId: string;
  sourceSystem: EvidenceRecord["sourceSystem"];
  evidenceType: string;
  entityRef: string | null;
  payload: Record<string, unknown>;
  endpointOrQuery: string;
  latencyMs: number;
  reliabilityScore?: number;
}): EvidenceRecord {
  const canonical = JSON.stringify(params.payload);
  return {
    id: newId("ev"),
    runId: params.runId,
    collectionMode: "traditional",
    sourceSystem: params.sourceSystem,
    collectedAt: nowIso(),
    evidenceType: params.evidenceType,
    entityRef: params.entityRef,
    controlId: params.controlId,
    payload: params.payload,
    sha256Hash: sha256(canonical),
    provenance: {
      method: "traditional_script",
      endpointOrQuery: params.endpointOrQuery,
      latencyMs: params.latencyMs,
      verified: true,
    },
    reliabilityScore: params.reliabilityScore ?? 1.0,
  };
}

export interface TraditionalCollectionOutput {
  banking: FineractSnapshot;
  evidence: EvidenceRecord[];
}

export async function collectTraditionalEvidence(runId: string): Promise<TraditionalCollectionOutput> {
  const t0 = Date.now();
  const banking = await fetchFineractSnapshot();
  const bankLatency = Math.max(1, Date.now() - t0);
  const bankSource: EvidenceRecord["sourceSystem"] =
    banking.source === "fineract_live"
      ? "fineract"
      : banking.source === "xbank_live"
        ? "xbank_live"
        : "fineract_synthetic";

  const evidence: EvidenceRecord[] = [];
  const hosts = listHostRows();
  const inventories = hosts.map((h) => ({ host: h, inv: getInventory(h.id) })).filter((x) => x.inv !== null);
  const findings = listFindings();
  const attackSummary = getActiveAttackSummary();
  const atkFor = (ctrlId: string) => ({
    activeAttackCount: attackSummary.byControl[ctrlId]?.count ?? 0,
    activeAttackVectors: attackSummary.byControl[ctrlId]?.vectors ?? [],
  });

  // ---- IT-AC-01: RBAC Role Assignments ----
  const nowMs = Date.now();
  const unauthorizedAdmins = banking.employees.filter((e) => e.role === "super_admin" && !e.authorizedAdmin);
  const dormantAdmins = banking.employees.filter(
    (e) => e.role === "super_admin" && (nowMs - Date.parse(e.lastLoginAt)) > 90 * 86_400_000,
  );
  evidence.push(makeRecord({
    runId,
    controlId: "IT-AC-01",
    sourceSystem: bankSource,
    evidenceType: "rbac_role_assignments",
    entityRef: "fineract:m_appuser_role",
    endpointOrQuery: "GET /fineract-provider/api/v1/users + /roles",
    latencyMs: bankLatency,
    payload: {
      totalEmployees: banking.employees.length,
      totalSuperAdmins: banking.employees.filter((e) => e.role === "super_admin").length,
      unauthorizedAdminCount: unauthorizedAdmins.length,
      unauthorizedAdmins: unauthorizedAdmins.map((e) => ({ id: e.id, username: e.username, role: e.role })),
      dormantAdminCount: dormantAdmins.length,
      dormantAdmins: dormantAdmins.map((e) => ({ id: e.id, username: e.username, lastLoginAt: e.lastLoginAt })),
      ...atkFor("IT-AC-01"),
    },
  }));

  // ---- IT-AC-02: Auth Failures, Weak Password Policy & Host SSH Config ----
  const unlockedBruteForce = banking.employees.filter((e) => e.consecutiveFailedLogins > 5 && !e.locked);
  const weakPasswordAccounts = [
    ...banking.employees.filter((e) => e.weakPassword).map((e) => ({ id: e.id, name: e.username, kind: "employee" })),
    ...banking.clients.filter((c) => c.weakPassword).map((c) => ({ id: c.id, name: c.displayName, kind: "client" })),
  ];
  const sshIssues: { hostId: string; hostName: string; directive: string; value: string }[] = [];
  for (const { host, inv } of inventories) {
    const rootLogin = inv!.config["/etc/ssh/sshd_config:PermitRootLogin"];
    if (rootLogin && rootLogin.toLowerCase() === "yes") {
      sshIssues.push({ hostId: host.id, hostName: host.name, directive: "PermitRootLogin", value: rootLogin });
    }
  }
  evidence.push(makeRecord({
    runId,
    controlId: "IT-AC-02",
    sourceSystem: bankSource,
    evidenceType: "auth_failure_logs",
    entityRef: "fineract:auth_events",
    endpointOrQuery: "GET /fineract-provider/api/v1/users (lockout & password policy audit) + osquery sshd_config",
    latencyMs: bankLatency,
    payload: {
      unlockedBruteForceCount: unlockedBruteForce.length,
      unlockedBruteForceAccounts: unlockedBruteForce.map((e) => ({
        id: e.id,
        username: e.username,
        consecutiveFailedLogins: e.consecutiveFailedLogins,
      })),
      weakPasswordCount: weakPasswordAccounts.length,
      weakPasswordAccounts,
      sshHostsChecked: inventories.length,
      sshRootLoginPermitted: sshIssues.length,
      sshIssues,
      ...atkFor("IT-AC-02"),
    },
  }));

  // ---- IT-VM-01: Vulnerability & Patch Management (reusing Prohori OSV/KEV findings) ----
  const exposedCritical = findings.filter(
    (f) => f.status === "exposed" && (f.priority === "critical" || f.inKev),
  );
  const exposedNonCritical = findings.filter(
    (f) => f.status === "exposed" && f.priority !== "critical" && !f.inKev,
  );
  evidence.push(makeRecord({
    runId,
    controlId: "IT-VM-01",
    sourceSystem: "osv",
    evidenceType: "host_vulnerability_findings",
    entityRef: "prohori:findings",
    endpointOrQuery: "SQLite findings + osquery deb_packages + OSV/KEV",
    latencyMs: 2,
    reliabilityScore: inventories.length > 0 ? 1.0 : 0.75,
    payload: {
      monitoredHosts: hosts.length,
      hostsWithInventory: inventories.length,
      totalFindings: findings.length,
      exposedCriticalCount: exposedCritical.length,
      exposedNonCriticalCount: exposedNonCritical.length,
      exposedCritical: exposedCritical.map((f) => ({
        hostId: f.hostId,
        cveId: f.cveId,
        priority: f.priority,
        inKev: f.inKev,
        pkg: f.package?.name ?? null,
      })),
    },
  }));

  // ---- IT-NS-01: Network Segmentation & Port Exposure ----
  const exposedInternalPorts: { hostId: string; hostName: string; port: number; address: string; process: string }[] = [];
  for (const { host, inv } of inventories) {
    const closedPorts = new Set(inv!.firewall.closedPorts.map((r) => r.port));
    for (const lp of inv!.listeningPorts) {
      const publicBind = lp.address === "0.0.0.0" || lp.address === "::";
      if (publicBind && INTERNAL_DB_PORTS.has(lp.port) && !closedPorts.has(lp.port)) {
        exposedInternalPorts.push({
          hostId: host.id,
          hostName: host.name,
          port: lp.port,
          address: lp.address,
          process: lp.process,
        });
      }
    }
  }
  evidence.push(makeRecord({
    runId,
    controlId: "IT-NS-01",
    sourceSystem: "prohori-daemon",
    evidenceType: "host_listening_ports",
    entityRef: "prohori:osquery_listening_ports",
    endpointOrQuery: "osquery listening_ports + firewall_rules",
    latencyMs: 2,
    reliabilityScore: inventories.length > 0 ? 1.0 : 0.7,
    payload: {
      hostsInspected: inventories.length,
      exposedInternalPortsCount: exposedInternalPorts.length,
      exposedInternalPorts,
      ...atkFor("IT-NS-01"),
    },
  }));

  // ---- IT-LM-01: Audit Logging Completeness ----
  const unlogged = banking.auditCommands.filter((a) => !a.logged);
  const missingActor = banking.auditCommands.filter((a) => !a.makerId);
  evidence.push(makeRecord({
    runId,
    controlId: "IT-LM-01",
    sourceSystem: bankSource,
    evidenceType: "audit_log_completeness",
    entityRef: "fineract:m_portfolio_command_source",
    endpointOrQuery: "GET /fineract-provider/api/v1/audits",
    latencyMs: bankLatency,
    payload: {
      totalCommandsAudited: banking.auditCommands.length,
      unloggedAdminEvents: unlogged.length,
      missingActorEntries: missingActor.length,
      missingActorIds: missingActor.map((a) => a.id),
    },
  }));

  // ---- IT-DP-01: Data Protection, TLS & HTTP Security Policy Headers ----
  evidence.push(makeRecord({
    runId,
    controlId: "IT-DP-01",
    sourceSystem: banking.securityPosture.xbankAudit ? "xbank_live" : bankSource,
    evidenceType: "encryption_posture",
    entityRef: banking.securityPosture.xbankAudit?.frontendUrl ?? banking.baseUrl,
    endpointOrQuery: banking.securityPosture.xbankAudit
      ? `Live HTTP/TLS & Security Header Audit (${banking.securityPosture.xbankAudit.frontendUrl})`
      : "TLS endpoint & secret config verification",
    latencyMs: 3,
    payload: {
      tlsEnabled: banking.securityPosture.tlsEnabled,
      tlsMinVersion: banking.securityPosture.tlsMinVersion,
      plaintextSecretExposures: banking.securityPosture.plaintextSecretExposures,
      missingSecurityHeaders: hasMitigation("IT-DP-01", "block_injection_waf", "all")
        ? []
        : (banking.securityPosture.missingSecurityHeaders ?? []),
      exposedServerHeaders: hasMitigation("IT-DP-01", "block_injection_waf", "all")
        ? []
        : (banking.securityPosture.exposedServerHeaders ?? []),
      gatewayWafProtected: hasMitigation("IT-DP-01", "block_injection_waf", "all"),
      authBoundaryEnforced: banking.securityPosture.xbankAudit?.authBoundaryEnforced ?? true,
      ...atkFor("IT-DP-01"),
    },
  }));

  // ---- IT-BC-01: Backup Recency & Verification ----
  evidence.push(makeRecord({
    runId,
    controlId: "IT-BC-01",
    sourceSystem: bankSource,
    evidenceType: "backup_status",
    entityRef: "fineract:db_backup",
    endpointOrQuery: "Backup catalog & checksum verification",
    latencyMs: 2,
    payload: {
      lastBackupAt: banking.securityPosture.lastBackupAt,
      lastBackupAgeHours: banking.securityPosture.lastBackupAgeHours,
      lastBackupVerified: banking.securityPosture.lastBackupVerified,
    },
  }));

  // =========================================================================
  // DIMENSION 2: FINTECH / BANKING DOMAIN EVIDENCE (FATF RECOMMENDATIONS)
  // =========================================================================

  // ---- FT-CDD-01: KYC Verification Before Transactional Activity ----
  const txClientIds = new Set(banking.transactions.map((t) => t.clientId));
  const unverifiedWithTx = banking.clients.filter(
    (c) => c.active && c.kycStatus !== "verified" && txClientIds.has(c.id),
  );
  evidence.push(makeRecord({
    runId,
    controlId: "FT-CDD-01",
    sourceSystem: bankSource,
    evidenceType: "kyc_verification_records",
    entityRef: "fineract:m_client+m_client_identifier",
    endpointOrQuery: "GET /fineract-provider/api/v1/clients + identifiers",
    latencyMs: bankLatency,
    payload: {
      totalClients: banking.clients.length,
      verifiedClients: banking.clients.filter((c) => c.kycStatus === "verified").length,
      unverifiedActiveClientsWithTx: unverifiedWithTx.length,
      violatingClients: unverifiedWithTx.map((c) => ({
        id: c.id,
        accountNo: c.accountNo,
        kycStatus: c.kycStatus,
      })),
    },
  }));

  // ---- FT-CDD-02: PEP & High-Risk Enhanced Due Diligence ----
  const pepWithoutEdd = banking.clients.filter(
    (c) => c.isPep && !c.eddApproved && txClientIds.has(c.id),
  );
  evidence.push(makeRecord({
    runId,
    controlId: "FT-CDD-02",
    sourceSystem: bankSource,
    evidenceType: "pep_edd_records",
    entityRef: "fineract:pep_registry",
    endpointOrQuery: "GET /fineract-provider/api/v1/clients (PEP/EDD filter)",
    latencyMs: bankLatency,
    payload: {
      totalPepClients: banking.clients.filter((c) => c.isPep).length,
      pepWithoutEddApproval: pepWithoutEdd.length,
      violatingPepClients: pepWithoutEdd.map((c) => ({
        id: c.id,
        accountNo: c.accountNo,
        riskTier: c.riskTier,
      })),
    },
  }));

  // ---- FT-RK-01: Transaction Record Keeping Completeness ----
  const incompleteTx = banking.transactions.filter(
    (t) => !t.clientId || !t.timestamp || !(t.amount > 0) || !t.auditRef,
  );
  evidence.push(makeRecord({
    runId,
    controlId: "FT-RK-01",
    sourceSystem: bankSource,
    evidenceType: "record_keeping_integrity",
    entityRef: "fineract:m_savings_account_transaction",
    endpointOrQuery: "GET /fineract-provider/api/v1/savingsaccounts/transactions",
    latencyMs: bankLatency,
    payload: {
      totalTransactions: banking.transactions.length,
      incompleteTransactionRecords: incompleteTx.length,
      incompleteTxIds: incompleteTx.map((t) => t.id),
    },
  }));

  // ---- FT-TM-01: Large Transaction & 24h Structuring (Smurfing) ----
  const primaryCurrency = banking.transactions[0]?.currency ?? "USD";
  const singleThreshold = thresholdForCurrency(primaryCurrency);
  const subThresholdFloor = primaryCurrency === "BDT" ? 50_000 : 3_000;
  const unflaggedLarge = banking.transactions.filter(
    (t) => t.amount >= singleThreshold && !t.amlAlertGenerated,
  );
  // Group sub-threshold deposits/transfers per client within 24h windows
  const byClient = new Map<string, typeof banking.transactions>();
  for (const tx of banking.transactions) {
    if (tx.amount < singleThreshold && tx.amount >= subThresholdFloor) {
      const arr = byClient.get(tx.clientId) ?? [];
      arr.push(tx);
      byClient.set(tx.clientId, arr);
    }
  }
  const unflaggedStructuring: { clientId: string; txIds: string[]; total24h: number }[] = [];
  for (const [clientId, list] of byClient.entries()) {
    const sorted = [...list].sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));
    for (let i = 0; i < sorted.length; i++) {
      const startMs = Date.parse(sorted[i]!.timestamp);
      const windowTx = sorted.filter((x) => {
        const ms = Date.parse(x.timestamp);
        return ms >= startMs && ms <= startMs + STRUCTURING_WINDOW_MS;
      });
      const sum = windowTx.reduce((acc, x) => acc + x.amount, 0);
      if (windowTx.length >= 2 && sum >= singleThreshold && windowTx.some((x) => !x.amlAlertGenerated)) {
        unflaggedStructuring.push({
          clientId,
          txIds: windowTx.map((x) => x.id),
          total24h: Math.round(sum * 100) / 100,
        });
        break;
      }
    }
  }
  evidence.push(makeRecord({
    runId,
    controlId: "FT-TM-01",
    sourceSystem: bankSource,
    evidenceType: "transaction_monitoring_structuring",
    entityRef: banking.source === "xbank_live" ? "xbank:aml_threshold_monitor" : "fineract:aml_threshold_monitor",
    endpointOrQuery: `Rolling 24h cumulative threshold (${singleThreshold} ${primaryCurrency}) & structuring scan`,
    latencyMs: bankLatency,
    payload: {
      currency: primaryCurrency,
      thresholdAmount: singleThreshold,
      unflaggedLargeCount: unflaggedLarge.length,
      unflaggedLarge: unflaggedLarge.map((t) => ({ id: t.id, clientId: t.clientId, amount: t.amount })),
      unflaggedStructuringCount: unflaggedStructuring.length,
      unflaggedStructuring,
      ...atkFor("FT-TM-01"),
    },
  }));

  // ---- FT-TM-02: Dormant Account, Disproportionate Balance & Velocity Escalation ----
  const dormantClientIds = new Set(banking.clients.filter((c) => c.dormant).map((c) => c.id));
  const clientById = new Map(banking.clients.map((c) => [c.id, c]));
  const unescalatedAnomalies = banking.transactions.filter(
    (t) => dormantClientIds.has(t.clientId) && t.amount >= 5000 && !t.strEscalated,
  );
  const balanceAnomalies = banking.transactions
    .filter((t) => {
      if (t.strEscalated) return false;
      const cl = clientById.get(t.clientId);
      if (!cl || !(cl.balance > 0)) return false;
      return t.amount > cl.balance || (t.amount / cl.balance >= 0.8 && t.amount >= 1000);
    })
    .map((t) => {
      const cl = clientById.get(t.clientId)!;
      return {
        id: t.id,
        clientId: t.clientId,
        amount: t.amount,
        balance: cl.balance,
        ratioPct: Math.round((t.amount / cl.balance) * 100),
      };
    });
  evidence.push(makeRecord({
    runId,
    controlId: "FT-TM-02",
    sourceSystem: bankSource,
    evidenceType: "transaction_velocity_anomalies",
    entityRef: "fineract:aml_str_queue",
    endpointOrQuery: "Dormant account, balance-ratio & STR SLA audit",
    latencyMs: bankLatency,
    payload: {
      dormantClientsMonitored: dormantClientIds.size,
      unescalatedVelocityAnomalies: unescalatedAnomalies.length,
      unescalatedTx: unescalatedAnomalies.map((t) => ({
        id: t.id,
        clientId: t.clientId,
        amount: t.amount,
        timestamp: t.timestamp,
      })),
      balanceAnomalyCount: balanceAnomalies.length,
      balanceAnomalies,
      ...atkFor("FT-TM-02"),
    },
  }));

  // ---- FT-GOV-01: Maker-Checker Separation of Duties ----
  const selfApproved = banking.auditCommands.filter(
    (a) => a.highValue && a.makerId && a.checkerId && a.makerId === a.checkerId,
  );
  evidence.push(makeRecord({
    runId,
    controlId: "FT-GOV-01",
    sourceSystem: bankSource,
    evidenceType: "maker_checker_audit",
    entityRef: "fineract:m_portfolio_command_source",
    endpointOrQuery: "GET /fineract-provider/api/v1/audits (makerId === checkerId check)",
    latencyMs: bankLatency,
    payload: {
      highValueCommandsChecked: banking.auditCommands.filter((a) => a.highValue).length,
      selfApprovedHighValueCommands: selfApproved.length,
      selfApprovedIds: selfApproved.map((a) => ({
        id: a.id,
        actionName: a.actionName,
        makerId: a.makerId,
        checkerId: a.checkerId,
      })),
    },
  }));

  return { banking, evidence };
}
