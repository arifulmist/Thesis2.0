// Deterministic Rule-Based Compliance Monitoring Engine (Phase 1 & Phase 2 shared).
// Never relies on an LLM opinion to decide compliance — evaluates normalized EvidenceRecord[]
// against explicit control rules and records a traceable ruleTrace.
import type {
  CollectionMode,
  ComplianceControl,
  ComplianceEvaluation,
  ComplianceStatus,
  EvidenceRecord,
} from "@prohori/shared";
import { newId, nowIso } from "../db";

interface RuleResult {
  status: ComplianceStatus;
  violationCount: number;
  affectedEntities: string[];
  ruleTrace: string[];
}

function num(v: unknown, fallback = 0): number {
  return typeof v === "number" && Number.isFinite(v) ? v : fallback;
}

function evaluateRule(control: ComplianceControl, records: EvidenceRecord[]): RuleResult {
  if (records.length === 0) {
    return {
      status: "Insufficient Evidence",
      violationCount: 0,
      affectedEntities: [],
      ruleTrace: [`No evidence records collected for ${control.id}; cannot verify compliance.`],
    };
  }

  const p = records[0]!.payload;

  switch (control.id) {
    case "IT-AC-01": {
      const unauth = num(p.unauthorizedAdminCount);
      const dormant = num(p.dormantAdminCount);
      const violations = unauth + dormant;
      const entities = [
        ...((p.unauthorizedAdmins as any[] | undefined) ?? []).map((x) => `${x.id} (${x.username}, unauthorized admin)`),
        ...((p.dormantAdmins as any[] | undefined) ?? []).map((x) => `${x.id} (${x.username}, dormant > 90d)`),
      ];
      return {
        status: unauth > 0 ? "Non-Compliant" : dormant > 0 ? "Partially Compliant" : "Compliant",
        violationCount: violations,
        affectedEntities: entities,
        ruleTrace: [
          `Checked ${num(p.totalEmployees)} employees (${num(p.totalSuperAdmins)} super_admin).`,
          `unauthorizedAdminCount = ${unauth} (required: 0).`,
          `dormantAdminCount = ${dormant} (required: 0).`,
        ],
      };
    }

    case "IT-AC-02": {
      const brute = num(p.unlockedBruteForceCount);
      const weakPw = num(p.weakPasswordCount);
      const sshRoot = num(p.sshRootLoginPermitted);
      const violations = brute + weakPw + sshRoot;
      const entities = [
        ...((p.unlockedBruteForceAccounts as any[] | undefined) ?? []).map((x) => `${x.id} (${x.username}, ${x.consecutiveFailedLogins} failed logins)`),
        ...((p.weakPasswordAccounts as any[] | undefined) ?? []).map((x) => `${x.id} (${x.name}, weak password policy)`),
        ...((p.sshIssues as any[] | undefined) ?? []).map((x) => `${x.hostName} (${x.directive}=${x.value})`),
      ];
      return {
        status: violations === 0 ? "Compliant" : "Non-Compliant",
        violationCount: violations,
        affectedEntities: entities,
        ruleTrace: [
          `unlockedBruteForceCount (>5 failed logins without lockout) = ${brute}.`,
          `weakPasswordCount (weak password / missing MFA) = ${weakPw}.`,
          `sshRootLoginPermitted across ${num(p.sshHostsChecked)} hosts = ${sshRoot}.`,
        ],
      };
    }

    case "IT-VM-01": {
      const hostsWithInv = num(p.hostsWithInventory);
      const crit = num(p.exposedCriticalCount);
      const nonCrit = num(p.exposedNonCriticalCount);
      const entities = ((p.exposedCritical as any[] | undefined) ?? []).map(
        (x) => `${x.hostId} (${x.cveId}${x.inKev ? ", KEV" : ""})`,
      );
      if (hostsWithInv === 0 && num(p.totalFindings) === 0) {
        return {
          status: "Insufficient Evidence",
          violationCount: 0,
          affectedEntities: [],
          ruleTrace: ["No online host daemon inventories received yet; cannot verify patch posture."],
        };
      }
      return {
        status: crit > 0 ? "Non-Compliant" : nonCrit > 0 ? "Partially Compliant" : "Compliant",
        violationCount: crit + nonCrit,
        affectedEntities: entities,
        ruleTrace: [
          `Evaluated ${hostsWithInv} hosts with live osquery inventory.`,
          `exposedCriticalCount (Critical/KEV) = ${crit}; exposedNonCriticalCount = ${nonCrit}.`,
        ],
      };
    }

    case "IT-NS-01": {
      const hostsInspected = num(p.hostsInspected);
      const exposed = num(p.exposedInternalPortsCount);
      if (hostsInspected === 0) {
        return {
          status: "Insufficient Evidence",
          violationCount: 0,
          affectedEntities: [],
          ruleTrace: ["No host listening-port snapshots available yet."],
        };
      }
      const entities = ((p.exposedInternalPorts as any[] | undefined) ?? []).map(
        (x) => `${x.hostName}:${x.port} (${x.process} on ${x.address})`,
      );
      return {
        status: exposed === 0 ? "Compliant" : "Non-Compliant",
        violationCount: exposed,
        affectedEntities: entities,
        ruleTrace: [
          `Inspected listening sockets & iptables rules across ${hostsInspected} hosts.`,
          `exposedInternalPortsCount (DB/internal ports on 0.0.0.0) = ${exposed}.`,
        ],
      };
    }

    case "IT-LM-01": {
      const unlogged = num(p.unloggedAdminEvents);
      const missingActor = num(p.missingActorEntries);
      const violations = unlogged + missingActor;
      const entities = ((p.missingActorIds as string[] | undefined) ?? []).map((id) => `${id} (missing actor)`);
      return {
        status: unlogged > 0 ? "Non-Compliant" : missingActor > 0 ? "Partially Compliant" : "Compliant",
        violationCount: violations,
        affectedEntities: entities,
        ruleTrace: [
          `Audited ${num(p.totalCommandsAudited)} administrative commands.`,
          `unloggedAdminEvents = ${unlogged}; missingActorEntries = ${missingActor}.`,
        ],
      };
    }

    case "IT-DP-01": {
      const tls = Boolean(p.tlsEnabled);
      const leaks = num(p.plaintextSecretExposures);
      const missingHeaders = (p.missingSecurityHeaders as string[] | undefined) ?? [];
      const exposedHeaders = (p.exposedServerHeaders as string[] | undefined) ?? [];
      const criticalViolations = (tls ? 0 : 1) + leaks;
      const headerViolations = missingHeaders.length + exposedHeaders.length;
      const totalViolations = criticalViolations + headerViolations;
      const affected = [
        ...(criticalViolations > 0 ? [String(records[0]!.entityRef ?? "api-gateway")] : []),
        ...missingHeaders.map((h) => `missing:${h}`),
        ...exposedHeaders,
      ];
      return {
        status: criticalViolations > 0 ? "Non-Compliant" : headerViolations > 0 ? "Partially Compliant" : "Compliant",
        violationCount: totalViolations,
        affectedEntities: affected,
        ruleTrace: [
          `tlsEnabled = ${tls} (${String(p.tlsMinVersion ?? "unknown")}).`,
          `plaintextSecretExposures = ${leaks}.`,
          `missingSecurityHeaders = ${missingHeaders.length}; exposedServerHeaders = ${exposedHeaders.length}.`,
        ],
      };
    }

    case "IT-BC-01": {
      const age = num(p.lastBackupAgeHours, 999);
      const verified = Boolean(p.lastBackupVerified);
      const ok = age <= 24 && verified;
      return {
        status: ok ? "Compliant" : age <= 48 ? "Partially Compliant" : "Non-Compliant",
        violationCount: ok ? 0 : 1,
        affectedEntities: ok ? [] : ["fineract:db_backup"],
        ruleTrace: [
          `lastBackupAgeHours = ${age}h (RPO threshold <= 24h).`,
          `lastBackupVerified = ${verified}.`,
        ],
      };
    }

    // ---- FINTECH / FATF CONTROLS ----
    case "FT-CDD-01": {
      const count = num(p.unverifiedActiveClientsWithTx);
      const entities = ((p.violatingClients as any[] | undefined) ?? []).map(
        (c) => `${c.id} (${c.accountNo}, kyc=${c.kycStatus})`,
      );
      return {
        status: count === 0 ? "Compliant" : "Non-Compliant",
        violationCount: count,
        affectedEntities: entities,
        ruleTrace: [
          `Checked ${num(p.totalClients)} clients (${num(p.verifiedClients)} verified).`,
          `unverifiedActiveClientsWithTx = ${count} (FATF Rec. 10 requires 0).`,
        ],
      };
    }

    case "FT-CDD-02": {
      const count = num(p.pepWithoutEddApproval);
      const entities = ((p.violatingPepClients as any[] | undefined) ?? []).map(
        (c) => `${c.id} (${c.accountNo}, tier=${c.riskTier})`,
      );
      return {
        status: count === 0 ? "Compliant" : "Non-Compliant",
        violationCount: count,
        affectedEntities: entities,
        ruleTrace: [
          `Checked ${num(p.totalPepClients)} PEP / high-risk clients.`,
          `pepWithoutEddApproval = ${count} (FATF Rec. 12 requires 0).`,
        ],
      };
    }

    case "FT-RK-01": {
      const count = num(p.incompleteTransactionRecords);
      const entities = ((p.incompleteTxIds as string[] | undefined) ?? []).map((id) => `${id} (missing auditRef)`);
      return {
        status: count === 0 ? "Compliant" : count <= 2 ? "Partially Compliant" : "Non-Compliant",
        violationCount: count,
        affectedEntities: entities,
        ruleTrace: [
          `Audited ${num(p.totalTransactions)} ledger transactions.`,
          `incompleteTransactionRecords = ${count} (FATF Rec. 11 requires 0).`,
        ],
      };
    }

    case "FT-TM-01": {
      const large = num(p.unflaggedLargeCount);
      const struct = num(p.unflaggedStructuringCount);
      const violations = large + struct;
      const entities = [
        ...((p.unflaggedLarge as any[] | undefined) ?? []).map((t) => `${t.id} (${t.clientId}, $${t.amount})`),
        ...((p.unflaggedStructuring as any[] | undefined) ?? []).map((s) => `${s.clientId} (structuring $${s.total24h} in 24h across ${s.txIds.length} tx)`),
      ];
      return {
        status: violations === 0 ? "Compliant" : "Non-Compliant",
        violationCount: violations,
        affectedEntities: entities,
        ruleTrace: [
          `Threshold = $${num(p.thresholdAmount, 10000)}.`,
          `unflaggedLargeCount = ${large}; unflaggedStructuringCount (24h rolling) = ${struct}.`,
        ],
      };
    }

    case "FT-TM-02": {
      const count = num(p.unescalatedVelocityAnomalies);
      const balCount = num(p.balanceAnomalyCount);
      const totalViolations = count + balCount;
      const entities = [
        ...((p.unescalatedTx as any[] | undefined) ?? []).map(
          (t) => `${t.id} (dormant ${t.clientId}, $${t.amount})`,
        ),
        ...((p.balanceAnomalies as any[] | undefined) ?? []).map(
          (b) => `${b.id} (${b.clientId}, $${b.amount} / bal $${b.balance} = ${b.ratioPct}%)`,
        ),
      ];
      return {
        status: totalViolations === 0 ? "Compliant" : "Non-Compliant",
        violationCount: totalViolations,
        affectedEntities: entities,
        ruleTrace: [
          `Monitored ${num(p.dormantClientsMonitored)} dormant accounts for high-value reactivation.`,
          `unescalatedVelocityAnomalies = ${count}; balanceAnomalyCount (>=80% of balance or overdraft) = ${balCount}.`,
        ],
      };
    }

    case "FT-GOV-01": {
      const count = num(p.selfApprovedHighValueCommands);
      const entities = ((p.selfApprovedIds as any[] | undefined) ?? []).map(
        (a) => `${a.id} (${a.actionName}, maker=checker=${a.makerId})`,
      );
      return {
        status: count === 0 ? "Compliant" : "Non-Compliant",
        violationCount: count,
        affectedEntities: entities,
        ruleTrace: [
          `Checked ${num(p.highValueCommandsChecked)} high-value commands for maker != checker.`,
          `selfApprovedHighValueCommands = ${count} (FATF Rec. 15/18 requires 0).`,
        ],
      };
    }

    default:
      return {
        status: "Not Applicable",
        violationCount: 0,
        affectedEntities: [],
        ruleTrace: [`No deterministic evaluator registered for ${control.id}.`],
      };
  }
}

export function evaluateCompliance(
  runId: string,
  collectionMode: CollectionMode,
  controls: ComplianceControl[],
  evidence: EvidenceRecord[],
): ComplianceEvaluation[] {
  const byControl = new Map<string, EvidenceRecord[]>();
  for (const ev of evidence) {
    const arr = byControl.get(ev.controlId) ?? [];
    arr.push(ev);
    byControl.set(ev.controlId, arr);
  }

  return controls.map((control) => {
    const records = byControl.get(control.id) ?? [];
    const res = evaluateRule(control, records);
    const atkCount = num(records[0]?.payload?.activeAttackCount);
    const atkVectors = (records[0]?.payload?.activeAttackVectors as string[] | undefined) ?? [];
    if (atkCount > 0) {
      res.status = "Non-Compliant";
      res.violationCount += atkCount;
      res.affectedEntities = [
        `LIVE ATTACK: ${atkVectors.join(", ") || "EXTERNAL_PROBE"} (${atkCount} event${atkCount === 1 ? "" : "s"})`,
        ...res.affectedEntities,
      ];
      res.ruleTrace = [
        ...res.ruleTrace,
        `Active external attack telemetry detected: ${atkCount} unmitigated event(s) [${atkVectors.join(", ")}].`,
      ];
    }
    return {
      id: newId("eval"),
      runId,
      collectionMode,
      controlId: control.id,
      status: res.status,
      evidenceIds: records.map((r) => r.id),
      violationCount: res.violationCount,
      affectedEntities: res.affectedEntities,
      ruleTrace: res.ruleTrace,
      evaluatedAt: nowIso(),
    };
  });
}
