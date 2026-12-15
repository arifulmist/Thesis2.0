// Compliance Run Orchestrator (Mode A: Manual/Traditional + Mode B: Agentic).
import type {
  CollectionMode,
  ComplianceControlResult,
  ComplianceOverviewResponse,
  ComplianceRunSummary,
  ComplianceStatus,
  EvidenceRecord,
  TokenUsage,
} from "@prohori/shared";
import { audit, newId, nowIso } from "../db";
import { ensureComplianceCatalog } from "./catalog";
import { evaluateCompliance } from "./engine";
import {
  getComplianceRun,
  latestRunByMode,
  listComplianceRuns,
  listControls,
  listEvaluationsForRun,
  listEvidenceForRun,
  listRiskScoresForRun,
  saveComplianceRun,
  saveEvaluations,
  saveEvidenceRecords,
  saveRiskScores,
} from "./store";
import { collectTraditionalEvidence } from "../evidence/traditional";
import { collectAgenticEvidence } from "../evidence/agentic";
import { calculateControlRisk } from "../risk/scorer";
import { fetchFineractSnapshot, type FineractSnapshot } from "../connectors/fineract";

const avg = (nums: number[]) =>
  nums.length ? Math.round((nums.reduce((a, b) => a + b, 0) / nums.length) * 100) / 100 : 0;

export async function runComplianceAssessment(
  mode: CollectionMode = "traditional",
  actor = "prohori",
): Promise<ComplianceRunSummary> {
  const controls = ensureComplianceCatalog();
  const runId = newId("crun");
  const startedAt = nowIso();
  const t0 = Date.now();

  let banking: FineractSnapshot;
  let evidence: EvidenceRecord[];
  let durationMs: number;
  let toolCalls = 0;
  let tokenUsage: TokenUsage = { promptTokens: 0, completionTokens: 0, totalTokens: 0 };
  let validationPassRate = 1.0;

  if (mode === "agentic") {
    const out = await collectAgenticEvidence(runId, controls, actor);
    banking = out.banking;
    evidence = out.evidence;
    durationMs = out.durationMs;
    toolCalls = out.toolCalls;
    tokenUsage = out.tokenUsage;
    validationPassRate = out.validationPassRate;
  } else {
    const out = await collectTraditionalEvidence(runId);
    banking = out.banking;
    evidence = out.evidence;
    durationMs = Math.max(1, Date.now() - t0);
    toolCalls = evidence.length;
  }

  saveEvidenceRecords(evidence);

  const evaluations = evaluateCompliance(runId, mode, controls, evidence);
  saveEvaluations(evaluations);

  const evidenceByCtrl = new Map<string, typeof evidence>();
  for (const e of evidence) {
    const arr = evidenceByCtrl.get(e.controlId) ?? [];
    arr.push(e);
    evidenceByCtrl.set(e.controlId, arr);
  }
  const ctrlMap = new Map(controls.map((c) => [c.id, c]));

  const riskScores = evaluations.map((ev) =>
    calculateControlRisk(ctrlMap.get(ev.controlId)!, ev, evidenceByCtrl.get(ev.controlId) ?? []),
  );
  saveRiskScores(riskScores);

  const totals: Record<ComplianceStatus, number> = {
    Compliant: 0,
    "Non-Compliant": 0,
    "Partially Compliant": 0,
    "Insufficient Evidence": 0,
    "Not Applicable": 0,
  };
  for (const ev of evaluations) totals[ev.status]++;

  const generalScores = riskScores
    .filter((r) => ctrlMap.get(r.controlId)?.scope === "general_it")
    .map((r) => r.score);
  const fintechScores = riskScores
    .filter((r) => ctrlMap.get(r.controlId)?.scope === "fintech_domain")
    .map((r) => r.score);

  const summary: ComplianceRunSummary = {
    runId,
    collectionMode: mode,
    bankingSource: banking.source,
    startedAt,
    finishedAt: nowIso(),
    durationMs,
    toolCalls,
    tokenUsage,
    validationPassRate,
    totals,
    overallRiskScore: avg(riskScores.map((r) => r.score)),
    generalItRiskScore: avg(generalScores),
    fintechRiskScore: avg(fintechScores),
    evidenceCount: evidence.length,
    controlCount: controls.length,
  };

  const prev = latestRunByMode(mode);
  const changed = !prev ||
    prev.overallRiskScore !== summary.overallRiskScore ||
    prev.totals["Non-Compliant"] !== summary.totals["Non-Compliant"] ||
    prev.totals["Partially Compliant"] !== summary.totals["Partially Compliant"];

  // Always save manual/agentic user-triggered runs; for background continuous polling, save when state changes
  if (actor !== "continuous-monitor" || changed) {
    saveComplianceRun(summary);
    audit(
      "scan_finished",
      `Compliance run ${runId} (${mode}) finished in ${durationMs}ms: ${totals["Non-Compliant"]} Non-Compliant, ${totals["Partially Compliant"]} Partially Compliant, ${totals.Compliant} Compliant (overall risk ${summary.overallRiskScore}/100)`,
      { actor, data: { runId, mode, durationMs, tokenUsage, overallRiskScore: summary.overallRiskScore } },
    );
  }

  return summary;
}

let complianceTimer: ReturnType<typeof setInterval> | null = null;
let complianceBusy = false;

export function scheduleCompliance(intervalSec = Number(process.env.COMPLIANCE_INTERVAL_SEC ?? 30)) {
  if (complianceTimer) clearInterval(complianceTimer);
  const ms = Math.max(15, intervalSec) * 1000;
  complianceTimer = setInterval(async () => {
    if (complianceBusy) return;
    complianceBusy = true;
    try {
      await runComplianceAssessment("traditional", "continuous-monitor");
    } catch (e) {
      console.error("[compliance] continuous monitor error:", e);
    } finally {
      complianceBusy = false;
    }
  }, ms);
}

export async function getComplianceOverview(runId?: string): Promise<ComplianceOverviewResponse> {
  const controls = listControls().length ? listControls() : ensureComplianceCatalog();
  const runs = listComplianceRuns(20);
  const latestRun = runId ? getComplianceRun(runId) : (latestRunByMode() ?? null);
  const latestTraditional = latestRunByMode("traditional");
  const latestAgentic = latestRunByMode("agentic");
  const banking = await fetchFineractSnapshot();

  let results: ComplianceControlResult[] = [];
  if (latestRun) {
    const evals = listEvaluationsForRun(latestRun.runId);
    const risks = listRiskScoresForRun(latestRun.runId);
    const evs = listEvidenceForRun(latestRun.runId);

    const evalMap = new Map(evals.map((e) => [e.controlId, e]));
    const riskMap = new Map(risks.map((r) => [r.controlId, r]));
    const evMap = new Map<string, typeof evs>();
    for (const e of evs) {
      const arr = evMap.get(e.controlId) ?? [];
      arr.push(e);
      evMap.set(e.controlId, arr);
    }

    results = controls
      .map((control) => {
        const evaluation = evalMap.get(control.id);
        const risk = riskMap.get(control.id);
        if (!evaluation || !risk) return null;
        return { control, evaluation, risk, evidence: evMap.get(control.id) ?? [] };
      })
      .filter((x): x is ComplianceControlResult => x !== null)
      .sort((a, b) => b.risk.score - a.risk.score);
  }

  return {
    latestRun,
    latestTraditional,
    latestAgentic,
    runs,
    controls,
    results,
    bankingStats: {
      source: banking.source,
      baseUrl: banking.baseUrl,
      totalClients: banking.clients.length,
      totalEmployees: banking.employees.length,
      totalTransactions: banking.transactions.length,
      totalAuditEntries: banking.auditCommands.length,
    },
  };
}
