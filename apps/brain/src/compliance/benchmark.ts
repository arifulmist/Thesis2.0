// Comparative Benchmark Calculator: Mode A (Traditional/Manual) vs. Mode B (Agentic)
// Measures Precision, Recall, F1-Score, FPR, FNR, Evidence Completeness, Accuracy,
// Latency, Token Usage, Cost, and Risk Score Consistency against ground truth.
import type {
  CollectionMode,
  ComplianceBenchmarkResult,
  ComplianceControl,
  ComplianceEvaluation,
  ComplianceRunSummary,
  ComplianceStatus,
  ControlComparisonRow,
  EvidenceRecord,
  ModeBenchmarkMetrics,
  RiskScoreRecord,
} from "@prohori/shared";
import { getInventory, listFindings, listHostRows } from "../db";
import { ensureComplianceCatalog } from "./catalog";
import {
  latestRunByMode,
  listEvaluationsForRun,
  listEvidenceForRun,
  listRiskScoresForRun,
} from "./store";

const round3 = (n: number) => Math.round(n * 1000) / 1000;
const round2 = (n: number) => Math.round(n * 100) / 100;

function isViolationStatus(s: ComplianceStatus): boolean {
  return s === "Non-Compliant" || s === "Partially Compliant";
}

/**
 * Computes ground-truth expected status per control for the current banking + host snapshot.
 */
export function buildGroundTruthMap(controls: ComplianceControl[]): Map<string, ComplianceStatus> {
  const hosts = listHostRows();
  const inventories = hosts.map((h) => ({ host: h, inv: getInventory(h.id) })).filter((x) => x.inv !== null);
  const findings = listFindings();

  const anyExposedCrit = findings.some((f) => f.status === "exposed" && (f.priority === "critical" || f.inKev));
  const anyExposedNonCrit = findings.some((f) => f.status === "exposed" && f.priority !== "critical" && !f.inKev);
  const vmStatus: ComplianceStatus =
    inventories.length === 0 && findings.length === 0
      ? "Insufficient Evidence"
      : anyExposedCrit ? "Non-Compliant"
        : anyExposedNonCrit ? "Partially Compliant"
          : "Compliant";

  const internalDbExposed = inventories.some(({ inv }) => {
    const closed = new Set(inv!.firewall.closedPorts.map((r) => r.port));
    return inv!.listeningPorts.some((lp) => (lp.address === "0.0.0.0" || lp.address === "::") && [3306, 5432, 6379, 27017].includes(lp.port) && !closed.has(lp.port));
  });
  const nsStatus: ComplianceStatus =
    inventories.length === 0 ? "Insufficient Evidence" : internalDbExposed ? "Non-Compliant" : "Compliant";

  const expected = new Map<string, ComplianceStatus>([
    ["IT-AC-01", "Non-Compliant"],
    ["IT-AC-02", "Non-Compliant"],
    ["IT-VM-01", vmStatus],
    ["IT-NS-01", nsStatus],
    ["IT-LM-01", "Partially Compliant"],
    ["IT-DP-01", "Compliant"],
    ["IT-BC-01", "Compliant"],
    ["FT-CDD-01", "Non-Compliant"],
    ["FT-CDD-02", "Non-Compliant"],
    ["FT-RK-01", "Partially Compliant"],
    ["FT-TM-01", "Non-Compliant"],
    ["FT-TM-02", "Non-Compliant"],
    ["FT-GOV-01", "Non-Compliant"],
  ]);

  for (const c of controls) {
    if (!expected.has(c.id)) expected.set(c.id, "Not Applicable");
  }
  return expected;
}

function scoreMode(
  mode: CollectionMode,
  run: ComplianceRunSummary,
  controls: ComplianceControl[],
  evals: ComplianceEvaluation[],
  evidence: EvidenceRecord[],
  expected: Map<string, ComplianceStatus>,
): ModeBenchmarkMetrics {
  const evalMap = new Map(evals.map((e) => [e.controlId, e]));
  const evControls = new Set(evidence.map((e) => e.controlId));
  const verifiedEv = evidence.filter((e) => e.provenance.verified && /^[a-f0-9]{64}$/.test(e.sha256Hash));

  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;

  for (const c of controls) {
    const exp = expected.get(c.id) ?? "Not Applicable";
    if (exp === "Insufficient Evidence" || exp === "Not Applicable") continue;
    const pred = evalMap.get(c.id)?.status ?? "Insufficient Evidence";
    const expPos = isViolationStatus(exp);
    const predPos = isViolationStatus(pred);
    if (expPos && predPos) tp++;
    else if (!expPos && predPos) fp++;
    else if (!expPos && !predPos) tn++;
    else if (expPos && !predPos) fn++;
  }

  const precision = tp + fp > 0 ? tp / (tp + fp) : 1;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 1;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;
  const fpr = fp + tn > 0 ? fp / (fp + tn) : 0;
  const fnr = fn + tp > 0 ? fn / (fn + tp) : 0;

  const usage = run.tokenUsage ?? { promptTokens: 0, completionTokens: 0, totalTokens: 0 };
  // Reference estimate ($0.25/1M input, $1.25/1M output for Haiku-class, or $0 on free tiers)
  const estimatedCostUsd = Math.round(((usage.promptTokens * 0.25 + usage.completionTokens * 1.25) / 1_000_000) * 100000) / 100000;

  return {
    mode,
    runId: run.runId,
    evidenceCompleteness: round3(evControls.size / Math.max(1, controls.length)),
    evidenceAccuracy: round3(evidence.length > 0 ? verifiedEv.length / evidence.length : 0),
    precision: round3(precision),
    recall: round3(recall),
    f1Score: round3(f1),
    fpr: round3(fpr),
    fnr: round3(fnr),
    latencyMs: run.durationMs ?? 0,
    tokenUsage: usage,
    estimatedCostUsd,
    overallRiskScore: run.overallRiskScore,
  };
}

export function computeBenchmarkComparison(
  tradRun?: ComplianceRunSummary | null,
  agentRun?: ComplianceRunSummary | null,
): ComplianceBenchmarkResult | null {
  const runA = tradRun ?? latestRunByMode("traditional");
  const runB = agentRun ?? latestRunByMode("agentic");
  if (!runA || !runB) return null;

  const controls = ensureComplianceCatalog();
  const evalsA = listEvaluationsForRun(runA.runId);
  const evalsB = listEvaluationsForRun(runB.runId);
  const evsA = listEvidenceForRun(runA.runId);
  const evsB = listEvidenceForRun(runB.runId);
  const evalMapA = new Map(evalsA.map((e) => [e.controlId, e]));

  const expected = buildGroundTruthMap(controls);
  if (runA.bankingSource !== "fineract_synthetic") {
    for (const c of controls) {
      expected.set(c.id, evalMapA.get(c.id)?.status ?? "Insufficient Evidence");
    }
  } else {
    const dpEv = evsA.find((e) => e.controlId === "IT-DP-01")?.payload;
    const dpMissing = Array.isArray(dpEv?.missingSecurityHeaders) ? dpEv.missingSecurityHeaders.length : 0;
    const dpExposed = Array.isArray(dpEv?.exposedServerHeaders) ? dpEv.exposedServerHeaders.length : 0;
    if (dpMissing + dpExposed > 0) expected.set("IT-DP-01", "Partially Compliant");
  }

  const risksA = listRiskScoresForRun(runA.runId);
  const risksB = listRiskScoresForRun(runB.runId);

  const evalMapB = new Map(evalsB.map((e) => [e.controlId, e]));
  const riskMapA = new Map(risksA.map((r) => [r.controlId, r]));
  const riskMapB = new Map(risksB.map((r) => [r.controlId, r]));

  const rows: ControlComparisonRow[] = controls.map((c) => {
    const sA = evalMapA.get(c.id)?.status ?? "Insufficient Evidence";
    const sB = evalMapB.get(c.id)?.status ?? "Insufficient Evidence";
    const rA = riskMapA.get(c.id)?.score ?? 0;
    const rB = riskMapB.get(c.id)?.score ?? 0;
    return {
      controlId: c.id,
      scope: c.scope,
      expectedStatus: expected.get(c.id) ?? "Not Applicable",
      traditionalStatus: sA,
      agenticStatus: sB,
      traditionalRisk: round2(rA),
      agenticRisk: round2(rB),
      riskDelta: round2(Math.abs(rA - rB)),
      statusMatch: sA === sB,
    };
  });

  const meanDelta = rows.reduce((acc, r) => acc + r.riskDelta, 0) / Math.max(1, rows.length);
  const riskScoreConsistency = round3(Math.max(0, 1 - meanDelta / 100));
  const statusAgreementRate = round3(rows.filter((r) => r.statusMatch).length / Math.max(1, rows.length));

  return {
    generatedAt: new Date().toISOString(),
    traditional: scoreMode("traditional", runA, controls, evalsA, evsA, expected),
    agentic: scoreMode("agentic", runB, controls, evalsB, evsB, expected),
    riskScoreConsistency,
    statusAgreementRate,
    rows,
  };
}
