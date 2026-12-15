// Comparative Evaluation Script: Mode A (Traditional/Manual) vs. Mode B (Agentic)
// Usage: bun --env-file=.env scripts/benchmark.ts
import { ensureComplianceCatalog } from "../apps/brain/src/compliance/catalog";
import { computeBenchmarkComparison } from "../apps/brain/src/compliance/benchmark";
import { runComplianceAssessment } from "../apps/brain/src/compliance/runner";

ensureComplianceCatalog();

console.log("Running Mode A (Traditional / Manual Evidence Collection)...");
const runA = await runComplianceAssessment("traditional", "benchmark");
console.log(`Mode A finished: runId=${runA.runId}, duration=${runA.durationMs}ms, overallRisk=${runA.overallRiskScore}`);

console.log("\nRunning Mode B (Agentic Evidence Collection)...");
const runB = await runComplianceAssessment("agentic", "benchmark");
console.log(`Mode B finished: runId=${runB.runId}, duration=${runB.durationMs}ms, tokens=${runB.tokenUsage?.totalTokens ?? 0}, overallRisk=${runB.overallRiskScore}`);

const result = computeBenchmarkComparison(runA, runB);
if (!result) throw new Error("Failed to compute benchmark comparison");

console.log("\n=== COMPARATIVE EVALUATION RESULTS (MODE A vs MODE B) ===");
console.table([
  {
    Mode: "Mode A (Traditional)",
    Completeness: result.traditional.evidenceCompleteness,
    Accuracy: result.traditional.evidenceAccuracy,
    Precision: result.traditional.precision,
    Recall: result.traditional.recall,
    F1: result.traditional.f1Score,
    FPR: result.traditional.fpr,
    FNR: result.traditional.fnr,
    LatencyMs: result.traditional.latencyMs,
    Tokens: result.traditional.tokenUsage.totalTokens,
    RiskScore: result.traditional.overallRiskScore,
  },
  {
    Mode: "Mode B (Agentic)",
    Completeness: result.agentic.evidenceCompleteness,
    Accuracy: result.agentic.evidenceAccuracy,
    Precision: result.agentic.precision,
    Recall: result.agentic.recall,
    F1: result.agentic.f1Score,
    FPR: result.agentic.fpr,
    FNR: result.agentic.fnr,
    LatencyMs: result.agentic.latencyMs,
    Tokens: result.agentic.tokenUsage.totalTokens,
    RiskScore: result.agentic.overallRiskScore,
  },
]);

console.log(`Status Agreement Rate: ${(result.statusAgreementRate * 100).toFixed(1)}%`);
console.log(`Risk Score Consistency: ${(result.riskScoreConsistency * 100).toFixed(1)}%`);
console.log("\nPer-Control Comparison:");
console.table(result.rows);
