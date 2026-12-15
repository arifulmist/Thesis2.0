import { z } from "zod";

// Shared schemas and types for Continuous Compliance Monitoring, Evidence Repository,
// and Explainable Risk Scoring (Phase 1 Traditional + Phase 2 Agentic).

export const ComplianceFrameworkSchema = z.enum(["ISO27001", "NIST_CSF", "FATF"]);
export type ComplianceFramework = z.infer<typeof ComplianceFrameworkSchema>;

/** General IT controls apply to ALL organizations; FinTech controls are domain-specific (FATF). */
export const ComplianceScopeSchema = z.enum(["general_it", "fintech_domain"]);
export type ComplianceScope = z.infer<typeof ComplianceScopeSchema>;

/** Explicitly distinguishes FATF financial recommendations from IT security standards. */
export const FrameworkTypeSchema = z.enum(["it_security_standard", "financial_recommendation"]);
export type FrameworkType = z.infer<typeof FrameworkTypeSchema>;

export const ComplianceSeveritySchema = z.enum(["critical", "high", "medium", "low"]);
export type ComplianceSeverity = z.infer<typeof ComplianceSeveritySchema>;

export const ComplianceStatusSchema = z.enum([
  "Compliant",
  "Non-Compliant",
  "Partially Compliant",
  "Insufficient Evidence",
  "Not Applicable",
]);
export type ComplianceStatus = z.infer<typeof ComplianceStatusSchema>;

export const CollectionModeSchema = z.enum(["traditional", "agentic"]);
export type CollectionMode = z.infer<typeof CollectionModeSchema>;

export const RiskLevelSchema = z.enum(["Critical", "High", "Medium", "Low"]);
export type RiskLevel = z.infer<typeof RiskLevelSchema>;

export const ComplianceControlSchema = z.object({
  id: z.string(),
  framework: ComplianceFrameworkSchema,
  scope: ComplianceScopeSchema,
  frameworkType: FrameworkTypeSchema,
  reference: z.string(),
  name: z.string(),
  description: z.string(),
  requirement: z.string(),
  evidenceRequirements: z.array(z.string()).min(1),
  evaluationCriteria: z.string(),
  severity: ComplianceSeveritySchema,
  riskCategory: z.string(),
  systemComponent: z.string(),
  businessCriticality: z.number().min(0).max(1),
  defaultRemediation: z.array(z.string()).min(1),
});
export type ComplianceControl = z.infer<typeof ComplianceControlSchema>;

export const EvidenceProvenanceSchema = z.object({
  method: z.string(),
  endpointOrQuery: z.string(),
  latencyMs: z.number().nonnegative(),
  agentStepRef: z.string().optional(),
  verified: z.boolean(),
});
export type EvidenceProvenance = z.infer<typeof EvidenceProvenanceSchema>;

export const EvidenceRecordSchema = z.object({
  id: z.string(),
  runId: z.string(),
  collectionMode: CollectionModeSchema,
  sourceSystem: z.enum(["fineract", "fineract_synthetic", "xbank_live", "prohori-daemon", "osv"]),
  collectedAt: z.string(),
  evidenceType: z.string(),
  entityRef: z.string().nullable(),
  controlId: z.string(),
  payload: z.record(z.string(), z.unknown()),
  sha256Hash: z.string(),
  provenance: EvidenceProvenanceSchema,
  reliabilityScore: z.number().min(0).max(1),
});
export type EvidenceRecord = z.infer<typeof EvidenceRecordSchema>;

export const ComplianceEvaluationSchema = z.object({
  id: z.string(),
  runId: z.string(),
  collectionMode: CollectionModeSchema,
  controlId: z.string(),
  status: ComplianceStatusSchema,
  evidenceIds: z.array(z.string()),
  violationCount: z.number().int().nonnegative(),
  affectedEntities: z.array(z.string()),
  ruleTrace: z.array(z.string()),
  evaluatedAt: z.string(),
});
export type ComplianceEvaluation = z.infer<typeof ComplianceEvaluationSchema>;

export const RiskContributionSchema = z.object({
  factor: z.string(),
  value: z.number(),
  weightOrRole: z.string(),
  impactOnScore: z.string(),
});
export type RiskContribution = z.infer<typeof RiskContributionSchema>;

export const RiskFactorBreakdownSchema = z.object({
  severity: z.number().min(0).max(1),
  likelihood: z.number().min(0).max(1),
  impact: z.number().min(0).max(1),
  businessCriticality: z.number().min(0).max(1),
  controlEffectiveness: z.number().min(0).max(1),
  violationFrequency: z.number().int().nonnegative(),
  evidenceReliability: z.number().min(0).max(1),
  weights: z.object({
    severity: z.number(),
    likelihood: z.number(),
    impact: z.number(),
    businessCriticality: z.number(),
  }),
  multipliers: z.object({
    baseRisk: z.number(),
    effectivenessFactor: z.number(),
    frequencyFactor: z.number(),
    reliabilityFactor: z.number(),
  }),
  contributions: z.array(RiskContributionSchema),
});
export type RiskFactorBreakdown = z.infer<typeof RiskFactorBreakdownSchema>;

export const RiskScoreRecordSchema = z.object({
  id: z.string(),
  runId: z.string(),
  evaluationId: z.string(),
  controlId: z.string(),
  score: z.number().min(0).max(100),
  riskLevel: RiskLevelSchema,
  factors: RiskFactorBreakdownSchema,
  explanation: z.string(),
  remediation: z.array(z.string()),
  calculatedAt: z.string(),
});
export type RiskScoreRecord = z.infer<typeof RiskScoreRecordSchema>;

export interface TokenUsage {
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
}

export interface ComplianceRunSummary {
  runId: string;
  collectionMode: CollectionMode;
  bankingSource: "fineract_live" | "fineract_synthetic" | "xbank_live";
  startedAt: string;
  finishedAt: string;
  durationMs?: number;
  toolCalls?: number;
  tokenUsage?: TokenUsage;
  validationPassRate?: number;
  totals: Record<ComplianceStatus, number>;
  overallRiskScore: number;
  generalItRiskScore: number;
  fintechRiskScore: number;
  evidenceCount: number;
  controlCount: number;
}

export interface ModeBenchmarkMetrics {
  mode: CollectionMode;
  runId: string;
  evidenceCompleteness: number; // collected controls / expected controls (0..1)
  evidenceAccuracy: number;     // verified valid evidence / collected (0..1)
  precision: number;
  recall: number;
  f1Score: number;
  fpr: number;
  fnr: number;
  latencyMs: number;
  tokenUsage: TokenUsage;
  estimatedCostUsd: number;
  overallRiskScore: number;
}

export interface ControlComparisonRow {
  controlId: string;
  scope: ComplianceScope;
  expectedStatus: ComplianceStatus;
  traditionalStatus: ComplianceStatus;
  agenticStatus: ComplianceStatus;
  traditionalRisk: number;
  agenticRisk: number;
  riskDelta: number;
  statusMatch: boolean;
}

export interface ComplianceBenchmarkResult {
  generatedAt: string;
  traditional: ModeBenchmarkMetrics;
  agentic: ModeBenchmarkMetrics;
  riskScoreConsistency: number; // 1 - mean(|R_A - R_B|) / 100
  statusAgreementRate: number;  // fraction of controls with identical Mode A & Mode B status
  rows: ControlComparisonRow[];
}

export interface ComplianceControlResult {
  control: ComplianceControl;
  evaluation: ComplianceEvaluation;
  risk: RiskScoreRecord;
  evidence: EvidenceRecord[];
}

export interface ComplianceOverviewResponse {
  latestRun: ComplianceRunSummary | null;
  latestTraditional?: ComplianceRunSummary | null;
  latestAgentic?: ComplianceRunSummary | null;
  runs: ComplianceRunSummary[];
  controls: ComplianceControl[];
  results: ComplianceControlResult[];
  bankingStats: {
    source: "fineract_live" | "fineract_synthetic" | "xbank_live";
    baseUrl: string;
    totalClients: number;
    totalEmployees: number;
    totalTransactions: number;
    totalAuditEntries: number;
  };
}
