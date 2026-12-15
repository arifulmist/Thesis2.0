// Explainable Mathematical Risk Scoring Engine (Phase 1).
//
// Formula (NIST SP 800-30 & AHP-aligned, bounded [0, 100]):
//   R_c = 100 * BaseRisk * EffectivenessFactor * FrequencyFactor * ReliabilityFactor
// where:
//   BaseRisk            = w_S*S + w_L*L + w_I*I + w_B*B   (w_S=0.35, w_L=0.25, w_I=0.25, w_B=0.15; sum = 1.0)
//   EffectivenessFactor = 1 - alpha * E                   (alpha = 0.90; E = 1.0 Compliant, 0.5 Partial, 0.0 Non-Compliant, 0.25 Insufficient)
//   FrequencyFactor     = 1 + beta * min(1, ln(1 + F) / ln(1 + F_max))  (beta = 0.25, F_max = 10)
//   ReliabilityFactor   = gamma + (1 - gamma) * (1 - Q)   (gamma = 0.85; lower evidence reliability conservatively elevates risk)
//
// Final score is clamped to [0, 100] and every contributing factor is persisted for full explainability.
import type {
  ComplianceControl,
  ComplianceEvaluation,
  ComplianceSeverity,
  EvidenceRecord,
  RiskFactorBreakdown,
  RiskLevel,
  RiskScoreRecord,
} from "@prohori/shared";
import { newId, nowIso } from "../db";

export const RISK_WEIGHTS = {
  severity: 0.35,
  likelihood: 0.25,
  impact: 0.25,
  businessCriticality: 0.15,
} as const;

const ALPHA_EFFECTIVENESS = 0.90;
const BETA_FREQUENCY = 0.25;
const F_MAX = 10;
const GAMMA_RELIABILITY = 0.85;

const SEVERITY_MAP: Record<ComplianceSeverity, number> = {
  critical: 1.0,
  high: 0.75,
  medium: 0.50,
  low: 0.25,
};

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

export function classifyRiskLevel(score: number): RiskLevel {
  if (score >= 75) return "Critical";
  if (score >= 50) return "High";
  if (score >= 25) return "Medium";
  return "Low";
}

export function calculateControlRisk(
  control: ComplianceControl,
  evaluation: ComplianceEvaluation,
  evidence: EvidenceRecord[],
): RiskScoreRecord {
  const S = SEVERITY_MAP[control.severity];
  const B = control.businessCriticality;

  // Control effectiveness E derived deterministically from compliance status
  const E =
    evaluation.status === "Compliant" || evaluation.status === "Not Applicable" ? 1.0
      : evaluation.status === "Partially Compliant" ? 0.50
        : evaluation.status === "Insufficient Evidence" ? 0.25
          : 0.0;

  // Likelihood L: higher when active violations exist or when FinTech regulatory breach is observable
  const L =
    evaluation.status === "Compliant" || evaluation.status === "Not Applicable" ? 0.15
      : evaluation.status === "Insufficient Evidence" ? 0.55
        : evaluation.violationCount >= 3 ? 0.95
          : evaluation.violationCount >= 1 ? 0.80
            : 0.50;

  // Impact I: regulatory/financial impact (FATF breaches carry statutory penalties + operational impact)
  const I =
    control.scope === "fintech_domain"
      ? Math.min(1.0, S * 0.85 + 0.15)
      : Math.min(1.0, S * 0.80 + 0.10);

  // Violation frequency F
  const F = evaluation.violationCount;

  // Evidence reliability Q: mean reliability across collected evidence (0 if none)
  const Q = evidence.length > 0
    ? round2(evidence.reduce((acc, e) => acc + e.reliabilityScore, 0) / evidence.length)
    : 0.0;

  const baseRisk =
    RISK_WEIGHTS.severity * S +
    RISK_WEIGHTS.likelihood * L +
    RISK_WEIGHTS.impact * I +
    RISK_WEIGHTS.businessCriticality * B;

  const effectivenessFactor = 1 - ALPHA_EFFECTIVENESS * E;
  const freqNorm = Math.min(1, Math.log(1 + F) / Math.log(1 + F_MAX));
  const frequencyFactor = 1 + BETA_FREQUENCY * freqNorm;
  // When Q = 1.0 (fully verified hashed evidence), factor = 1.0; when Q < 1.0, uncertainty slightly elevates risk
  const reliabilityFactor = 1 + (1 - GAMMA_RELIABILITY) * (1 - Q);

  const rawScore = evaluation.status === "Not Applicable"
    ? 0
    : 100 * baseRisk * effectivenessFactor * frequencyFactor * reliabilityFactor;
  const score = round2(Math.max(0, Math.min(100, rawScore)));
  const riskLevel = classifyRiskLevel(score);

  const factors: RiskFactorBreakdown = {
    severity: round2(S),
    likelihood: round2(L),
    impact: round2(I),
    businessCriticality: round2(B),
    controlEffectiveness: round2(E),
    violationFrequency: F,
    evidenceReliability: round2(Q),
    weights: { ...RISK_WEIGHTS },
    multipliers: {
      baseRisk: round2(baseRisk),
      effectivenessFactor: round2(effectivenessFactor),
      frequencyFactor: round2(frequencyFactor),
      reliabilityFactor: round2(reliabilityFactor),
    },
    contributions: [
      {
        factor: "Severity (S)",
        value: round2(S),
        weightOrRole: `weight ${RISK_WEIGHTS.severity}`,
        impactOnScore: `+${round2(RISK_WEIGHTS.severity * S * 100)} base pts (${control.severity})`,
      },
      {
        factor: "Likelihood (L)",
        value: round2(L),
        weightOrRole: `weight ${RISK_WEIGHTS.likelihood}`,
        impactOnScore: `+${round2(RISK_WEIGHTS.likelihood * L * 100)} base pts`,
      },
      {
        factor: "Impact (I)",
        value: round2(I),
        weightOrRole: `weight ${RISK_WEIGHTS.impact}`,
        impactOnScore: `+${round2(RISK_WEIGHTS.impact * I * 100)} base pts (${control.scope === "fintech_domain" ? "FATF regulatory" : "IT operational"})`,
      },
      {
        factor: "Business Criticality (B)",
        value: round2(B),
        weightOrRole: `weight ${RISK_WEIGHTS.businessCriticality}`,
        impactOnScore: `+${round2(RISK_WEIGHTS.businessCriticality * B * 100)} base pts`,
      },
      {
        factor: "Control Effectiveness (E)",
        value: round2(E),
        weightOrRole: `multiplier (1 - 0.90*E)`,
        impactOnScore: `×${round2(effectivenessFactor)} (${evaluation.status})`,
      },
      {
        factor: "Violation Frequency (F)",
        value: F,
        weightOrRole: `log-scaled multiplier`,
        impactOnScore: `×${round2(frequencyFactor)} (${F} violation${F === 1 ? "" : "s"})`,
      },
      {
        factor: "Evidence Reliability (Q)",
        value: round2(Q),
        weightOrRole: `uncertainty multiplier`,
        impactOnScore: `×${round2(reliabilityFactor)} (${evidence.length} hashed record${evidence.length === 1 ? "" : "s"})`,
      },
    ],
  };

  const explanation =
    evaluation.status === "Compliant"
      ? `${control.id} (${control.name}) is Compliant with verified evidence (Q=${round2(Q)}). Residual risk is ${score}/100 (${riskLevel}) due to baseline inherent exposure mitigated by effective controls (×${round2(effectivenessFactor)}).`
      : evaluation.status === "Insufficient Evidence"
        ? `${control.id} (${control.name}) has Insufficient Evidence (Q=${round2(Q)}). Conservative risk score is ${score}/100 (${riskLevel}) until verifiable telemetry is collected.`
        : `${control.id} (${control.name}) is ${evaluation.status} with ${F} detected violation${F === 1 ? "" : "s"} (${evaluation.affectedEntities.slice(0, 3).join("; ")}${evaluation.affectedEntities.length > 3 ? "…" : ""}). Base inherent risk ${round2(baseRisk * 100)} × effectiveness ${round2(effectivenessFactor)} × frequency ${round2(frequencyFactor)} × reliability ${round2(reliabilityFactor)} yields ${score}/100 (${riskLevel}).`;

  return {
    id: newId("risk"),
    runId: evaluation.runId,
    evaluationId: evaluation.id,
    controlId: control.id,
    score,
    riskLevel,
    factors,
    explanation,
    remediation: evaluation.status === "Compliant" ? ["Maintain continuous monitoring and scheduled audits."] : control.defaultRemediation,
    calculatedAt: nowIso(),
  };
}
