// Evidence Validation & Normalization Layer (Phase 2).
// Prevents fabricated LLM evidence and indirect prompt injection by requiring every
// agentic evidence mapping to cite an observed read-only tool execution (T1, T2, ...)
// and pulling the normalized payload strictly from verified raw tool outputs.
import type { ComplianceControl, EvidenceRecord } from "@prohori/shared";
import { newId, nowIso, sha256 } from "../db";

export interface ObservedToolCall {
  stepRef: string;
  toolName: string;
  endpointOrQuery: string;
  sourceSystem: EvidenceRecord["sourceSystem"];
  latencyMs: number;
  collectedAt: string;
  /** Keyed by evidenceType (e.g. "kyc_verification_records" -> normalized payload). */
  artifacts: Record<string, Record<string, unknown>>;
}

export interface AgentEvidenceClaim {
  controlId: string;
  evidenceType: string;
  stepRef: string;
  entityRef?: string | null;
}

export interface ValidationOutcome {
  accepted: boolean;
  record: EvidenceRecord | null;
  reason: string;
}

const INJECTION_RE = /(ignore\s+previous\s+instructions|system\s+prompt|you\s+are\s+now|approve_action|<script)/i;

function sanitizeStrings(value: unknown): unknown {
  if (typeof value === "string") {
    return INJECTION_RE.test(value) ? value.replace(INJECTION_RE, "[REDACTED_INJECTION]") : value;
  }
  if (Array.isArray(value)) return value.map(sanitizeStrings);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, sanitizeStrings(v)]));
  }
  return value;
}

export function validateAndNormalizeAgentEvidence(
  runId: string,
  control: ComplianceControl | undefined,
  claim: AgentEvidenceClaim,
  observations: Map<string, ObservedToolCall>,
): ValidationOutcome {
  if (!control) {
    return { accepted: false, record: null, reason: `Unknown controlId "${claim.controlId}".` };
  }
  if (!control.evidenceRequirements.includes(claim.evidenceType)) {
    return {
      accepted: false,
      record: null,
      reason: `evidenceType "${claim.evidenceType}" is not valid for ${control.id} (expected: ${control.evidenceRequirements.join(", ")}).`,
    };
  }

  const obs = observations.get(claim.stepRef);
  if (!obs) {
    return {
      accepted: false,
      record: null,
      reason: `Unverified stepRef "${claim.stepRef}": no matching read-only tool execution observed.`,
    };
  }

  const rawArtifact = obs.artifacts[claim.evidenceType];
  if (!rawArtifact) {
    return {
      accepted: false,
      record: null,
      reason: `Tool execution ${claim.stepRef} (${obs.toolName}) did not produce "${claim.evidenceType}".`,
    };
  }

  // Merge complementary host SSH facts when validating IT-AC-02 if host telemetry was also observed
  let mergedPayload: Record<string, unknown> = { ...rawArtifact };
  if (control.id === "IT-AC-02" && claim.evidenceType === "auth_failure_logs") {
    for (const other of observations.values()) {
      const sshPart = other.artifacts.host_ssh_config;
      if (sshPart) {
        mergedPayload = { ...mergedPayload, ...sshPart };
        break;
      }
    }
  }

  const sanitized = sanitizeStrings(mergedPayload) as Record<string, unknown>;
  const canonical = JSON.stringify(sanitized);

  const record: EvidenceRecord = {
    id: newId("ev"),
    runId,
    collectionMode: "agentic",
    sourceSystem: obs.sourceSystem,
    collectedAt: nowIso(),
    evidenceType: claim.evidenceType,
    entityRef: claim.entityRef ?? `${obs.sourceSystem}:${obs.toolName}`,
    controlId: control.id,
    payload: sanitized,
    sha256Hash: sha256(canonical),
    provenance: {
      method: `agentic:${obs.toolName}`,
      endpointOrQuery: obs.endpointOrQuery,
      latencyMs: obs.latencyMs,
      agentStepRef: obs.stepRef,
      verified: true,
    },
    reliabilityScore: 1.0,
  };

  return { accepted: true, record, reason: `Verified against ${obs.stepRef} (${obs.toolName}).` };
}
