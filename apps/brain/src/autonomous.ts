// Bounded Autonomous Mode Policy Evaluator for Zero-Day & Exposed CVE Remediation.
// When enabled by an administrator, checks strict pre-set limits (allowedActions, allowedHosts,
// minPriority, requireKev, allowPartialOnNoFix, and confirmed verdicts) before calling approveAction.
import type { ActionRecord, AutonomousPolicy, Finding, Priority } from "@prohori/shared";
import { approveAction, describeAction } from "./actions";
import { audit, DEFAULT_AUTONOMOUS_POLICY, getSettings } from "./db";

const PRIORITY_RANK: Record<Priority, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export function evaluateAutonomousBounds(
  finding: Finding,
  action: Pick<ActionRecord, "hostId" | "type">,
  policy: AutonomousPolicy,
  isPartialMitigation = false,
): { allowed: boolean; reason: string } {
  if (!policy.enabled) {
    return { allowed: false, reason: "Autonomous mode is disabled" };
  }
  if (finding.status !== "exposed") {
    return { allowed: false, reason: `Finding status is ${finding.status} (only exposed triggers autonomous action)` };
  }
  if (finding.needsConfirmation) {
    return { allowed: false, reason: "Finding requires human confirmation (uncertain guardrail)" };
  }
  const minRank = PRIORITY_RANK[policy.minPriority] ?? 4;
  const fRank = PRIORITY_RANK[finding.priority] ?? 0;
  if (fRank < minRank) {
    return { allowed: false, reason: `Priority ${finding.priority} is below autonomous minimum (${policy.minPriority})` };
  }
  if (policy.requireKev && !finding.inKev) {
    return { allowed: false, reason: `${finding.cveId} is not listed in CISA KEV (requireKev=true)` };
  }
  if (isPartialMitigation && !policy.allowPartialOnNoFix) {
    return { allowed: false, reason: "Partial/interim zero-day mitigations are disabled in policy" };
  }
  const hostAllowed = policy.allowedHosts.includes("*") || policy.allowedHosts.includes(action.hostId);
  if (!hostAllowed) {
    return { allowed: false, reason: `Host ${action.hostId} is outside allowedHosts policy [${policy.allowedHosts.join(", ")}]` };
  }
  if (!policy.allowedActions.includes(action.type)) {
    return { allowed: false, reason: `Action ${action.type} is outside allowedActions policy [${policy.allowedActions.join(", ")}]` };
  }
  return {
    allowed: true,
    reason: `Matched bounds: host=${action.hostId}, action=${action.type}, priority=${finding.priority}${finding.inKev ? ", KEV" : ""}, zeroDayNoFix=${!finding.package?.fixedVersion}`,
  };
}

export function maybeAutoApproveAction(
  finding: Finding,
  action: ActionRecord,
  notes: string[],
  isPartialMitigation = false,
): boolean {
  if (action.state !== "pending") return false;
  const policy = getSettings().autonomous ?? DEFAULT_AUTONOMOUS_POLICY;
  const check = evaluateAutonomousBounds(finding, action, policy, isPartialMitigation);
  if (!check.allowed) return false;
  try {
    approveAction(action.id, {
      actor: "autonomous-policy",
      note: `Autonomous Mode (${check.reason})`,
    });
    audit("settings_changed", `Autonomous policy executed ${describeAction(action)} for ${finding.cveId} (${check.reason})`, {
      hostId: action.hostId,
      cveId: finding.cveId,
      actor: "autonomous-policy",
      data: { actionId: action.id, type: action.type, policy },
    });
    return true;
  } catch (e) {
    notes.push(`autonomous approval skipped for ${action.id}: ${(e as Error).message}`);
    return false;
  }
}
