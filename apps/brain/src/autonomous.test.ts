import { describe, expect, test } from "bun:test";
import type { AutonomousPolicy, Finding } from "@prohori/shared";
import { evaluateAutonomousBounds } from "./autonomous";

const baseFinding = (over: Partial<Finding> = {}): Finding => ({
  id: "fnd_1",
  hostId: "web-a",
  cveId: "CVE-2026-99999",
  aliases: [],
  title: "Zero-day multipart upload flaw",
  status: "exposed",
  priority: "critical",
  confidence: "high",
  needsConfirmation: false,
  inKev: false,
  cvss: "9.8",
  package: { name: "php8.3", installedVersion: "8.3.6-0maysync1", fixedVersion: null },
  naiveVerdict: "vulnerable",
  rationale: "Exposed on 80/tcp",
  mitigations: ["Block multipart uploads"],
  evidence: { hostName: "bank-web-01" },
  firstSeen: new Date().toISOString(),
  updatedAt: new Date().toISOString(),
  reportId: null,
  ...over,
});

const strictPolicy = (over: Partial<AutonomousPolicy> = {}): AutonomousPolicy => ({
  enabled: true,
  allowedActions: ["firewall_port", "nginx_block_multipart", "set_config_directive"],
  allowedHosts: ["web-a"],
  minPriority: "high",
  requireKev: false,
  allowPartialOnNoFix: true,
  ...over,
});

describe("Bounded Autonomous Mode Policy (Zero-Day & CVE Containment)", () => {
  test("blocks autonomous execution when disabled, unconfirmed, or non-exposed", () => {
    const f = baseFinding();
    expect(evaluateAutonomousBounds(f, { hostId: "web-a", type: "firewall_port" }, strictPolicy({ enabled: false })).allowed).toBe(false);
    expect(evaluateAutonomousBounds(baseFinding({ needsConfirmation: true }), { hostId: "web-a", type: "firewall_port" }, strictPolicy()).allowed).toBe(false);
    expect(evaluateAutonomousBounds(baseFinding({ status: "vulnerable_not_exposed" }), { hostId: "web-a", type: "firewall_port" }, strictPolicy()).allowed).toBe(false);
  });

  test("enforces host, action, priority, and KEV bounds strictly", () => {
    const f = baseFinding({ priority: "critical", inKev: false });
    expect(evaluateAutonomousBounds(f, { hostId: "web-b", type: "firewall_port" }, strictPolicy()).allowed).toBe(false);
    expect(evaluateAutonomousBounds(f, { hostId: "web-a", type: "upgrade_packages" }, strictPolicy()).allowed).toBe(false);
    expect(evaluateAutonomousBounds(baseFinding({ priority: "medium" }), { hostId: "web-a", type: "firewall_port" }, strictPolicy({ minPriority: "high" })).allowed).toBe(false);
    expect(evaluateAutonomousBounds(f, { hostId: "web-a", type: "firewall_port" }, strictPolicy({ requireKev: true })).allowed).toBe(false);
  });

  test("permits zero-day partial/containment mitigation inside bounds and rejects when allowPartialOnNoFix=false", () => {
    const zeroDay = baseFinding({ package: { name: "php8.3", installedVersion: "8.3.6-0maysync1", fixedVersion: null } });
    const denied = evaluateAutonomousBounds(
      zeroDay,
      { hostId: "web-a", type: "nginx_block_multipart" },
      strictPolicy({ allowPartialOnNoFix: false }),
      true,
    );
    expect(denied.allowed).toBe(false);

    const allowed = evaluateAutonomousBounds(
      zeroDay,
      { hostId: "web-a", type: "nginx_block_multipart" },
      strictPolicy({ allowPartialOnNoFix: true }),
      true,
    );
    expect(allowed.allowed).toBe(true);
    expect(allowed.reason).toContain("zeroDayNoFix=true");
  });
});
