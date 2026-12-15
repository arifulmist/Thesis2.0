"use client";

import { useState } from "react";
import type {
  CollectionMode,
  ComplianceBenchmarkResult,
  ComplianceControlResult,
  ComplianceOverviewResponse,
  ComplianceScope,
  ComplianceStatus,
  RiskLevel,
} from "@prohori/shared";
import { api, usePoll } from "@/lib/api";
import { cn } from "@/lib/utils";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Database,
  GitCompare,
  Lock,
  Play,
  ShieldCheck,
} from "lucide-react";

const STATUS_STYLE: Record<ComplianceStatus, string> = {
  Compliant: "bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30",
  "Partially Compliant": "bg-amber-500/15 text-amber-300 ring-1 ring-amber-500/30",
  "Non-Compliant": "bg-red-500/15 text-red-300 ring-1 ring-red-500/30",
  "Insufficient Evidence": "bg-slate-500/20 text-slate-300 ring-1 ring-slate-500/30",
  "Not Applicable": "bg-slate-700/30 text-slate-400 ring-1 ring-slate-600/30",
};

const RISK_STYLE: Record<RiskLevel, string> = {
  Critical: "text-red-400",
  High: "text-orange-400",
  Medium: "text-amber-300",
  Low: "text-emerald-400",
};

interface XbankAuditResponse {
  authenticated: boolean;
  authError: string | null;
  securityAudit: {
    checkedAt: string;
    frontendUrl: string;
    backendUrl: string;
    frontendStatus: number;
    backendHealthStatus: number;
    authBoundaryEnforced: boolean;
    tlsEnabled: boolean;
    hstsFrontend: boolean;
    hstsBackend: boolean;
    missingSecurityHeaders: string[];
    exposedServerHeaders: string[];
    corsAllowOrigin: string | null;
    findings: { target: string; controlId: string; issue: string; severity: string; recommendation: string }[];
  };
  liveCounts: { clients: number; employees: number; transactions: number };
}

interface GatewayMitigationInfo {
  id: string;
  at: string;
  controlId: string;
  action: string;
  targetKey: string;
  reason: string;
  actor: string;
}

interface ActiveAttackSummaryResponse {
  streaming: boolean;
  lastEventAt: string | null;
  totalActive: number;
  byControl: Record<string, { count: number; vectors: string[] }>;
  mitigations?: GatewayMitigationInfo[];
  recent: {
    id: string;
    at: string;
    sourceIp: string;
    vector: string;
    controlId: string;
    method: string;
    targetPath: string;
    payloadPreview: string;
    severity: string;
  }[];
}

export default function CompliancePage() {
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const overviewPath = selectedRunId ? `/compliance/overview?runId=${encodeURIComponent(selectedRunId)}` : "/compliance/overview";
  const { data, error, loading, refresh } = usePoll<ComplianceOverviewResponse>(overviewPath, 3000);
  const bench = usePoll<ComplianceBenchmarkResult | null>("/compliance/benchmark", 8000);
  const xbank = usePoll<XbankAuditResponse>("/compliance/xbank-audit", 30000);
  const attacks = usePoll<ActiveAttackSummaryResponse>("/compliance/attacks", 2000);

  const [scopeFilter, setScopeFilter] = useState<"all" | ComplianceScope>("all");
  const [expanded, setExpanded] = useState<string | null>(null);
  const [busyMode, setBusyMode] = useState<null | CollectionMode | "benchmark" | "reset-blocks">(null);
  const [runErr, setRunErr] = useState<string | null>(null);

  async function triggerRun(mode: CollectionMode) {
    setBusyMode(mode);
    setRunErr(null);
    try {
      const run = await api<{ runId: string }>("/compliance/run", { method: "POST", json: { mode } });
      setSelectedRunId(run.runId);
      await Promise.all([refresh(), bench.refresh()]);
    } catch (e) {
      setRunErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyMode(null);
    }
  }

  async function triggerBenchmark() {
    setBusyMode("benchmark");
    setRunErr(null);
    try {
      await api<ComplianceBenchmarkResult>("/compliance/benchmark", { method: "POST", json: {} });
      setSelectedRunId(null);
      await Promise.all([refresh(), bench.refresh()]);
    } catch (e) {
      setRunErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyMode(null);
    }
  }

  async function resetMitigations() {
    setBusyMode("reset-blocks");
    setRunErr(null);
    try {
      await api("/compliance/mitigations/reset", { method: "POST", json: {} });
      setSelectedRunId(null);
      await Promise.all([refresh(), attacks.refresh(), bench.refresh()]);
    } catch (e) {
      setRunErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyMode(null);
    }
  }

  const results = (data?.results ?? []).filter((r) =>
    scopeFilter === "all" ? true : r.control.scope === scopeFilter,
  );
  const latest = data?.latestRun ?? null;
  const stats = data?.bankingStats;
  const benchmark = bench.data ?? null;

  return (
    <div className="mx-auto max-w-6xl space-y-6 p-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <ShieldCheck className="size-6 text-blue-400" />
            <h1 className="text-2xl font-semibold tracking-tight text-white">
              Continuous Compliance &amp; Explainable Risk Scoring
            </h1>
          </div>
          <p className="mt-1 text-sm text-muted">
            Two-layer compliance (<strong className="text-fg">General IT: ISO 27001 &amp; NIST CSF</strong> + <strong className="text-fg">FinTech: FATF</strong>) with <strong className="text-fg">Mode A (Manual/Traditional)</strong> &amp; <strong className="text-fg">Mode B (Agentic)</strong>.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => triggerRun("traditional")}
            disabled={busyMode !== null}
            className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-3.5 py-2 text-sm font-medium text-white hover:bg-blue-500 disabled:opacity-50"
          >
            <Play className="size-4" />
            {busyMode === "traditional" ? "Running Manual (Mode A)..." : "Manual / Traditional (Mode A)"}
          </button>

          <button
            type="button"
            onClick={() => triggerRun("agentic")}
            disabled={busyMode !== null}
            className="inline-flex items-center gap-2 rounded-lg bg-violet-600 px-3.5 py-2 text-sm font-medium text-white hover:bg-violet-500 disabled:opacity-50"
          >
            <Bot className="size-4" />
            {busyMode === "agentic" ? "Running Agentic (Mode B)..." : "Agentic AI (Mode B)"}
          </button>

          <button
            type="button"
            onClick={triggerBenchmark}
            disabled={busyMode !== null}
            className="inline-flex items-center gap-2 rounded-lg border border-line bg-panel-2 px-3.5 py-2 text-sm font-medium text-fg hover:bg-panel disabled:opacity-50"
          >
            <GitCompare className="size-4 text-emerald-400" />
            {busyMode === "benchmark" ? "Comparing A vs B..." : "Compare Mode A vs B"}
          </button>
        </div>
      </div>

      {(error || runErr) && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/10 p-3 text-sm text-red-300">
          {runErr ?? error}
        </div>
      )}

      {stats && (
        <div className="flex flex-wrap items-center gap-4 rounded-xl border border-line bg-panel px-4 py-3 text-xs text-muted">
          <div className="flex items-center gap-2 text-fg">
            <Database className="size-4 text-blue-400" />
            <span className="font-medium">
              Banking Source:{" "}
              {stats.source === "xbank_live"
                ? "XBank Live API (xbank.web.app)"
                : stats.source === "fineract_live"
                  ? "Apache Fineract (Live)"
                  : "Apache Fineract Schema (Local 600-User Dataset)"}
            </span>
          </div>
          <span>Clients: <strong className="text-fg">{stats.totalClients}</strong></span>
          <span>Employees: <strong className="text-fg">{stats.totalEmployees}</strong></span>
          <span>Transactions: <strong className="text-fg">{stats.totalTransactions}</strong></span>
          <span>Audit Records: <strong className="text-fg">{stats.totalAuditEntries}</strong></span>

          {(data?.latestTraditional || data?.latestAgentic) && (
            <div className="ml-auto flex flex-wrap items-center gap-1.5">
              <span>Inspect run:</span>
              {data?.latestTraditional && (
                <button
                  type="button"
                  onClick={() => setSelectedRunId(data.latestTraditional!.runId)}
                  className={cn(
                    "rounded px-2 py-0.5 font-mono text-[11px]",
                    latest?.runId === data.latestTraditional.runId
                      ? "bg-blue-500/25 text-blue-200 ring-1 ring-blue-400/50"
                      : "bg-panel-2 text-muted hover:text-fg",
                  )}
                >
                  Mode A ({data.latestTraditional.durationMs ?? 0}ms)
                </button>
              )}
              {data?.latestAgentic && (
                <button
                  type="button"
                  onClick={() => setSelectedRunId(data.latestAgentic!.runId)}
                  className={cn(
                    "rounded px-2 py-0.5 font-mono text-[11px]",
                    latest?.runId === data.latestAgentic.runId
                      ? "bg-violet-500/25 text-violet-200 ring-1 ring-violet-400/50"
                      : "bg-panel-2 text-muted hover:text-fg",
                  )}
                >
                  Mode B ({data.latestAgentic.durationMs ?? 0}ms)
                </button>
              )}
            </div>
          )}
        </div>
      )}

      {/* Live External Attack Monitor & Active Gateway Blocks */}
      {attacks.data && (attacks.data.totalActive > 0 || (attacks.data.mitigations?.length ?? 0) > 0) && (
        <div
          className={cn(
            "space-y-3 rounded-xl border p-4 text-xs",
            attacks.data.totalActive > 0 ? "border-red-500/50 bg-red-950/30" : "border-emerald-500/40 bg-emerald-950/20",
          )}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-white">
              <span
                className={cn(
                  "size-2.5 rounded-full",
                  attacks.data.totalActive === 0
                    ? "bg-emerald-400"
                    : attacks.data.streaming
                    ? "bg-red-500 animate-ping"
                    : "bg-amber-400",
                )}
              />
              {attacks.data.totalActive > 0
                ? attacks.data.streaming
                  ? "LIVE EXTERNAL ATTACK IN PROGRESS"
                  : "RECENT EXTERNAL ATTACK DETECTED"
                : "GATEWAY CONTAINMENT ACTIVE"}
              {attacks.data.totalActive > 0 && (
                <span className="rounded bg-red-500/20 px-2 py-0.5 font-mono text-[11px] text-red-200">
                  {attacks.data.totalActive} active event(s)
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {Object.entries(attacks.data.byControl).map(([cid, info]) => (
                <span key={cid} className="rounded bg-red-500/20 px-2 py-0.5 font-mono text-[11px] text-red-200">
                  {cid}: {info.vectors.join(", ")} (x{info.count})
                </span>
              ))}
              {(attacks.data.mitigations?.length ?? 0) > 0 && (
                <button
                  type="button"
                  disabled={busyMode !== null}
                  onClick={resetMitigations}
                  className="rounded border border-emerald-400/40 bg-emerald-500/15 px-2.5 py-0.5 font-medium text-emerald-200 hover:bg-emerald-500/25 disabled:opacity-50"
                >
                  {busyMode === "reset-blocks" ? "Resetting..." : "Reset Blocks"}
                </button>
              )}
            </div>
          </div>

          {(attacks.data.mitigations?.length ?? 0) > 0 && (
            <div className="flex flex-wrap gap-2">
              {attacks.data.mitigations!.map((rule) => (
                <div
                  key={rule.id}
                  className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 font-mono text-[11px] text-emerald-200"
                >
                  <Lock className="size-3 text-emerald-400" />
                  <span>{rule.action}: {rule.targetKey}</span>
                  <span className="text-emerald-300/80">({rule.controlId} · {rule.actor})</span>
                </div>
              ))}
            </div>
          )}

          {attacks.data.recent.length > 0 && (
            <div className="max-h-48 overflow-y-auto rounded-lg border border-red-500/20 bg-black/40">
              <table className="w-full text-left font-mono text-[11px]">
                <thead className="sticky top-0 bg-[#140a0c] text-red-200/80">
                  <tr>
                    <th className="px-3 py-1.5">Time</th>
                    <th className="px-3 py-1.5">Vector</th>
                    <th className="px-3 py-1.5">Control</th>
                    <th className="px-3 py-1.5">Target</th>
                    <th className="px-3 py-1.5">Payload / Observation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/5 text-red-100">
                  {attacks.data.recent.slice(0, 12).map((ev) => (
                    <tr key={ev.id}>
                      <td className="px-3 py-1 text-muted">{new Date(ev.at).toLocaleTimeString()}</td>
                      <td className="px-3 py-1 font-semibold text-red-300">{ev.vector}</td>
                      <td className="px-3 py-1 text-blue-300">{ev.controlId}</td>
                      <td className="px-3 py-1">{ev.method} {ev.targetPath}</td>
                      <td className="max-w-xs truncate px-3 py-1 text-muted">{ev.payloadPreview}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Live XBank Security Policy & Connector Audit */}
      {xbank.data && (
        <div className="space-y-2 rounded-xl border border-amber-500/30 bg-panel p-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-semibold text-white">
              Live Banking Site Security Policy Audit:{" "}
              <span className="font-mono text-blue-300">{xbank.data.securityAudit.frontendUrl}</span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded bg-emerald-500/15 px-2 py-0.5 text-emerald-300">
                TLS/HTTPS: {xbank.data.securityAudit.tlsEnabled ? "Active" : "Missing"}
              </span>
              <span className="rounded bg-emerald-500/15 px-2 py-0.5 text-emerald-300">
                Auth Boundary (401): {xbank.data.securityAudit.authBoundaryEnforced ? "Enforced" : "Failed"}
              </span>
              <span className={cn(
                "rounded px-2 py-0.5",
                xbank.data.authenticated ? "bg-emerald-500/15 text-emerald-300" : "bg-amber-500/15 text-amber-300",
              )}>
                {xbank.data.authenticated
                  ? `API Connected (${xbank.data.liveCounts.transactions} tx)`
                  : `API Login Pending (${xbank.data.authError ?? "set XBANK_PASSWORD in .env"})`}
              </span>
            </div>
          </div>

          {xbank.data.securityAudit.findings.length > 0 && (
            <div className="grid grid-cols-1 gap-2 pt-1 md:grid-cols-2">
              {xbank.data.securityAudit.findings.map((f, i) => (
                <div key={i} className="rounded-lg border border-white/5 bg-black/25 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-amber-300">[{f.controlId}] {f.issue}</span>
                    <span className="uppercase text-[10px] text-muted">{f.severity}</span>
                  </div>
                  <div className="mt-1 text-muted">Fix: {f.recommendation}</div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Comparative Mode A vs Mode B Evaluation Summary */}
      {benchmark && (
        <div className="space-y-3 rounded-xl border border-violet-500/30 bg-panel p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <GitCompare className="size-4 text-violet-400" />
              Experimental Comparison: Mode A (Manual/Traditional) vs. Mode B (Agentic)
            </div>
            <div className="flex flex-wrap gap-3 text-xs">
              <span>Status Agreement: <strong className="text-emerald-300">{(benchmark.statusAgreementRate * 100).toFixed(1)}%</strong></span>
              <span>Risk Score Consistency: <strong className="text-blue-300">{(benchmark.riskScoreConsistency * 100).toFixed(1)}%</strong></span>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-line text-muted">
                  <th className="py-2 pr-3">Collection Mode</th>
                  <th className="py-2 pr-3">Completeness</th>
                  <th className="py-2 pr-3">Accuracy</th>
                  <th className="py-2 pr-3">Precision</th>
                  <th className="py-2 pr-3">Recall</th>
                  <th className="py-2 pr-3">F1-Score</th>
                  <th className="py-2 pr-3">FPR / FNR</th>
                  <th className="py-2 pr-3">Latency</th>
                  <th className="py-2 pr-3">Tokens</th>
                  <th className="py-2">Overall Risk</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5 font-mono">
                {[
                  { label: "Mode A · Manual/Traditional", m: benchmark.traditional, tone: "text-blue-300" },
                  { label: "Mode B · Agentic AI", m: benchmark.agentic, tone: "text-violet-300" },
                ].map(({ label, m, tone }) => (
                  <tr key={m.mode}>
                    <td className={cn("py-2 pr-3 font-sans font-medium", tone)}>{label}</td>
                    <td className="py-2 pr-3">{(m.evidenceCompleteness * 100).toFixed(0)}%</td>
                    <td className="py-2 pr-3">{(m.evidenceAccuracy * 100).toFixed(0)}%</td>
                    <td className="py-2 pr-3">{m.precision.toFixed(3)}</td>
                    <td className="py-2 pr-3">{m.recall.toFixed(3)}</td>
                    <td className="py-2 pr-3 font-bold text-white">{m.f1Score.toFixed(3)}</td>
                    <td className="py-2 pr-3">{m.fpr.toFixed(2)} / {m.fnr.toFixed(2)}</td>
                    <td className="py-2 pr-3">{m.latencyMs}ms</td>
                    <td className="py-2 pr-3">{m.tokenUsage.totalTokens}</td>
                    <td className="py-2 font-bold text-white">{m.overallRiskScore}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {latest ? (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-xl border border-line bg-panel p-4">
            <div className="flex items-center justify-between text-xs uppercase tracking-wider text-muted">
              <span>Overall Risk Score</span>
              <span className={cn(
                "rounded px-1.5 py-0.5 text-[10px] font-semibold",
                latest.collectionMode === "agentic" ? "bg-violet-500/20 text-violet-300" : "bg-blue-500/20 text-blue-300",
              )}>
                {latest.collectionMode === "agentic" ? "MODE B · AGENTIC" : "MODE A · MANUAL"}
              </span>
            </div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-3xl font-bold text-white">{latest.overallRiskScore}</span>
              <span className="text-xs text-muted">/ 100</span>
            </div>
            <div className="mt-1 text-xs text-muted">
              {latest.evidenceCount} SHA-256 records · {latest.durationMs ?? 0}ms
              {latest.collectionMode === "agentic" && latest.tokenUsage ? ` · ${latest.tokenUsage.totalTokens} tok` : ""}
            </div>
          </div>

          <div className="rounded-xl border border-line bg-panel p-4">
            <div className="text-xs uppercase tracking-wider text-muted">General IT Risk (All Orgs)</div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-3xl font-bold text-blue-300">{latest.generalItRiskScore}</span>
              <span className="text-xs text-muted">/ 100</span>
            </div>
            <div className="mt-1 text-xs text-muted">ISO/IEC 27001 + NIST CSF 2.0</div>
          </div>

          <div className="rounded-xl border border-line bg-panel p-4">
            <div className="text-xs uppercase tracking-wider text-muted">FinTech Domain Risk</div>
            <div className="mt-2 flex items-baseline gap-2">
              <span className="text-3xl font-bold text-amber-300">{latest.fintechRiskScore}</span>
              <span className="text-xs text-muted">/ 100</span>
            </div>
            <div className="mt-1 text-xs text-muted">FATF Recommendations (AML/KYC/STR)</div>
          </div>

          <div className="rounded-xl border border-line bg-panel p-4">
            <div className="text-xs uppercase tracking-wider text-muted">Control Status Breakdown</div>
            <div className="mt-2 space-y-1 text-xs">
              <div className="flex justify-between"><span className="text-red-300">Non-Compliant</span><strong className="text-white">{latest.totals["Non-Compliant"]}</strong></div>
              <div className="flex justify-between"><span className="text-amber-300">Partially Compliant</span><strong className="text-white">{latest.totals["Partially Compliant"]}</strong></div>
              <div className="flex justify-between"><span className="text-emerald-300">Compliant</span><strong className="text-white">{latest.totals.Compliant}</strong></div>
              <div className="flex justify-between"><span className="text-slate-400">Insufficient Evidence</span><strong className="text-white">{latest.totals["Insufficient Evidence"]}</strong></div>
            </div>
          </div>
        </div>
      ) : (
        !loading && (
          <div className="rounded-xl border border-dashed border-line bg-panel p-8 text-center">
            <AlertTriangle className="mx-auto size-8 text-amber-400" />
            <h2 className="mt-3 text-base font-medium text-white">No Compliance Assessment Run Yet</h2>
            <p className="mt-1 text-sm text-muted">
              Choose <strong>Manual / Traditional (Mode A)</strong> or <strong>Agentic AI (Mode B)</strong> above to collect evidence, evaluate all 13 controls, and compute explainable risk scores.
            </p>
          </div>
        )
      )}

      {latest && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            {(
              [
                ["all", `All Controls (${data?.results.length ?? 0})`],
                ["general_it", "General IT · ISO 27001 & NIST CSF (All Orgs)"],
                ["fintech_domain", "FinTech Domain · FATF Recommendations"],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                onClick={() => setScopeFilter(key)}
                className={cn(
                  "rounded-lg px-3 py-1.5 text-xs font-medium transition-colors",
                  scopeFilter === key
                    ? "bg-blue-500/20 text-white ring-1 ring-blue-500/40"
                    : "bg-panel text-muted hover:text-fg",
                )}
              >
                {label}
              </button>
            ))}
          </div>

          <div className="space-y-2">
            {results.map((item) => (
              <ControlRow
                key={item.control.id}
                item={item}
                open={expanded === item.control.id}
                onToggle={() => setExpanded(expanded === item.control.id ? null : item.control.id)}
                onSolved={async () => {
                  await Promise.all([refresh(), bench.refresh()]);
                }}
              />
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

interface SolveResult {
  mode: "manual" | "agentic";
  resolved?: boolean;
  message?: string;
  agentSummary?: string;
  hasActiveAttackMitigation?: boolean;
  rulesCreated?: GatewayMitigationInfo[];
  action?: { id: string; type: string; params: Record<string, unknown>; state: string };
  pendingActions?: { id: string; hostId: string; type: string; params: Record<string, unknown>; reason: string }[];
}

function ControlRow({
  item,
  open,
  onToggle,
  onSolved,
}: {
  item: ComplianceControlResult;
  open: boolean;
  onToggle: () => void;
  onSolved: () => Promise<void>;
}) {
  const { control, evaluation, risk, evidence } = item;
  const [solving, setSolving] = useState<null | "manual" | "agentic" | "approve">(null);
  const [solveResult, setSolveResult] = useState<SolveResult | null>(null);
  const [solveErr, setSolveErr] = useState<string | null>(null);

  async function handleSolve(mode: "manual" | "agentic") {
    setSolving(mode);
    setSolveErr(null);
    try {
      const res = await api<SolveResult>("/compliance/solve", { method: "POST", json: { controlId: control.id, mode } });
      setSolveResult(res);
      if (res.resolved) await onSolved();
    } catch (e) {
      setSolveErr(e instanceof Error ? e.message : String(e));
    } finally {
      setSolving(null);
    }
  }

  async function handleApproveAndVerify(opts: { actionId?: string; controlId?: string }) {
    setSolving("approve");
    setSolveErr(null);
    try {
      const res = await api<{ action: any; rulesCreated?: GatewayMitigationInfo[] }>("/compliance/approve-and-verify", {
        method: "POST",
        json: { ...opts, mode: "agentic" },
      });
      const rules = res.rulesCreated ?? [];
      const ruleText = rules.length > 0
        ? ` Enforced gateway block(s): ${rules.map((r) => `${r.action} (${r.targetKey})`).join(", ")}.`
        : "";
      setSolveResult({
        mode: "agentic",
        resolved: true,
        rulesCreated: rules,
        message: res.action
          ? `Approved & applied ${res.action.type};${ruleText} Mode B re-verified compliance.`
          : `Approved containment for ${opts.controlId};${ruleText} Mode B re-verified compliance.`,
      });
      await onSolved();
    } catch (e) {
      setSolveErr(e instanceof Error ? e.message : String(e));
    } finally {
      setSolving(null);
    }
  }
  return (
    <div className="overflow-hidden rounded-xl border border-line bg-panel">
      <button
        type="button"
        onClick={onToggle}
        className="flex w-full items-center gap-3 px-4 py-3 text-left hover:bg-panel-2/60"
      >
        {open ? <ChevronDown className="size-4 shrink-0 text-muted" /> : <ChevronRight className="size-4 shrink-0 text-muted" />}
        <span className="w-20 shrink-0 font-mono text-xs font-semibold text-blue-300">{control.id}</span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium text-white">{control.name}</span>
            <span className="rounded bg-white/5 px-1.5 py-0.5 text-[10px] uppercase tracking-wider text-muted">
              {control.framework} · {control.scope === "fintech_domain" ? "Financial Rec." : "IT Standard"}
            </span>
          </div>
          <div className="mt-0.5 truncate text-xs text-muted">{control.reference} — {control.systemComponent}</div>
        </div>
        <span className={cn("shrink-0 rounded-full px-2.5 py-0.5 text-xs font-medium", STATUS_STYLE[evaluation.status])}>
          {evaluation.status}
        </span>
        <div className="w-24 shrink-0 text-right">
          <div className={cn("font-mono text-sm font-bold", RISK_STYLE[risk.riskLevel])}>
            {risk.score.toFixed(1)} / 100
          </div>
          <div className="text-[10px] uppercase text-muted">{risk.riskLevel} Risk</div>
        </div>
      </button>

      {open && (
        <div className="space-y-4 border-t border-line bg-[#0a0e14] p-4 text-xs">
          <p className="text-sm text-fg">{risk.explanation}</p>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="space-y-2 rounded-lg border border-line bg-panel p-3">
              <div className="font-semibold text-white">Deterministic Rule Evaluation</div>
              <div className="font-mono text-[11px] text-blue-300">{control.evaluationCriteria}</div>
              <ul className="list-disc space-y-1 pl-4 text-muted">
                {evaluation.ruleTrace.map((line, i) => (
                  <li key={i}>{line}</li>
                ))}
              </ul>
              {evaluation.affectedEntities.length > 0 && (
                <div className="pt-1">
                  <div className="font-medium text-red-300">Affected Entities ({evaluation.affectedEntities.length}):</div>
                  <div className="mt-1 flex flex-wrap gap-1">
                    {evaluation.affectedEntities.slice(0, 8).map((ent, i) => (
                      <span key={i} className="rounded bg-red-500/10 px-1.5 py-0.5 font-mono text-[11px] text-red-200">
                        {ent}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="space-y-2 rounded-lg border border-line bg-panel p-3">
              <div className="font-semibold text-white">Explainable Risk Score Factors</div>
              <div className="space-y-1">
                {risk.factors.contributions.map((c, i) => (
                  <div key={i} className="flex items-center justify-between gap-2 border-b border-white/5 py-1 last:border-0">
                    <span className="text-fg">{c.factor}</span>
                    <span className="text-muted">{c.weightOrRole}</span>
                    <span className="font-mono text-blue-200">{c.impactOnScore}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="space-y-2 rounded-lg border border-line bg-panel p-3">
            <div className="flex items-center gap-1.5 font-semibold text-white">
              <Lock className="size-3.5 text-emerald-400" />
              Evidence Repository &amp; Integrity Verification ({evidence.length})
            </div>
            {evidence.map((ev) => (
              <div key={ev.id} className="rounded border border-white/5 bg-black/30 p-2 font-mono text-[11px] text-muted">
                <div className="flex flex-wrap justify-between gap-2 text-fg">
                  <span>{ev.id} · {ev.evidenceType} ({ev.sourceSystem})</span>
                  <span>
                    Mode: {ev.collectionMode}
                    {ev.provenance.agentStepRef ? ` (${ev.provenance.agentStepRef})` : ""} · Reliability Q={ev.reliabilityScore}
                  </span>
                </div>
                <div className="mt-1 truncate">Query: {ev.provenance.endpointOrQuery} ({ev.provenance.latencyMs}ms)</div>
                <div className="mt-0.5 truncate text-emerald-300/90">SHA-256: {ev.sha256Hash}</div>
              </div>
            ))}
          </div>

          <div className="space-y-3 rounded-lg border border-line bg-panel p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 font-semibold text-white">
                <CheckCircle2 className="size-3.5 text-blue-400" />
                Recommended Remediation
              </div>
              {evaluation.status !== "Compliant" && (
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={solving !== null}
                    onClick={() => handleSolve("manual")}
                    className="rounded-md bg-blue-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-blue-500 disabled:opacity-50"
                  >
                    {solving === "manual" ? "Solving Manually..." : "Solve Manually"}
                  </button>
                  <button
                    type="button"
                    disabled={solving !== null}
                    onClick={() => handleSolve("agentic")}
                    className="rounded-md bg-violet-600 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-violet-500 disabled:opacity-50"
                  >
                    {solving === "agentic" ? "Sentinel Investigating..." : "Solve via Agentic Mode"}
                  </button>
                </div>
              )}
            </div>

            <ul className="list-disc space-y-1 pl-4 text-muted">
              {risk.remediation.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>

            {solveErr && (
              <div className="rounded border border-red-500/40 bg-red-500/10 p-2 text-red-300">{solveErr}</div>
            )}

            {solveResult && (
              <div className="space-y-2 rounded border border-blue-500/30 bg-black/30 p-3 text-xs">
                <div className="font-semibold text-white">
                  {solveResult.mode === "agentic" ? "Agentic Remediation Proposal" : "Manual Remediation Result"}
                </div>
                {solveResult.message && <div className="text-emerald-300">{solveResult.message}</div>}
                {solveResult.rulesCreated && solveResult.rulesCreated.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {solveResult.rulesCreated.map((r) => (
                      <span key={r.id} className="rounded bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] text-emerald-200">
                        Active Rule: {r.action} → {r.targetKey}
                      </span>
                    ))}
                  </div>
                )}
                {solveResult.agentSummary && <div className="whitespace-pre-wrap text-fg">{solveResult.agentSummary}</div>}
                {solveResult.hasActiveAttackMitigation && (
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-amber-500/30 bg-amber-500/10 p-2">
                    <span className="text-amber-200">
                      Agentic analysis complete. Approve gateway containment &amp; mark active attack events mitigated for {control.id}?
                    </span>
                    <button
                      type="button"
                      disabled={solving !== null}
                      onClick={() => handleApproveAndVerify({ controlId: control.id })}
                      className="rounded bg-emerald-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                    >
                      {solving === "approve" ? "Mitigating & Verifying..." : "Approve Containment & Verify (Mode B)"}
                    </button>
                  </div>
                )}
                {solveResult.pendingActions && solveResult.pendingActions.length > 0 && (
                  <div className="space-y-1.5 pt-1">
                    {solveResult.pendingActions.map((act) => (
                      <div key={act.id} className="flex flex-wrap items-center justify-between gap-2 rounded border border-amber-500/30 bg-amber-500/10 p-2">
                        <div>
                          <span className="font-mono font-semibold text-amber-200">{act.type}</span> on{" "}
                          <span className="font-mono text-white">{act.hostId}</span>:{" "}
                          <span className="font-mono text-muted">{JSON.stringify(act.params)}</span>
                          <div className="text-[11px] text-muted">{act.reason}</div>
                        </div>
                        <button
                          type="button"
                          disabled={solving !== null}
                          onClick={() => handleApproveAndVerify({ actionId: act.id })}
                          className="rounded bg-emerald-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
                        >
                          {solving === "approve" ? "Applying & Verifying..." : "Approve & Verify (Mode B)"}
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
