"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import type {
  ComplianceOverviewResponse,
  ComplianceRunSummary,
  Finding,
  ScanState,
  StatusResponse,
} from "@prohori/shared";
import {
  Activity,
  AlertOctagon,
  ArrowUpRight,
  Loader2,
  Radar,
  RefreshCw,
  ScanLine,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { ActivityFeed } from "@/components/activity";
import { ContrastTable } from "@/components/contrast";
import { HostCard } from "@/components/host-card";
import { HealthBanner, unassessable } from "@/components/host-health";
import {
  DonutDistributionChart,
  SeverityBreakdownBars,
  SmoothAreaChart,
  type BreakdownRow,
  type DonutSlice,
} from "@/components/soc-charts";
import { Badge, Button, Card, CardHeader, Empty, ErrorBanner, KevBadge, LiveTag, PageHeader, Skeleton } from "@/components/ui";
import { api, useNow, usePoll } from "@/lib/api";
import { groupByCve } from "@/lib/format";
import { cn, relTime } from "@/lib/utils";

interface SocTelemetryResponse {
  windowMinutes: number;
  totals: {
    auditEvents: number;
    attackEvents: number;
    activeAttacks: number;
    mitigatedAttacks: number;
    activeRules: number;
  };
  timeline: {
    startAt: string;
    endAt: string;
    auditCount: number;
    flagged: number;
    mitigated: number;
    total: number;
  }[];
  vectorBreakdown: {
    vector: string;
    controlId: string;
    total: number;
    active: number;
    mitigated: number;
  }[];
  mitigations: {
    id: string;
    at: string;
    controlId: string;
    action: string;
    targetKey: string;
    reason: string;
    actor: string;
  }[];
}

const WINDOWS = [
  { label: "15m", minutes: 15 },
  { label: "1h", minutes: 60 },
  { label: "6h", minutes: 360 },
  { label: "24h", minutes: 1440 },
] as const;

const VECTOR_COLORS: Record<string, string> = {
  BRUTE_FORCE: "#f97316",
  INJECTION_XSS: "#ef4444",
  PRIVILEGE_ESCALATION: "#a855f7",
  AML_STRUCTURING: "#06b6d4",
  DDOS_FLOOD: "#ec4899",
  WEAK_PASSWORD: "#eab308",
  BALANCE_ANOMALY: "#14b8a6",
};

function fmtBucketTime(iso: string, windowMinutes: number) {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  return d.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    ...(windowMinutes <= 15 ? { second: "2-digit" } : {}),
  });
}

function ScanStrip({ scan, onScan, busy, now }: { scan: ScanState; onScan: () => void; busy: boolean; now: number }) {
  const r = scan.lastResult;
  return (
    <Card className="mb-5 flex flex-wrap items-center gap-x-5 gap-y-2 px-4 py-3">
      <div className="flex items-center gap-2 text-sm font-medium">
        {scan.running ? <Loader2 className="size-4 animate-spin text-blue-400" /> : <Radar className="size-4 text-blue-400" />}
        {scan.running ? (
          <span className="text-blue-300">Scan in progress · Started {relTime(scan.lastStartedAt, now)}</span>
        ) : (
          <span>Last CVE scan {relTime(scan.lastFinishedAt, now)}</span>
        )}
      </div>
      {!scan.running && scan.nextRunAt && (
        <span className="text-sm text-muted">Next {relTime(scan.nextRunAt, now).replace(" ago", " overdue")}</span>
      )}
      {r && (
        <span className="text-sm text-muted">
          <b className="text-fg">{r.newFindings}</b> new · <b className="text-fg">{r.changedFindings}</b> changed
          {r.error && <span className="ml-2 text-red-300">Error: {r.error}</span>}
        </span>
      )}
      <Button className="ml-auto" variant="primary" size="sm" onClick={onScan} loading={busy} disabled={scan.running}>
        <ScanLine className="size-3.5" /> Run CVE Scan
      </Button>
    </Card>
  );
}

function KpiCard({
  label,
  value,
  sub,
  tone = "text-white",
  icon,
  href,
}: {
  label: string;
  value: string | number;
  sub: React.ReactNode;
  tone?: string;
  icon: React.ReactNode;
  href?: string;
}) {
  const body = (
    <Card className="h-full px-4 py-3.5 transition-colors hover:border-line-2">
      <div className="flex items-center justify-between gap-2">
        <span className="text-[11px] font-semibold uppercase tracking-wider text-dim">{label}</span>
        <span className="rounded-md bg-white/[0.04] p-1.5">{icon}</span>
      </div>
      <div className={cn("mt-1.5 font-mono text-2xl font-bold tabular-nums", tone)}>{value}</div>
      <div className="mt-1 truncate text-xs text-muted">{sub}</div>
    </Card>
  );
  return href ? <Link href={href} className="block">{body}</Link> : body;
}

export default function OverviewPage() {
  const now = useNow();
  const [windowMin, setWindowMin] = useState<number>(1440);
  const [trendView, setTrendView] = useState<"volume" | "risk">("volume");
  const [scanBusy, setScanBusy] = useState(false);
  const [scanErr, setScanErr] = useState<string | null>(null);

  const status = usePoll<StatusResponse>("/status");
  const findings = usePoll<Finding[]>("/findings");
  const compliance = usePoll<ComplianceOverviewResponse>("/compliance/overview", 5000);
  const runs = usePoll<ComplianceRunSummary[]>("/compliance/runs?limit=15", 8000);
  const soc = usePoll<SocTelemetryResponse>(`/soc-overview?windowMinutes=${windowMin}`, 3000);

  const d = status.data;
  const comp = compliance.data;
  const socData = soc.data;

  async function scanNow() {
    setScanBusy(true);
    setScanErr(null);
    try {
      await api("/scan", { method: "POST" });
      await Promise.all([status.refresh(), soc.refresh()]);
    } catch (e) {
      setScanErr(e instanceof Error ? e.message : String(e));
    } finally {
      setScanBusy(false);
    }
  }

  async function refreshAll() {
    await Promise.all([status.refresh(), findings.refresh(), compliance.refresh(), runs.refresh(), soc.refresh()]);
  }

  const groups = groupByCve(findings.data ?? []).filter((g) =>
    g.findings.some((f) => f.status !== "not_affected" || f.naiveVerdict === "vulnerable"),
  );
  const hostName = (id: string) => d?.hosts.find((h) => h.id === id)?.name ?? id;
  const exposedFindings = (findings.data ?? []).filter((f) => f.status === "exposed");
  const exposedHosts = [...new Set(exposedFindings.map((f) => f.hostId))];
  const exposedLabel = exposedFindings.some((f) => f.priority === "critical") ? "Critical exposure" : "Exposure";

  const offlineHosts = unassessable(d?.hosts ?? []).length;
  const onlineHosts = Math.max(0, (d?.hosts.length ?? 0) - offlineHosts);

  const latestRun = comp?.latestRun ?? null;
  const compResults = comp?.results ?? [];

  // Severity counts across compliance controls + exposed/vulnerable findings
  const sevCounts = useMemo(() => {
    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    for (const r of compResults) {
      if (r.risk.riskLevel === "Critical") critical++;
      else if (r.risk.riskLevel === "High") high++;
      else if (r.risk.riskLevel === "Medium") medium++;
      else low++;
    }
    for (const f of findings.data ?? []) {
      if (f.status === "not_affected") continue;
      if (f.priority === "critical") critical++;
      else if (f.priority === "high") high++;
      else if (f.priority === "medium") medium++;
      else low++;
    }
    return { critical, high, medium, low };
  }, [compResults, findings.data]);

  const severityRows: BreakdownRow[] = [
    { label: "Critical", count: sevCounts.critical, color: "#ef4444", dotClass: "bg-red-500", href: "/compliance" },
    { label: "High", count: sevCounts.high, color: "#f97316", dotClass: "bg-orange-400", href: "/compliance" },
    { label: "Medium", count: sevCounts.medium, color: "#eab308", dotClass: "bg-yellow-400", href: "/compliance" },
    { label: "Low", count: sevCounts.low, color: "#10b981", dotClass: "bg-emerald-400", href: "/compliance" },
  ];

  // Time-series labels & series for Volume & Traffic graphs
  const timeLabels = useMemo(
    () => (socData?.timeline ?? []).map((b) => fmtBucketTime(b.startAt, socData?.windowMinutes ?? windowMin)),
    [socData, windowMin],
  );

  const chronoRuns = useMemo(() => [...(runs.data ?? [])].slice(0, 12).reverse(), [runs.data]);
  const runLabels = useMemo(
    () => chronoRuns.map((r, i) => `${r.collectionMode === "agentic" ? "B" : "A"}#${i + 1}`),
    [chronoRuns],
  );

  // Attack vector donut (falls back to control compliance status distribution when 0 attacks in window)
  const donutSlices: DonutSlice[] = useMemo(() => {
    const vecs = socData?.vectorBreakdown ?? [];
    if (vecs.length > 0) {
      return vecs.map((v) => ({
        label: v.vector.replace(/_/g, " "),
        sub: v.controlId,
        value: v.total,
        color: VECTOR_COLORS[v.vector] ?? "#3b82f6",
      }));
    }
    return [
      { label: "Non-Compliant", value: latestRun?.totals["Non-Compliant"] ?? 0, color: "#ef4444" },
      { label: "Partially Compliant", value: latestRun?.totals["Partially Compliant"] ?? 0, color: "#f59e0b" },
      { label: "Compliant", value: latestRun?.totals["Compliant"] ?? 0, color: "#10b981" },
    ];
  }, [socData, latestRun]);

  // Triage queue combining failing controls + exposed CVEs ranked by severity/score
  const triageItems = useMemo(() => {
    const items: {
      id: string;
      score: number;
      severity: string;
      kind: string;
      title: string;
      target: string;
      href: string;
    }[] = [];

    for (const r of compResults) {
      if (r.evaluation.status === "Compliant") continue;
      items.push({
        id: `ctrl-${r.control.id}`,
        score: r.risk.score,
        severity: r.risk.riskLevel,
        kind: `${r.control.framework}`,
        title: `${r.control.id}: ${r.control.name}`,
        target: r.evaluation.affectedEntities[0] ?? r.control.systemComponent,
        href: "/compliance",
      });
    }
    for (const f of exposedFindings) {
      items.push({
        id: `cve-${f.id}`,
        score: f.priority === "critical" ? 95 : f.priority === "high" ? 75 : 50,
        severity: f.priority.toUpperCase(),
        kind: f.inKev ? "CISA KEV" : "Exposed CVE",
        title: `${f.cveId} (${f.package?.name ?? "system"})`,
        target: hostName(f.hostId),
        href: `/findings/${f.id}`,
      });
    }
    return items.sort((a, b) => b.score - a.score).slice(0, 7);
  }, [compResults, exposedFindings, d?.hosts]);

  const totalAlertsInWindow = (socData?.totals.auditEvents ?? 0) + (socData?.totals.attackEvents ?? 0);
  const overallScore = latestRun?.overallRiskScore ?? 0;

  return (
    <>
      <PageHeader
        title="SOC Command Center"
        sub="Unified continuous FinTech compliance, live attack telemetry, and asset exposure at a glance"
        right={
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center rounded-lg border border-line bg-panel p-0.5 text-xs">
              {WINDOWS.map((w) => (
                <button
                  key={w.minutes}
                  type="button"
                  onClick={() => setWindowMin(w.minutes)}
                  className={cn(
                    "rounded-md px-2 py-1 font-mono transition-colors",
                    windowMin === w.minutes ? "bg-amber-500/20 text-amber-300" : "text-muted hover:text-fg",
                  )}
                >
                  {w.label}
                </button>
              ))}
            </div>
            <LiveTag updatedAt={status.updatedAt} error={status.error} now={now} />
            <Button size="sm" variant="secondary" onClick={refreshAll}>
              <RefreshCw className="size-3.5" /> Refresh
            </Button>
          </div>
        }
      />

      {/* Live SOC Health & Telemetry Status Bar */}
      {d && (
        <div className="mb-4 flex flex-wrap items-center gap-2 text-xs">
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-emerald-300">
            <span className="size-1.5 rounded-full bg-emerald-400" />
            Brain Gateway: Online
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-emerald-300">
            <span className="size-1.5 rounded-full bg-emerald-400" />
            Assets: {onlineHosts} / {d.hosts.length} Online
          </span>
          <span
            className={cn(
              "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1",
              (socData?.totals.activeAttacks ?? 0) > 0
                ? "border-red-500/40 bg-red-500/15 text-red-300"
                : "border-blue-500/30 bg-blue-500/10 text-blue-300",
            )}
          >
            <span
              className={cn(
                "size-1.5 rounded-full",
                (socData?.totals.activeAttacks ?? 0) > 0 ? "bg-red-400 animate-ping" : "bg-blue-400",
              )}
            />
            {(socData?.totals.activeAttacks ?? 0) > 0
              ? `${socData!.totals.activeAttacks} Active Attack(s)`
              : `${socData?.totals.activeRules ?? 0} Active Gateway Block(s)`}
          </span>
        </div>
      )}

      <ErrorBanner error={status.error && `Unable to reach Sentinel: ${status.error}`} />
      <ErrorBanner error={scanErr} />

      {!d ? (
        <div className="space-y-4">
          <Skeleton className="h-12" />
          <div className="grid grid-cols-5 gap-3">
            <Skeleton className="h-24" /><Skeleton className="h-24" /><Skeleton className="h-24" /><Skeleton className="h-24" /><Skeleton className="h-24" />
          </div>
          <div className="grid grid-cols-3 gap-4"><Skeleton className="h-64 col-span-2" /><Skeleton className="h-64" /></div>
        </div>
      ) : (
        <>
          <ScanStrip scan={d.scan} onScan={scanNow} busy={scanBusy} now={now} />

          <HealthBanner hosts={d.hosts} now={now} />

          {exposedHosts.length > 0 ? (
            <div className="mb-5 flex flex-wrap items-center gap-3 rounded-xl border border-red-500/50 bg-gradient-to-r from-red-950/80 to-red-950/20 px-5 py-4">
              <AlertOctagon className="size-7 shrink-0 text-red-400" />
              <div className="min-w-0 flex-1">
                <div className="font-display text-lg text-white">
                  {exposedLabel}{exposedHosts.length === 1 ? " detected on " : ` detected on ${exposedHosts.length} assets: `}
                  <span className="text-red-300">{exposedHosts.map(hostName).join(", ")}</span>
                </div>
                <div className="text-sm text-red-100/80">
                  {[...new Set(exposedFindings.map((f) => f.cveId))].join(", ")} · Verified against installed build and network reachability.
                </div>
              </div>
              {exposedFindings.some((f) => f.inKev) && <KevBadge className="text-xs" />}
              <Link href={`/findings/${exposedFindings[0]!.id}`}><Button variant="danger">Investigate</Button></Link>
            </div>
          ) : unassessable(d.hosts).length > 0 ? (
            <div className="mb-5 flex items-center gap-3 rounded-xl border border-slate-500/40 bg-slate-900/60 px-5 py-3.5">
              <AlertOctagon className="size-6 text-slate-400" />
              <div className="text-sm">
                <span className="font-semibold text-white">Exposure cannot be confirmed for {unassessable(d.hosts).map((h) => h.name).join(", ")}.</span>{" "}
                <span className="text-muted">No exposure is known on the servers that are reporting.</span>
              </div>
            </div>
          ) : null}

          {/* Row 0: 5 SOC KPI Cards */}
          <div className="mb-5 grid grid-cols-2 gap-3 lg:grid-cols-5">
            <KpiCard
              label="Total SOC Events"
              value={totalAlertsInWindow}
              sub={`${socData?.totals.attackEvents ?? 0} gateway attacks · ${socData?.totals.auditEvents ?? 0} audit logs`}
              icon={<Activity className="size-4 text-orange-400" />}
              href="/events"
            />
            <KpiCard
              label="Critical Issues"
              value={sevCounts.critical}
              tone={sevCounts.critical > 0 ? "text-red-400" : "text-emerald-400"}
              sub={`${latestRun?.totals["Non-Compliant"] ?? 0} Non-Compliant · ${d.totals.exposed} Exposed CVEs`}
              icon={<AlertOctagon className="size-4 text-red-400" />}
              href="/compliance"
            />
            <KpiCard
              label="High Risk Items"
              value={sevCounts.high}
              tone={sevCounts.high > 0 ? "text-orange-400" : "text-dim"}
              sub={`${d.totals.vulnerable_not_exposed} unreachable CVEs · High controls`}
              icon={<ShieldAlert className="size-4 text-orange-400" />}
              href="/findings"
            />
            <KpiCard
              label="Active Assets"
              value={`${onlineHosts} / ${d.hosts.length}`}
              tone={onlineHosts === d.hosts.length ? "text-emerald-400" : "text-amber-400"}
              sub={`${offlineHosts} disconnected · ${d.pendingActions} pending action(s)`}
              icon={<Server className="size-4 text-emerald-400" />}
              href="/hosts"
            />
            <KpiCard
              label="Overall Risk Score"
              value={`${overallScore.toFixed(1)}`}
              tone={overallScore >= 75 ? "text-red-400" : overallScore >= 50 ? "text-amber-300" : "text-emerald-400"}
              sub={`IT ${(latestRun?.generalItRiskScore ?? 0).toFixed(1)} · FinTech ${(latestRun?.fintechRiskScore ?? 0).toFixed(1)}`}
              icon={<ShieldCheck className="size-4 text-blue-400" />}
              href="/compliance"
            />
          </div>

          {/* Row 1: Primary Trend Area Graph + Severity Breakdown */}
          <div className="mb-5 grid gap-4 xl:grid-cols-3">
            <Card className="xl:col-span-2">
              <CardHeader
                title={trendView === "volume" ? "Alert & Audit Event Volume" : "Compliance Risk Score Evolution"}
                sub={
                  trendView === "volume"
                    ? `Gateway attack + SOC audit volume across ${WINDOWS.find((w) => w.minutes === windowMin)?.label ?? `${windowMin}m`} window`
                    : `Overall vs General IT (ISO/NIST) vs FinTech (FATF) risk across last ${chronoRuns.length} runs`
                }
                right={
                  <div className="flex items-center gap-1 rounded-lg border border-line bg-bg p-0.5 text-xs">
                    <button
                      type="button"
                      onClick={() => setTrendView("volume")}
                      className={cn(
                        "rounded px-2.5 py-1 transition-colors",
                        trendView === "volume" ? "bg-orange-500/20 text-orange-300" : "text-muted hover:text-fg",
                      )}
                    >
                      Alert Volume
                    </button>
                    <button
                      type="button"
                      onClick={() => setTrendView("risk")}
                      className={cn(
                        "rounded px-2.5 py-1 transition-colors",
                        trendView === "risk" ? "bg-blue-500/20 text-blue-300" : "text-muted hover:text-fg",
                      )}
                    >
                      Risk Evolution
                    </button>
                  </div>
                }
              />
              <div className="p-4">
                {trendView === "volume" ? (
                  <SmoothAreaChart
                    labels={timeLabels}
                    series={[
                      {
                        id: "soc-volume",
                        label: "Total SOC Events",
                        color: "#f97316",
                        values: (socData?.timeline ?? []).map((b) => b.total),
                      },
                      {
                        id: "soc-attacks",
                        label: "Gateway Attacks",
                        color: "#ef4444",
                        values: (socData?.timeline ?? []).map((b) => b.flagged + b.mitigated),
                      },
                    ]}
                  />
                ) : (
                  <SmoothAreaChart
                    labels={runLabels}
                    maxY={100}
                    unit="%"
                    emptyText="Run a Mode A or Mode B assessment on /compliance to track risk reduction over time."
                    series={[
                      {
                        id: "risk-overall",
                        label: "Overall Risk",
                        color: "#f97316",
                        values: chronoRuns.map((r) => r.overallRiskScore),
                      },
                      {
                        id: "risk-it",
                        label: "General IT (ISO/NIST)",
                        color: "#3b82f6",
                        values: chronoRuns.map((r) => r.generalItRiskScore),
                      },
                      {
                        id: "risk-ft",
                        label: "FinTech (FATF)",
                        color: "#a855f7",
                        values: chronoRuns.map((r) => r.fintechRiskScore),
                      },
                    ]}
                  />
                )}
              </div>
            </Card>

            <Card>
              <CardHeader
                title="Severity Breakdown"
                sub="Controls & CVE exposure across environment"
                right={<Link href="/compliance" className="text-xs text-blue-400 hover:underline">Compliance →</Link>}
              />
              <div className="p-4">
                <SeverityBreakdownBars rows={severityRows} />
              </div>
            </Card>
          </div>

          {/* Row 2: Gateway Blocked vs Flagged Over Time + Attack Vector Donut */}
          <div className="mb-5 grid gap-4 xl:grid-cols-3">
            <Card className="xl:col-span-2">
              <CardHeader
                title="Gateway Traffic: Flagged vs Mitigated Over Time"
                sub="Live /bank/* attack attempts vs Bormo-blocked & contained events"
                right={
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <Badge tone="green">Mitigated: {socData?.totals.mitigatedAttacks ?? 0}</Badge>
                    <Badge tone={(socData?.totals.activeAttacks ?? 0) > 0 ? "red" : "gray"}>
                      Flagged: {socData?.totals.activeAttacks ?? 0}
                    </Badge>
                    <Badge tone="blue">Rules: {socData?.totals.activeRules ?? 0}</Badge>
                  </div>
                }
              />
              <div className="p-4">
                <SmoothAreaChart
                  labels={timeLabels}
                  series={[
                    {
                      id: "gw-flagged",
                      label: "Flagged / Active Attacks",
                      color: "#ef4444",
                      values: (socData?.timeline ?? []).map((b) => b.flagged),
                    },
                    {
                      id: "gw-mitigated",
                      label: "Mitigated / Blocked",
                      color: "#10b981",
                      values: (socData?.timeline ?? []).map((b) => b.mitigated),
                    },
                  ]}
                />
              </div>
            </Card>

            <Card>
              <CardHeader
                title={
                  (socData?.vectorBreakdown.length ?? 0) > 0
                    ? "Top Attack Vectors"
                    : "Compliance Control Posture"
                }
                sub={
                  (socData?.vectorBreakdown.length ?? 0) > 0
                    ? "Mapped gateway attack vectors & controls"
                    : "ISO 27001, NIST CSF & FATF status split"
                }
              />
              <div className="space-y-4 p-4">
                <DonutDistributionChart
                  slices={donutSlices}
                  centerValue={
                    (socData?.vectorBreakdown.length ?? 0) > 0
                      ? socData?.totals.attackEvents ?? 0
                      : compResults.length
                  }
                  centerLabel={(socData?.vectorBreakdown.length ?? 0) > 0 ? "Attacks" : "Controls"}
                />
                <div className="border-t border-line pt-3">
                  <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-dim">
                    Gateway Verdicts
                  </div>
                  <SeverityBreakdownBars
                    rows={[
                      {
                        label: "Blocked / Mitigated",
                        count: socData?.totals.mitigatedAttacks ?? 0,
                        color: "#10b981",
                        dotClass: "bg-emerald-400",
                        href: "/compliance",
                      },
                      {
                        label: "Unmitigated / Flagged",
                        count: socData?.totals.activeAttacks ?? 0,
                        color: "#ef4444",
                        dotClass: "bg-red-500",
                        href: "/compliance",
                      },
                      {
                        label: "Active Enforcement Rules",
                        count: socData?.totals.activeRules ?? 0,
                        color: "#3b82f6",
                        dotClass: "bg-blue-400",
                        href: "/compliance",
                      },
                    ]}
                  />
                </div>
              </div>
            </Card>
          </div>

          {/* Row 3: Triage Queue & Asset Health / Recent Activity */}
          <div className="mb-6 grid gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
            <Card>
              <CardHeader
                title="Priority Triage Queue"
                sub="Non-compliant FinTech/IT controls and exposed vulnerabilities ranked by risk score"
                right={<Link href="/compliance" className="text-xs text-blue-400 hover:underline">Remediate in Compliance →</Link>}
              />
              {triageItems.length === 0 ? (
                <div className="p-6 text-center text-sm text-muted">
                  All compliance controls are Compliant and zero exposed CVEs detected.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-line bg-white/[0.02] text-[11px] uppercase tracking-wider text-dim">
                      <tr>
                        <th className="px-4 py-2.5">Score</th>
                        <th className="px-3 py-2.5">Severity</th>
                        <th className="px-3 py-2.5">Scope</th>
                        <th className="px-3 py-2.5">Control / Finding</th>
                        <th className="px-3 py-2.5">Affected Entity</th>
                        <th className="px-4 py-2.5 text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/5">
                      {triageItems.map((item) => (
                        <tr key={item.id} className="hover:bg-white/[0.02]">
                          <td className="px-4 py-2.5 font-mono font-bold text-white">{item.score.toFixed(1)}</td>
                          <td className="px-3 py-2.5">
                            <Badge
                              tone={
                                item.severity === "Critical" || item.severity === "CRITICAL"
                                  ? "red"
                                  : item.severity === "High" || item.severity === "HIGH"
                                  ? "amber"
                                  : "blue"
                              }
                            >
                              {item.severity}
                            </Badge>
                          </td>
                          <td className="px-3 py-2.5 font-mono text-muted">{item.kind}</td>
                          <td className="max-w-xs truncate px-3 py-2.5 font-medium text-fg">{item.title}</td>
                          <td className="max-w-[180px] truncate px-3 py-2.5 font-mono text-muted">{item.target}</td>
                          <td className="px-4 py-2.5 text-right">
                            <Link href={item.href} className="inline-flex items-center gap-1 text-blue-400 hover:underline">
                              Open <ArrowUpRight className="size-3" />
                            </Link>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>

            <Card className="h-fit">
              <CardHeader
                title="Recent Activity"
                icon={<Activity className="size-4 text-blue-400" />}
                right={<Link href="/events" className="text-xs text-blue-400 hover:underline">View audit log</Link>}
              />
              <div className="max-h-[420px] overflow-y-auto">
                <ActivityFeed events={d.recentEvents} now={now} />
              </div>
            </Card>
          </div>

          {/* Monitored Hosts Grid */}
          <div className="mb-2 flex items-center justify-between">
            <h2 className="font-display text-sm uppercase tracking-wider text-muted">Monitored Assets ({d.hosts.length})</h2>
            <Link href="/hosts" className="text-xs text-blue-400 hover:underline">Manage assets →</Link>
          </div>
          <div className="mb-6 grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            {d.hosts.map((h) => <HostCard key={h.id} host={h} now={now} />)}
            {d.hosts.length === 0 && (
              <Empty className="col-span-full">
                No assets enrolled. Add an asset in <Link className="text-blue-400 underline" href="/settings">Settings</Link>.
              </Empty>
            )}
          </div>

          {/* Recent CVE Detections */}
          <section>
            <div className="mb-2 flex items-center gap-2">
              <ScanLine className="size-4 text-blue-400" />
              <h2 className="font-display text-sm uppercase tracking-wider text-muted">Recent CVE Detections</h2>
            </div>
            {groups.length === 0 ? (
              <Empty>No recent detections. When a new CVE is published, every affected asset and Sentinel&apos;s assessment appear here.</Empty>
            ) : (
              <div className="space-y-4">
                {groups.slice(0, 3).map((g) => <ContrastTable key={g.cveIds.join()} group={g} hosts={d.hosts} />)}
                {groups.length > 3 && (
                  <Link href="/findings" className="text-sm text-blue-400 hover:underline">
                    +{groups.length - 3} more CVE groups in Findings →
                  </Link>
                )}
              </div>
            )}
          </section>
        </>
      )}
    </>
  );
}
