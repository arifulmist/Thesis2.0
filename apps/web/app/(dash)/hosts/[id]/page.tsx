"use client";

import Link from "next/link";
import { use, useState } from "react";
import type { AuditEvent, HostDetailResponse } from "@prohori/shared";
import { Cpu, Database, Lock, Network, Package, ScrollText, Server, Settings2, ShieldBan, Users } from "lucide-react";
import { Badge, Card, CardHeader, Empty, ErrorBanner, Input, KV, KevBadge, LiveTag, PageHeader, PriorityBadge, Skeleton, StatusPill } from "@/components/ui";
import { useNow, usePoll } from "@/lib/api";
import { HealthPanel } from "@/components/host-health";
import { sortFindings } from "@/lib/format";
import { cn, fmtDate, relTime } from "@/lib/utils";

interface HostLogsResponse {
  hostId: string;
  hostName: string;
  auditEvents: AuditEvent[];
  banking: {
    source: string;
    baseUrl: string;
    clientsCount: number;
    transactions: {
      id: string;
      clientId: string;
      type: string;
      amount: number;
      currency: string;
      timestamp: string;
      auditRef: string | null;
      amlAlertGenerated: boolean;
    }[];
    employees: {
      id: string;
      username: string;
      role: string;
      active: boolean;
      consecutiveFailedLogins: number;
      locked: boolean;
      lastLoginAt: string;
    }[];
    auditCommands: {
      id: string;
      actionName: string;
      entityId: string;
      makerId: string | null;
      checkerId: string | null;
      highValue: boolean;
      timestamp: string;
    }[];
    securityAudit: {
      frontendUrl: string;
      backendUrl: string;
      tlsEnabled: boolean;
      authBoundaryEnforced: boolean;
      findings: { controlId: string; issue: string; severity: string; recommendation: string }[];
    } | null;
  } | null;
}

export default function HostPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const now = useNow();
  const { data, error, updatedAt } = usePoll<HostDetailResponse>(`/hosts/${encodeURIComponent(id)}`, 5000);
  const [tab, setTab] = useState<"inventory" | "logs">("inventory");
  const logs = usePoll<HostLogsResponse>(tab === "logs" ? `/hosts/${encodeURIComponent(id)}/logs` : null, 8000);
  const [q, setQ] = useState("");
  const h = data?.host;
  const inv = data?.inventory;
  const pkgs = (inv?.packages ?? []).filter((p) => !q || `${p.name} ${p.version} ${p.source}`.toLowerCase().includes(q.toLowerCase()));
  const closedPorts = inv?.firewall?.closedPorts ?? [];
  const isBlocked = (port: number, proto: string) => closedPorts.some((r) => r.port === port && r.protocol === proto);
  const findings = (data?.findings ?? []).filter((f) => f.status !== "not_affected").sort(sortFindings);
  const configEntries = Object.entries(inv?.config ?? {}).sort(([a], [b]) => a.localeCompare(b));

  return (
    <>
      <PageHeader
        title={h?.name ?? id}
        icon={<Server className="size-6 text-blue-400" />}
        sub={h ? <span className="font-mono">{h.id} · {h.os ?? "Unknown OS"} · {h.status === "online" ? "Online" : "Offline"} · Last seen {relTime(h.lastSeen, now)}</span> : undefined}
        right={<LiveTag updatedAt={updatedAt} error={error} now={now} />}
      />
      <ErrorBanner error={error} />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => setTab("inventory")}
          className={cn(
            "inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors",
            tab === "inventory" ? "bg-blue-500/20 text-white ring-1 ring-blue-500/40" : "bg-panel text-muted hover:text-fg",
          )}
        >
          <Server className="size-3.5" /> Inventory &amp; Findings
        </button>
        <button
          type="button"
          onClick={() => setTab("logs")}
          className={cn(
            "inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition-colors",
            tab === "logs" ? "bg-blue-500/20 text-white ring-1 ring-blue-500/40" : "bg-panel text-muted hover:text-fg",
          )}
        >
          <ScrollText className="size-3.5" /> Audits &amp; Bank Logs
        </button>
      </div>

      {tab === "logs" ? (
        <div className="space-y-5">
          {!logs.data ? (
            <Skeleton className="h-64" />
          ) : (
            <>
              <Card>
                <CardHeader
                  title={`Asset Audit Events (${logs.data.auditEvents.length})`}
                  icon={<ScrollText className="size-4 text-blue-400" />}
                  sub={`Events logged by Prohori for ${logs.data.hostName}`}
                />
                {logs.data.auditEvents.length === 0 ? (
                  <div className="p-4 text-sm text-muted">No asset-specific audit events recorded yet.</div>
                ) : (
                  <div className="max-h-72 overflow-y-auto divide-y divide-line/60">
                    {logs.data.auditEvents.map((ev) => (
                      <div key={ev.id} className="flex flex-wrap items-center gap-3 px-4 py-2 text-xs">
                        <span className="font-mono text-dim">{fmtDate(ev.at)}</span>
                        <Badge tone={ev.kind === "error" ? "red" : "blue"}>{ev.kind}</Badge>
                        <span className="flex-1 text-fg">{ev.message}</span>
                        <span className="font-mono text-muted">{ev.actor}</span>
                      </div>
                    ))}
                  </div>
                )}
              </Card>

              {logs.data.banking && (
                <>
                  {logs.data.banking.securityAudit && (
                    <Card>
                      <CardHeader
                        title="Live Bank Security Policy Audit"
                        icon={<Lock className="size-4 text-amber-400" />}
                        sub={`${logs.data.banking.securityAudit.frontendUrl} · ${logs.data.banking.securityAudit.backendUrl}`}
                      />
                      <div className="space-y-2 p-4 text-xs">
                        {logs.data.banking.securityAudit.findings.length === 0 ? (
                          <div className="text-emerald-300">No missing HTTP/TLS security policy headers detected.</div>
                        ) : (
                          logs.data.banking.securityAudit.findings.map((f, i) => (
                            <div key={i} className="rounded-lg border border-line bg-bg p-2.5">
                              <div className="font-semibold text-amber-300">[{f.controlId}] {f.issue}</div>
                              <div className="mt-0.5 text-muted">Fix: {f.recommendation}</div>
                            </div>
                          ))
                        )}
                      </div>
                    </Card>
                  )}

                  <Card>
                    <CardHeader
                      title={`Bank Transaction Logs (${logs.data.banking.transactions.length})`}
                      icon={<Database className="size-4 text-blue-400" />}
                      sub={`Source: ${logs.data.banking.source} (${logs.data.banking.clientsCount} clients)`}
                    />
                    <div className="max-h-80 overflow-y-auto">
                      <table className="w-full text-xs">
                        <thead className="sticky top-0 bg-panel text-left text-[11px] uppercase tracking-wider text-dim">
                          <tr>
                            <th className="px-4 py-2">Ref / ID</th>
                            <th className="px-4 py-2">Client</th>
                            <th className="px-4 py-2">Type</th>
                            <th className="px-4 py-2">Amount</th>
                            <th className="px-4 py-2">AML Alert</th>
                            <th className="px-4 py-2">Timestamp</th>
                          </tr>
                        </thead>
                        <tbody>
                          {logs.data.banking.transactions.map((t) => (
                            <tr key={t.id} className="border-t border-line/60 font-mono">
                              <td className="px-4 py-1.5 text-fg">{t.auditRef ?? t.id}</td>
                              <td className="px-4 py-1.5 text-muted">{t.clientId}</td>
                              <td className="px-4 py-1.5 text-muted">{t.type}</td>
                              <td className="px-4 py-1.5 text-white">{t.amount.toLocaleString()} {t.currency}</td>
                              <td className="px-4 py-1.5">
                                <Badge tone={t.amlAlertGenerated ? "amber" : "gray"}>
                                  {t.amlAlertGenerated ? "Flagged" : "Cleared"}
                                </Badge>
                              </td>
                              <td className="px-4 py-1.5 text-dim">{fmtDate(t.timestamp)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </Card>

                  <Card>
                    <CardHeader
                      title={`Bank Auth & User Logs (${logs.data.banking.employees.length})`}
                      icon={<Users className="size-4 text-blue-400" />}
                      sub="Staff/user roles, failed login counts, and lock status"
                    />
                    <div className="max-h-72 overflow-y-auto">
                      <table className="w-full text-xs">
                        <thead className="sticky top-0 bg-panel text-left text-[11px] uppercase tracking-wider text-dim">
                          <tr>
                            <th className="px-4 py-2">User ID</th>
                            <th className="px-4 py-2">Account</th>
                            <th className="px-4 py-2">Role</th>
                            <th className="px-4 py-2">Failed Logins</th>
                            <th className="px-4 py-2">Last Login</th>
                          </tr>
                        </thead>
                        <tbody>
                          {logs.data.banking.employees.map((e) => (
                            <tr key={e.id} className="border-t border-line/60 font-mono">
                              <td className="px-4 py-1.5 text-fg">{e.id}</td>
                              <td className="px-4 py-1.5 font-sans text-fg">{e.username}</td>
                              <td className="px-4 py-1.5 text-muted">{e.role}</td>
                              <td className={cn("px-4 py-1.5", e.consecutiveFailedLogins > 3 ? "text-amber-300 font-bold" : "text-muted")}>
                                {e.consecutiveFailedLogins} {e.locked ? "(locked)" : ""}
                              </td>
                              <td className="px-4 py-1.5 text-dim">{fmtDate(e.lastLoginAt)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </Card>
                </>
              )}
            </>
          )}
        </div>
      ) : !data ? (
        <Skeleton className="h-96" />
      ) : (
        <div className="space-y-5">
          {h && <HealthPanel host={h} now={now} />}
          <Card>
            <CardHeader title={`Findings (${findings.length})`} />
            {findings.length === 0 ? (
              <div className="p-4 text-sm text-muted">No open findings for this asset.</div>
            ) : (
              <table className="w-full text-sm">
                <tbody>
                  {findings.map((f) => (
                    <tr key={f.id} className="border-t border-line/60 first:border-0 hover:bg-panel-2/50">
                      <td className="px-4 py-2"><PriorityBadge priority={f.priority} /></td>
                      <td className="px-4 py-2"><StatusPill status={f.status} /></td>
                      <td className="px-4 py-2"><Link href={`/findings/${f.id}`} className="font-mono font-semibold text-white hover:underline">{f.cveId}</Link> {f.inKev && <KevBadge className="ml-1" />}</td>
                      <td className="px-4 py-2 text-muted">{f.title}</td>
                      <td className="px-4 py-2 font-mono text-xs">{f.package ? `${f.package.name} ${f.package.installedVersion}` : ""}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>

          {!inv ? (
            <Empty>No inventory received from this asset.</Empty>
          ) : (
            <>
              <div className="grid gap-5 lg:grid-cols-2">
                <Card>
                  <CardHeader title="System" icon={<Cpu className="size-4 text-blue-400" />} sub={`Inventory collected ${relTime(inv.collectedAt, now)} (${fmtDate(inv.collectedAt)})`} />
                  <div className="px-4 py-2">
                    <KV k="Hostname" v={inv.hostname} />
                    <KV k="OS" v={`${inv.os.name} ${inv.os.version}`} />
                    <KV k="Codename" v={inv.os.codename} />
                    <KV k="Platform" v={inv.os.platform} />
                    <KV k="Daemon" v={h?.daemonVersion ?? "—"} />
                    <KV k="Packages" v={String(inv.packages.length)} />
                    <KV k="Processes" v={String(inv.processes.length)} />
                  </div>
                </Card>
                <Card>
                  <CardHeader title="Listening Ports" icon={<Network className="size-4 text-blue-400" />} sub="Network exposure as reported by osquery" />
                  {inv.listeningPorts.length === 0 ? (
                    <div className="p-4 text-sm text-emerald-300">No network listeners. No network attack surface.</div>
                  ) : (
                    <table className="w-full text-sm">
                      <thead className="text-left text-[11px] uppercase tracking-wider text-dim"><tr><th className="px-4 py-2">Address</th><th className="px-4 py-2">Protocol</th><th className="px-4 py-2">Process</th><th className="px-4 py-2">PID</th></tr></thead>
                      <tbody>
                        {inv.listeningPorts.map((p, i) => {
                          const pub = !["127.0.0.1", "::1"].includes(p.address);
                          return (
                            <tr key={i} className="border-t border-line/60 font-mono text-xs">
                              <td className={cn("px-4 py-1.5", isBlocked(p.port, p.protocol) ? "text-muted line-through" : pub ? "text-amber-300" : "text-muted")}>
                                {p.address}:{p.port}
                                {isBlocked(p.port, p.protocol) && <Badge tone="blue" className="ml-2 font-sans no-underline"><Lock className="size-3" /> Blocked by firewall</Badge>}
                              </td>
                              <td className="px-4 py-1.5 text-muted">{p.protocol}</td>
                              <td className="px-4 py-1.5">{p.process}</td>
                              <td className="px-4 py-1.5 text-dim">{p.pid}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  )}
                </Card>
              </div>

              <Card>
                <CardHeader
                  title="Firewall"
                  icon={<ShieldBan className="size-4 text-blue-400" />}
                  sub="Ports closed by Sentinel-managed containment rules, approved by an administrator"
                  right={inv.firewall?.available ? <Badge tone="green">Firewall tooling available</Badge> : <Badge tone="gray">Firewall tooling unavailable</Badge>}
                />
                {closedPorts.length === 0 ? (
                  <div className="p-4 text-sm text-muted">No ports closed by Sentinel.</div>
                ) : (
                  <table className="w-full text-sm">
                    <thead className="text-left text-[11px] uppercase tracking-wider text-dim"><tr><th className="px-4 py-2">Port</th><th className="px-4 py-2">State</th><th className="px-4 py-2">Managed By</th><th className="px-4 py-2">Action</th></tr></thead>
                    <tbody>
                      {closedPorts.map((r) => (
                        <tr key={`${r.port}/${r.protocol}`} className="border-t border-line/60 text-xs">
                          <td className="px-4 py-1.5 font-mono"><Lock className="mr-1 inline size-3 text-blue-300" />{r.port}/{r.protocol}</td>
                          <td className="px-4 py-1.5"><Badge tone="blue">{r.state}</Badge></td>
                          <td className="px-4 py-1.5 text-muted">{r.managedBy}</td>
                          <td className="px-4 py-1.5">{r.actionId ? <Link href="/approvals" className="font-mono text-blue-400 hover:underline">{r.actionId}</Link> : <span className="text-dim">—</span>}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </Card>

              <Card>
                <CardHeader title="Configuration" icon={<Settings2 className="size-4 text-blue-400" />} />
                <div className="px-4 py-2">
                  {configEntries.length === 0 ? <div className="py-2 text-sm text-muted">No configuration values reported.</div> : configEntries.map(([k, v]) => <KV key={k} k={<span className="font-mono text-xs" title={k}>{k}</span>} v={v} />)}
                </div>
              </Card>

              <Card>
                <CardHeader
                  title={`Installed Packages (${inv.packages.length})`}
                  icon={<Package className="size-4 text-blue-400" />}
                  right={<Input placeholder="Filter, e.g. php" value={q} onChange={(e) => setQ(e.target.value)} className="h-8 w-56 text-xs" />}
                />
                <div className="max-h-[480px] overflow-y-auto">
                  <table className="w-full text-sm">
                    <thead className="sticky top-0 bg-panel text-left text-[11px] uppercase tracking-wider text-dim"><tr><th className="px-4 py-2">Package</th><th className="px-4 py-2">Version</th><th className="px-4 py-2">Source</th><th className="px-4 py-2">Arch</th></tr></thead>
                    <tbody>
                      {pkgs.slice(0, 500).map((p) => (
                        <tr key={`${p.name}:${p.arch}`} className="border-t border-line/50 font-mono text-xs">
                          <td className="px-4 py-1">{p.name}</td>
                          <td className="px-4 py-1 text-fg">{p.version}</td>
                          <td className="px-4 py-1 text-muted">{p.source}</td>
                          <td className="px-4 py-1 text-dim">{p.arch}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {pkgs.length > 500 && <div className="p-3 text-center text-xs text-muted">Showing 500 of {pkgs.length}. Refine the filter to narrow results.</div>}
                  {pkgs.length === 0 && <div className="p-4 text-center text-sm text-muted">No packages match.</div>}
                </div>
              </Card>
            </>
          )}
        </div>
      )}
    </>
  );
}
