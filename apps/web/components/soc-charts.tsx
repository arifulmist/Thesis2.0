"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { cn } from "@/lib/utils";

export interface ChartSeries {
  id: string;
  label: string;
  color: string;
  values: number[];
}

function buildSmoothPath(pts: { x: number; y: number }[]): string {
  if (pts.length === 0) return "";
  if (pts.length === 1) return `M ${pts[0]!.x.toFixed(1)} ${pts[0]!.y.toFixed(1)}`;
  let d = `M ${pts[0]!.x.toFixed(1)} ${pts[0]!.y.toFixed(1)}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[Math.max(0, i - 1)]!;
    const p1 = pts[i]!;
    const p2 = pts[i + 1]!;
    const p3 = pts[Math.min(pts.length - 1, i + 2)]!;
    const cp1x = p1.x + (p2.x - p0.x) / 6;
    const cp1y = p1.y + (p2.y - p0.y) / 6;
    const cp2x = p2.x - (p3.x - p1.x) / 6;
    const cp2y = p2.y - (p3.y - p1.y) / 6;
    d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
  }
  return d;
}

export function SmoothAreaChart({
  labels,
  series,
  maxY: fixedMaxY,
  unit = "",
  height = 220,
  emptyText = "Waiting for telemetry samples...",
}: {
  labels: string[];
  series: ChartSeries[];
  maxY?: number;
  unit?: string;
  height?: number;
  emptyText?: string;
}) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const count = labels.length;
  const W = 680;
  const H = height;
  const padL = 38;
  const padR = 14;
  const padT = 14;
  const padB = 28;
  const plotW = W - padL - padR;
  const plotH = H - padT - padB;

  const computedMax = useMemo(() => {
    if (fixedMaxY !== undefined) return Math.max(1, fixedMaxY);
    let m = 0;
    for (const s of series) {
      for (const v of s.values) if (v > m) m = v;
    }
    if (m <= 0) return 5;
    if (m <= 5) return 5;
    return Math.ceil(m * 1.15);
  }, [fixedMaxY, series]);

  if (count === 0) {
    return (
      <div className="flex items-center justify-center text-xs text-muted" style={{ height }}>
        {emptyText}
      </div>
    );
  }

  const xAt = (i: number) => (count === 1 ? padL + plotW / 2 : padL + (i / (count - 1)) * plotW);
  const yAt = (val: number) => padT + plotH - Math.min(1, Math.max(0, val / computedMax)) * plotH;
  const gridTicks = [0, 0.25, 0.5, 0.75, 1];
  const labelStride = count > 8 ? 2 : 1;

  return (
    <div className="relative select-none">
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full overflow-visible" style={{ height }}>
        <defs>
          {series.map((s) => (
            <linearGradient key={s.id} id={`grad-${s.id}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={s.color} stopOpacity="0.34" />
              <stop offset="100%" stopColor={s.color} stopOpacity="0.02" />
            </linearGradient>
          ))}
        </defs>

        {gridTicks.map((t) => {
          const y = padT + plotH * (1 - t);
          const v = Math.round(computedMax * t);
          return (
            <g key={t}>
              <line x1={padL} y1={y} x2={W - padR} y2={y} stroke="rgba(148,163,184,0.12)" strokeDasharray="3 3" />
              <text x={padL - 8} y={y + 3.5} textAnchor="end" className="fill-slate-500 font-mono text-[10px]">
                {v}{unit}
              </text>
            </g>
          );
        })}

        {series.map((s) => {
          const pts = s.values.map((v, i) => ({ x: xAt(i), y: yAt(v) }));
          const linePath = buildSmoothPath(pts);
          const areaPath =
            pts.length > 0
              ? `${linePath} L ${pts[pts.length - 1]!.x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${pts[0]!.x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`
              : "";
          return (
            <g key={s.id}>
              {areaPath && <path d={areaPath} fill={`url(#grad-${s.id})`} />}
              {linePath && <path d={linePath} fill="none" stroke={s.color} strokeWidth="2.2" strokeLinecap="round" />}
            </g>
          );
        })}

        {labels.map((lbl, i) =>
          i % labelStride === 0 || i === count - 1 ? (
            <text key={i} x={xAt(i)} y={H - 8} textAnchor="middle" className="fill-slate-500 font-mono text-[10px]">
              {lbl}
            </text>
          ) : null,
        )}

        {hoverIdx !== null && hoverIdx < count && (
          <g>
            <line
              x1={xAt(hoverIdx)}
              y1={padT}
              x2={xAt(hoverIdx)}
              y2={padT + plotH}
              stroke="rgba(226,232,240,0.35)"
              strokeDasharray="3 3"
            />
            {series.map((s) => (
              <circle
                key={s.id}
                cx={xAt(hoverIdx)}
                cy={yAt(s.values[hoverIdx] ?? 0)}
                r="4"
                fill={s.color}
                stroke="#0b1017"
                strokeWidth="1.5"
              />
            ))}
          </g>
        )}

        {/* Invisible hover columns for crisp pointer tracking */}
        {labels.map((_, i) => {
          const colW = count === 1 ? plotW : plotW / (count - 1);
          const x = xAt(i) - colW / 2;
          return (
            <rect
              key={i}
              x={Math.max(padL, x)}
              y={padT}
              width={colW}
              height={plotH}
              fill="transparent"
              onMouseEnter={() => setHoverIdx(i)}
              onMouseLeave={() => setHoverIdx(null)}
            />
          );
        })}
      </svg>

      {hoverIdx !== null && hoverIdx < count && (
        <div
          className="pointer-events-none absolute top-2 z-10 rounded-lg border border-line-2 bg-[#0b1017]/95 px-2.5 py-1.5 text-[11px] shadow-lg"
          style={{
            left: hoverIdx > count * 0.65 ? undefined : `${Math.min(72, Math.max(8, (hoverIdx / Math.max(1, count - 1)) * 80))}%`,
            right: hoverIdx > count * 0.65 ? "12px" : undefined,
          }}
        >
          <div className="mb-1 font-mono font-semibold text-white">{labels[hoverIdx]}</div>
          {series.map((s) => (
            <div key={s.id} className="flex items-center justify-between gap-4">
              <span className="flex items-center gap-1.5 text-slate-300">
                <span className="size-2 rounded-full" style={{ backgroundColor: s.color }} />
                {s.label}
              </span>
              <span className="font-mono font-semibold text-white">
                {(s.values[hoverIdx] ?? 0).toFixed(unit === "%" ? 1 : 0)}{unit}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export interface BreakdownRow {
  label: string;
  count: number;
  color: string;
  dotClass: string;
  href?: string;
}

export function SeverityBreakdownBars({ rows }: { rows: BreakdownRow[] }) {
  const total = rows.reduce((s, r) => s + r.count, 0);
  const max = Math.max(1, ...rows.map((r) => r.count));

  return (
    <div className="space-y-3.5">
      {rows.map((r) => {
        const pct = total > 0 ? Math.round((r.count / total) * 100) : 0;
        const barPct = Math.max(r.count > 0 ? 4 : 0, Math.round((r.count / max) * 100));
        const inner = (
          <div className="group space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="flex items-center gap-2 font-medium text-fg group-hover:text-white">
                <span className={cn("size-2 rounded-full", r.dotClass)} />
                {r.label}
              </span>
              <span className="font-mono text-muted">
                <strong className="text-white">{r.count}</strong> · {pct}%
              </span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-white/5">
              <div
                className="h-full rounded-full transition-all duration-500"
                style={{ width: `${barPct}%`, backgroundColor: r.color }}
              />
            </div>
          </div>
        );
        return r.href ? (
          <Link key={r.label} href={r.href} className="block rounded-md px-1 py-0.5 hover:bg-white/[0.03]">
            {inner}
          </Link>
        ) : (
          <div key={r.label} className="px-1 py-0.5">{inner}</div>
        );
      })}
    </div>
  );
}

export interface DonutSlice {
  label: string;
  sub?: string;
  value: number;
  color: string;
}

export function DonutDistributionChart({
  slices,
  centerLabel,
  centerValue,
}: {
  slices: DonutSlice[];
  centerLabel: string;
  centerValue: string | number;
}) {
  const [hovered, setHovered] = useState<number | null>(null);
  const total = slices.reduce((s, x) => s + x.value, 0);
  const r = 54;
  const C = 2 * Math.PI * r;
  let offset = 0;

  return (
    <div className="flex flex-col items-center gap-5 sm:flex-row">
      <div className="relative shrink-0">
        <svg viewBox="0 0 144 144" className="size-36 -rotate-90">
          <circle cx="72" cy="72" r={r} fill="none" stroke="rgba(148,163,184,0.12)" strokeWidth="18" />
          {total > 0 &&
            slices.map((s, idx) => {
              const frac = s.value / total;
              const dash = frac * C;
              const dashOffset = -offset;
              offset += dash;
              return (
                <circle
                  key={s.label}
                  cx="72"
                  cy="72"
                  r={r}
                  fill="none"
                  stroke={s.color}
                  strokeWidth={hovered === idx ? 21 : 18}
                  strokeDasharray={`${dash} ${C - dash}`}
                  strokeDashoffset={dashOffset}
                  className="cursor-pointer transition-all duration-200"
                  onMouseEnter={() => setHovered(idx)}
                  onMouseLeave={() => setHovered(null)}
                />
              );
            })}
        </svg>
        <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
          <div className="font-mono text-xl font-bold text-white">
            {hovered !== null ? slices[hovered]?.value ?? centerValue : centerValue}
          </div>
          <div className="max-w-[76px] truncate text-[10px] uppercase tracking-wider text-muted">
            {hovered !== null ? slices[hovered]?.label ?? centerLabel : centerLabel}
          </div>
        </div>
      </div>

      <div className="min-w-0 flex-1 space-y-2">
        {slices.map((s, idx) => {
          const pct = total > 0 ? Math.round((s.value / total) * 100) : 0;
          return (
            <div
              key={s.label}
              onMouseEnter={() => setHovered(idx)}
              onMouseLeave={() => setHovered(null)}
              className={cn(
                "flex items-center justify-between gap-2 rounded px-1.5 py-0.5 text-xs transition-colors",
                hovered === idx ? "bg-white/[0.05]" : "",
              )}
            >
              <div className="flex min-w-0 items-center gap-2">
                <span className="size-2.5 shrink-0 rounded-full" style={{ backgroundColor: s.color }} />
                <span className="truncate font-medium text-fg">{s.label}</span>
                {s.sub && <span className="hidden truncate font-mono text-[10px] text-muted sm:inline">{s.sub}</span>}
              </div>
              <span className="shrink-0 font-mono text-muted">
                <strong className="text-white">{s.value}</strong> ({pct}%)
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
