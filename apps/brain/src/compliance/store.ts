// SQLite persistence for Continuous Compliance Monitoring, Evidence Repository,
// Compliance Evaluations, and Explainable Risk Scores.
import type {
  CollectionMode,
  ComplianceControl,
  ComplianceEvaluation,
  ComplianceRunSummary,
  EvidenceRecord,
  RiskScoreRecord,
} from "@prohori/shared";
import { db } from "../db";

db.exec(`
CREATE TABLE IF NOT EXISTS compliance_controls (
  id TEXT PRIMARY KEY,
  framework TEXT NOT NULL,
  scope TEXT NOT NULL,
  framework_type TEXT NOT NULL,
  severity TEXT NOT NULL,
  data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS compliance_runs (
  run_id TEXT PRIMARY KEY,
  collection_mode TEXT NOT NULL,
  banking_source TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS compliance_runs_started ON compliance_runs(started_at DESC);

CREATE TABLE IF NOT EXISTS evidence_records (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  collection_mode TEXT NOT NULL,
  source_system TEXT NOT NULL,
  control_id TEXT NOT NULL,
  evidence_type TEXT NOT NULL,
  entity_ref TEXT,
  collected_at TEXT NOT NULL,
  sha256_hash TEXT NOT NULL,
  reliability_score REAL NOT NULL,
  data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS evidence_run_ctrl ON evidence_records(run_id, control_id);

CREATE TABLE IF NOT EXISTS compliance_evaluations (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  collection_mode TEXT NOT NULL,
  control_id TEXT NOT NULL,
  status TEXT NOT NULL,
  violation_count INTEGER NOT NULL,
  evaluated_at TEXT NOT NULL,
  data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS eval_run ON compliance_evaluations(run_id);

CREATE TABLE IF NOT EXISTS risk_scores (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  evaluation_id TEXT NOT NULL,
  control_id TEXT NOT NULL,
  score REAL NOT NULL,
  risk_level TEXT NOT NULL,
  calculated_at TEXT NOT NULL,
  data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS risk_run ON risk_scores(run_id);
`);

export function upsertControls(controls: ComplianceControl[]) {
  const stmt = db.query(`
    INSERT INTO compliance_controls(id, framework, scope, framework_type, severity, data)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      framework = excluded.framework,
      scope = excluded.scope,
      framework_type = excluded.framework_type,
      severity = excluded.severity,
      data = excluded.data
  `);
  for (const c of controls) {
    stmt.run(c.id, c.framework, c.scope, c.frameworkType, c.severity, JSON.stringify(c));
  }
}

export function listControls(filter?: { scope?: string; framework?: string }): ComplianceControl[] {
  let sql = "SELECT data FROM compliance_controls";
  const args: string[] = [];
  const clauses: string[] = [];
  if (filter?.scope) {
    clauses.push("scope = ?");
    args.push(filter.scope);
  }
  if (filter?.framework) {
    clauses.push("framework = ?");
    args.push(filter.framework);
  }
  if (clauses.length) sql += ` WHERE ${clauses.join(" AND ")}`;
  sql += " ORDER BY scope ASC, id ASC";
  return (db.query(sql).all(...args) as { data: string }[]).map((r) => JSON.parse(r.data) as ComplianceControl);
}

export function saveComplianceRun(run: ComplianceRunSummary) {
  db.query(`
    INSERT INTO compliance_runs(run_id, collection_mode, banking_source, started_at, finished_at, data)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(run_id) DO UPDATE SET finished_at = excluded.finished_at, data = excluded.data
  `).run(run.runId, run.collectionMode, run.bankingSource, run.startedAt, run.finishedAt, JSON.stringify(run));
}

export function listComplianceRuns(limit = 20): ComplianceRunSummary[] {
  return (db.query("SELECT data FROM compliance_runs ORDER BY started_at DESC LIMIT ?").all(limit) as { data: string }[])
    .map((r) => JSON.parse(r.data) as ComplianceRunSummary);
}

export function getComplianceRun(runId: string): ComplianceRunSummary | null {
  const r = db.query("SELECT data FROM compliance_runs WHERE run_id = ?").get(runId) as { data: string } | null;
  return r ? (JSON.parse(r.data) as ComplianceRunSummary) : null;
}

export function saveEvidenceRecords(records: EvidenceRecord[]) {
  const stmt = db.query(`
    INSERT INTO evidence_records(
      id, run_id, collection_mode, source_system, control_id, evidence_type,
      entity_ref, collected_at, sha256_hash, reliability_score, data
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET data = excluded.data
  `);
  for (const e of records) {
    stmt.run(
      e.id, e.runId, e.collectionMode, e.sourceSystem, e.controlId, e.evidenceType,
      e.entityRef, e.collectedAt, e.sha256Hash, e.reliabilityScore, JSON.stringify(e),
    );
  }
}

export function listEvidenceForRun(runId: string, controlId?: string): EvidenceRecord[] {
  const rows = controlId
    ? (db.query("SELECT data FROM evidence_records WHERE run_id = ? AND control_id = ? ORDER BY collected_at ASC").all(runId, controlId) as { data: string }[])
    : (db.query("SELECT data FROM evidence_records WHERE run_id = ? ORDER BY control_id ASC, collected_at ASC").all(runId) as { data: string }[]);
  return rows.map((r) => JSON.parse(r.data) as EvidenceRecord);
}

export function saveEvaluations(evals: ComplianceEvaluation[]) {
  const stmt = db.query(`
    INSERT INTO compliance_evaluations(id, run_id, collection_mode, control_id, status, violation_count, evaluated_at, data)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET status = excluded.status, violation_count = excluded.violation_count, data = excluded.data
  `);
  for (const ev of evals) {
    stmt.run(ev.id, ev.runId, ev.collectionMode, ev.controlId, ev.status, ev.violationCount, ev.evaluatedAt, JSON.stringify(ev));
  }
}

export function listEvaluationsForRun(runId: string): ComplianceEvaluation[] {
  return (db.query("SELECT data FROM compliance_evaluations WHERE run_id = ? ORDER BY control_id ASC").all(runId) as { data: string }[])
    .map((r) => JSON.parse(r.data) as ComplianceEvaluation);
}

export function saveRiskScores(scores: RiskScoreRecord[]) {
  const stmt = db.query(`
    INSERT INTO risk_scores(id, run_id, evaluation_id, control_id, score, risk_level, calculated_at, data)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET score = excluded.score, risk_level = excluded.risk_level, data = excluded.data
  `);
  for (const rs of scores) {
    stmt.run(rs.id, rs.runId, rs.evaluationId, rs.controlId, rs.score, rs.riskLevel, rs.calculatedAt, JSON.stringify(rs));
  }
}

export function listRiskScoresForRun(runId: string): RiskScoreRecord[] {
  return (db.query("SELECT data FROM risk_scores WHERE run_id = ? ORDER BY score DESC").all(runId) as { data: string }[])
    .map((r) => JSON.parse(r.data) as RiskScoreRecord);
}

export function latestRunByMode(mode?: CollectionMode): ComplianceRunSummary | null {
  const r = mode
    ? (db.query("SELECT data FROM compliance_runs WHERE collection_mode = ? ORDER BY started_at DESC LIMIT 1").get(mode) as { data: string } | null)
    : (db.query("SELECT data FROM compliance_runs ORDER BY started_at DESC LIMIT 1").get() as { data: string } | null);
  return r ? (JSON.parse(r.data) as ComplianceRunSummary) : null;
}
