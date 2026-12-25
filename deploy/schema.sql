-- SECURAX™ Central Security Infrastructure API - PostgreSQL 16 + TimescaleDB Production Schema

CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE;

-- ============================================================================
-- RELATIONAL CORE TABLES
-- ============================================================================

CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  plan_tier TEXT NOT NULL DEFAULT 'enterprise',
  operating_mode TEXT NOT NULL DEFAULT 'ASSIST',
  fail_mode TEXT NOT NULL DEFAULT 'fail_closed',
  emergency_shutdown SMALLINT NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  org_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_users_org ON users(org_id);

CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  environment TEXT NOT NULL DEFAULT 'production',
  upstream_url TEXT,
  inspect_responses SMALLINT NOT NULL DEFAULT 1,
  operating_mode TEXT,
  fail_mode TEXT,
  registered_routes_json TEXT NOT NULL DEFAULT '[]',
  trusted_proxy_cidrs_json TEXT NOT NULL DEFAULT '[]',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_projects_org ON projects(org_id);

CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  domain TEXT NOT NULL,
  asset_type TEXT NOT NULL,
  identifier TEXT NOT NULL,
  endpoint_or_host TEXT,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'healthy',
  last_seen_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_assets_org_proj ON assets(org_id, project_id);

CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT REFERENCES projects(id) ON DELETE SET NULL,
  name TEXT NOT NULL,
  key_prefix TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  signing_secret_enc TEXT NOT NULL,
  scopes_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  expires_at TIMESTAMPTZ,
  last_used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_api_keys_org ON api_keys(org_id);

CREATE TABLE IF NOT EXISTS replay_nonces (
  nonce_key TEXT PRIMARY KEY,
  expires_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS revoked_sessions (
  jti TEXT PRIMARY KEY,
  expires_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  domain TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence DOUBLE PRECISION NOT NULL,
  status TEXT NOT NULL,
  threat_category TEXT NOT NULL,
  affected_assets_json TEXT NOT NULL DEFAULT '[]',
  correlated_event_ids_json TEXT NOT NULL DEFAULT '[]',
  finding_ids_json TEXT NOT NULL DEFAULT '[]',
  root_cause TEXT NOT NULL,
  potential_impact TEXT NOT NULL,
  evidence_summary_json TEXT NOT NULL DEFAULT '[]',
  recommended_fixes_json TEXT NOT NULL DEFAULT '[]',
  fix_patch_json TEXT,
  unverified_gaps_json TEXT NOT NULL DEFAULT '[]',
  analyst_steps_json TEXT NOT NULL DEFAULT '[]',
  analyst_engine TEXT NOT NULL,
  prompt_injection_neutralized SMALLINT NOT NULL DEFAULT 0,
  verification_status TEXT NOT NULL DEFAULT 'pending',
  verification_notes TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_incidents_org_status ON incidents(org_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS remediations (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  domain TEXT NOT NULL,
  action_type TEXT NOT NULL,
  target TEXT NOT NULL,
  target_params_json TEXT NOT NULL DEFAULT '{}',
  fix_patch_json TEXT,
  status TEXT NOT NULL,
  requires_approval SMALLINT NOT NULL DEFAULT 1,
  approved_by TEXT,
  executed_at TIMESTAMPTZ,
  rolled_back_at TIMESTAMPTZ,
  verified_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_remediations_org_status ON remediations(org_id, status);

CREATE TABLE IF NOT EXISTS security_policies (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT REFERENCES projects(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  enabled SMALLINT NOT NULL DEFAULT 1,
  domain TEXT NOT NULL,
  priority INTEGER NOT NULL DEFAULT 100,
  condition_type TEXT NOT NULL,
  condition_config_json TEXT NOT NULL DEFAULT '{}',
  decision TEXT NOT NULL,
  auto_action TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_policies_org ON security_policies(org_id, enabled, priority);

CREATE TABLE IF NOT EXISTS active_restrictions (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT REFERENCES projects(id) ON DELETE CASCADE,
  remediation_id TEXT REFERENCES remediations(id) ON DELETE SET NULL,
  restriction_type TEXT NOT NULL,
  target TEXT NOT NULL,
  reason TEXT NOT NULL,
  active SMALLINT NOT NULL DEFAULT 1,
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  released_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_restrictions_lookup ON active_restrictions(org_id, restriction_type, target, active);

CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  project_id TEXT REFERENCES projects(id) ON DELETE SET NULL,
  report_type TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  content_json TEXT NOT NULL,
  markdown_content TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_reports_org ON reports(org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS notification_channels (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  channel_type TEXT NOT NULL,
  enabled SMALLINT NOT NULL DEFAULT 1,
  min_severity TEXT NOT NULL DEFAULT 'high',
  report_schedule TEXT NOT NULL DEFAULT 'realtime',
  config_enc TEXT NOT NULL,
  integration_status TEXT NOT NULL,
  last_error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_channels_org ON notification_channels(org_id);

CREATE TABLE IF NOT EXISTS background_jobs (
  id TEXT PRIMARY KEY,
  org_id TEXT,
  job_type TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  error_message TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_jobs_status ON background_jobs(status, created_at DESC);

CREATE TABLE IF NOT EXISTS automation_settings (
  org_id TEXT PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
  monitor_24x7_enabled SMALLINT NOT NULL DEFAULT 1,
  scan_interval_minutes INTEGER NOT NULL DEFAULT 15,
  auto_fix_virtual_patches SMALLINT NOT NULL DEFAULT 1,
  auto_verify_logs SMALLINT NOT NULL DEFAULT 1,
  auto_report_enabled SMALLINT NOT NULL DEFAULT 1,
  auto_report_frequency TEXT NOT NULL DEFAULT 'daily',
  auto_escalate_critical SMALLINT NOT NULL DEFAULT 1,
  owner_alert_email TEXT,
  owner_alert_phone TEXT,
  google_spreadsheet_id TEXT,
  last_sweep_at TIMESTAMPTZ,
  last_report_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS ai_provider_keys (
  id TEXT PRIMARY KEY,
  scope TEXT NOT NULL,
  org_id TEXT REFERENCES organizations(id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  label TEXT NOT NULL,
  api_key_enc TEXT NOT NULL,
  key_hint TEXT NOT NULL,
  model TEXT NOT NULL,
  base_url TEXT NOT NULL,
  priority INTEGER NOT NULL DEFAULT 100,
  enabled SMALLINT NOT NULL DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'configured',
  last_error TEXT,
  last_tested_at TIMESTAMPTZ,
  last_used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_ai_keys_lookup ON ai_provider_keys(scope, org_id, enabled, priority);

-- ============================================================================
-- TIMESCALEDB TIME-SERIES HYPERTABLES (Composite PKs include partition column)
-- ============================================================================

CREATE TABLE IF NOT EXISTS gateway_requests (
  id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  source_ip TEXT NOT NULL,
  actor_id TEXT,
  session_id TEXT,
  user_agent TEXT,
  decision TEXT NOT NULL,
  simulated_decision TEXT NOT NULL,
  operating_mode TEXT NOT NULL,
  risk_score DOUBLE PRECISION NOT NULL,
  reasons_json TEXT NOT NULL DEFAULT '[]',
  spoofed_headers_json TEXT NOT NULL DEFAULT '[]',
  response_status INTEGER,
  response_redacted SMALLINT NOT NULL DEFAULT 0,
  latency_ms DOUBLE PRECISION NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (id, created_at)
);
CREATE INDEX IF NOT EXISTS idx_gw_org_time ON gateway_requests(org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS security_events (
  id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  asset_id TEXT,
  source_type TEXT NOT NULL,
  domain TEXT NOT NULL,
  service_name TEXT NOT NULL,
  actor_id TEXT,
  actor_type TEXT NOT NULL,
  session_id TEXT,
  source_ip TEXT,
  resource_id TEXT,
  trace_id TEXT,
  method TEXT,
  path TEXT,
  status_code INTEGER,
  action TEXT NOT NULL,
  outcome TEXT NOT NULL,
  raw_summary TEXT NOT NULL,
  attributes_json TEXT NOT NULL DEFAULT '{}',
  prompt_injection_sanitized SMALLINT NOT NULL DEFAULT 0,
  timestamp TIMESTAMPTZ NOT NULL,
  ingested_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (id, timestamp)
);
CREATE INDEX IF NOT EXISTS idx_events_org_time ON security_events(org_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_events_corr ON security_events(org_id, source_ip, actor_id, trace_id);

CREATE TABLE IF NOT EXISTS detection_findings (
  id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  domain TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence DOUBLE PRECISION NOT NULL,
  mitre_tactic TEXT,
  owasp_category TEXT,
  evidence_json TEXT NOT NULL DEFAULT '{}',
  recommended_decision TEXT NOT NULL,
  recommended_action TEXT NOT NULL,
  detected_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (id, detected_at)
);
CREATE INDEX IF NOT EXISTS idx_findings_org_time ON detection_findings(org_id, detected_at DESC);

CREATE TABLE IF NOT EXISTS security_scores (
  id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  project_id TEXT,
  overall_score DOUBLE PRECISION NOT NULL,
  website_score DOUBLE PRECISION NOT NULL,
  api_score DOUBLE PRECISION NOT NULL,
  backend_score DOUBLE PRECISION NOT NULL,
  database_score DOUBLE PRECISION NOT NULL,
  ai_score DOUBLE PRECISION NOT NULL,
  cloud_score DOUBLE PRECISION NOT NULL,
  cdn_score DOUBLE PRECISION NOT NULL DEFAULT 100,
  calculated_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (id, calculated_at)
);
CREATE INDEX IF NOT EXISTS idx_scores_org ON security_scores(org_id, calculated_at DESC);

CREATE TABLE IF NOT EXISTS score_changes (
  id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  project_id TEXT,
  domain TEXT NOT NULL,
  previous_score DOUBLE PRECISION NOT NULL,
  new_score DOUBLE PRECISION NOT NULL,
  delta DOUBLE PRECISION NOT NULL,
  reason TEXT NOT NULL,
  incident_id TEXT,
  remediation_id TEXT,
  evidence_ref TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (id, created_at)
);
CREATE INDEX IF NOT EXISTS idx_score_changes_org ON score_changes(org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS notification_deliveries (
  id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  channel_type TEXT NOT NULL,
  event_ref TEXT NOT NULL,
  status TEXT NOT NULL,
  http_status INTEGER,
  error_message TEXT,
  payload_preview TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (id, created_at)
);
CREATE INDEX IF NOT EXISTS idx_deliveries_org ON notification_deliveries(org_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT NOT NULL,
  org_id TEXT,
  actor_user_id TEXT,
  actor_email TEXT,
  actor_role TEXT,
  scope TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id TEXT,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  source_ip TEXT,
  prev_hash TEXT,
  entry_hash TEXT,
  created_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (id, created_at)
);
CREATE INDEX IF NOT EXISTS idx_audit_org ON audit_logs(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_scope ON audit_logs(scope, created_at DESC);

CREATE TABLE IF NOT EXISTS vulnerability_scans (
  id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  project_id TEXT NOT NULL,
  target_url TEXT,
  scan_mode TEXT NOT NULL,
  checks_executed INTEGER NOT NULL DEFAULT 0,
  vulnerabilities_found INTEGER NOT NULL DEFAULT 0,
  auto_fixed_count INTEGER NOT NULL DEFAULT 0,
  findings_summary_json TEXT NOT NULL DEFAULT '[]',
  status TEXT NOT NULL,
  started_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (id, completed_at)
);
CREATE INDEX IF NOT EXISTS idx_scans_org ON vulnerability_scans(org_id, completed_at DESC);

CREATE TABLE IF NOT EXISTS automation_runs (
  id TEXT NOT NULL,
  org_id TEXT NOT NULL,
  run_type TEXT NOT NULL,
  status TEXT NOT NULL,
  summary TEXT NOT NULL,
  details_json TEXT NOT NULL DEFAULT '{}',
  created_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (id, created_at)
);
CREATE INDEX IF NOT EXISTS idx_auto_runs_org ON automation_runs(org_id, created_at DESC);

-- Convert all 9 time-series security tables into TimescaleDB hypertables
SELECT create_hypertable('gateway_requests', 'created_at', if_not_exists => TRUE);
SELECT create_hypertable('security_events', 'timestamp', if_not_exists => TRUE);
SELECT create_hypertable('detection_findings', 'detected_at', if_not_exists => TRUE);
SELECT create_hypertable('security_scores', 'calculated_at', if_not_exists => TRUE);
SELECT create_hypertable('score_changes', 'created_at', if_not_exists => TRUE);
SELECT create_hypertable('notification_deliveries', 'created_at', if_not_exists => TRUE);
SELECT create_hypertable('audit_logs', 'created_at', if_not_exists => TRUE);
SELECT create_hypertable('vulnerability_scans', 'completed_at', if_not_exists => TRUE);
SELECT create_hypertable('automation_runs', 'created_at', if_not_exists => TRUE);
