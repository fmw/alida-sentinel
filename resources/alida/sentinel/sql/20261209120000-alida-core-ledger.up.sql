CREATE TABLE alida_runs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  scope text NOT NULL,
  lifecycle_status text NOT NULL,
  verification_verdict text,
  started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  error_summary text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb
);
--;;

CREATE INDEX alida_runs_scope_started_idx
  ON alida_runs(scope, started_at DESC);
--;;

CREATE INDEX alida_runs_lifecycle_status_idx
  ON alida_runs(lifecycle_status);
--;;

CREATE TABLE alida_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  run_id uuid REFERENCES alida_runs(id) ON DELETE SET NULL,
  scope text,
  event_type text NOT NULL,
  actor text NOT NULL DEFAULT 'alida',
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
--;;

CREATE INDEX alida_events_run_idx
  ON alida_events(run_id);
--;;

CREATE INDEX alida_events_scope_created_idx
  ON alida_events(scope, created_at DESC);
--;;

CREATE TABLE alida_verifications (
  run_id uuid PRIMARY KEY REFERENCES alida_runs(id) ON DELETE CASCADE,
  provider text NOT NULL,
  model text NOT NULL,
  deterministic_verdict text NOT NULL,
  deterministic_findings jsonb NOT NULL DEFAULT '[]'::jsonb,
  llm_verdict text,
  final_verdict text,
  reasoning text,
  llm_security_findings jsonb NOT NULL DEFAULT '[]'::jsonb,
  raw_response jsonb NOT NULL DEFAULT '{}'::jsonb,
  verification_input_hash text,
  llm_result_source text,
  attestation_attestor text,
  created_at timestamptz NOT NULL DEFAULT now()
);
--;;

CREATE INDEX alida_verifications_attestation_idx
  ON alida_verifications(verification_input_hash, attestation_attestor)
  WHERE verification_input_hash IS NOT NULL
    AND attestation_attestor IS NOT NULL;
--;;

CREATE TABLE alida_verification_attestations (
  verification_input_hash text NOT NULL,
  attestor text NOT NULL,
  provider text NOT NULL,
  model text NOT NULL,
  prompt_policy_version text NOT NULL DEFAULT '',
  deterministic_gate_version text NOT NULL DEFAULT '',
  verification_input_version text NOT NULL,
  llm_verdict text NOT NULL,
  reasoning text,
  llm_findings jsonb NOT NULL DEFAULT '[]'::jsonb,
  llm_security_findings jsonb NOT NULL DEFAULT '[]'::jsonb,
  raw_response jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (verification_input_hash, attestor)
);
