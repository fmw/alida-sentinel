CREATE TABLE alida_sentinel_feed_snapshots (
  run_id uuid NOT NULL REFERENCES alida_runs(id) ON DELETE CASCADE,
  feed text NOT NULL,
  source text NOT NULL,
  sha256 text NOT NULL,
  version text,
  not_modified boolean NOT NULL DEFAULT false,
  stale boolean NOT NULL DEFAULT false,
  error text,
  fetched_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (run_id, feed)
);
--;;

CREATE TABLE alida_sentinel_findings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  run_id uuid NOT NULL REFERENCES alida_runs(id) ON DELETE CASCADE,
  scope text NOT NULL,
  vulnerability_id text NOT NULL,
  aliases jsonb NOT NULL DEFAULT '[]'::jsonb,
  ecosystem text NOT NULL,
  package text NOT NULL,
  locations jsonb NOT NULL DEFAULT '[]'::jsonb,
  is_new boolean NOT NULL,
  max_cvss double precision,
  cvss_level text NOT NULL,
  kev boolean NOT NULL DEFAULT false,
  epss double precision,
  epss_percentile double precision,
  judgement text NOT NULL,
  level text,
  llm_verdict text,
  reasoning text,
  judgement_error text,
  verification_input_hash text,
  llm_result_source text,
  attestation_attestor text,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (run_id, vulnerability_id, ecosystem, package)
);
--;;

CREATE INDEX alida_sentinel_findings_attestation_idx
  ON alida_sentinel_findings(verification_input_hash, attestation_attestor)
  WHERE verification_input_hash IS NOT NULL;
--;;

CREATE TABLE alida_sentinel_alerts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  scope text NOT NULL,
  run_id uuid REFERENCES alida_runs(id) ON DELETE SET NULL,
  finding_id uuid REFERENCES alida_sentinel_findings(id) ON DELETE SET NULL,
  kind text NOT NULL,
  delivery text NOT NULL,
  entry jsonb NOT NULL,
  status text NOT NULL DEFAULT 'pending',
  attempts integer NOT NULL DEFAULT 0,
  last_error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  sent_at timestamptz
);
--;;

CREATE INDEX alida_sentinel_alerts_pending_idx
  ON alida_sentinel_alerts(scope, delivery, created_at)
  WHERE status = 'pending';
--;;

CREATE TABLE alida_sentinel_digests (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  scope text NOT NULL,
  slot timestamptz NOT NULL,
  entry_count integer NOT NULL,
  sent boolean NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
--;;

CREATE INDEX alida_sentinel_digests_scope_slot_idx
  ON alida_sentinel_digests(scope, slot DESC);
