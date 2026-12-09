(ns alida.sentinel.store
  "The app's own tables beside core's ledger: feed snapshots, findings per run,
   the alert queue and the digest slots."
  (:require [alida.core.db :as db]
            [alida.core.ledger :as ledger]
            [alida.sentinel.findings :as findings]
            [next.jdbc :as jdbc]))

(def migration-dir "alida/sentinel/sql")

(def ledger-spec
  (assoc ledger/default-spec
         :actor "alida-sentinel"
         :lock-namespace "alida-sentinel:scope:"
         :scale findings/scale))

(defn save-snapshot!
  [connectable run-id {:keys [feed source final_url sha256 version not_modified stale error fetched_at]}]
  (jdbc/execute-one!
   connectable
   ["INSERT INTO alida_sentinel_feed_snapshots
       (run_id, feed, source, final_url, sha256, version, not_modified, stale, error, fetched_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?::timestamptz)
     ON CONFLICT (run_id, feed) DO UPDATE
     SET source = EXCLUDED.source, final_url = EXCLUDED.final_url, sha256 = EXCLUDED.sha256,
         version = EXCLUDED.version, not_modified = EXCLUDED.not_modified, stale = EXCLUDED.stale,
         error = EXCLUDED.error, fetched_at = EXCLUDED.fetched_at
     RETURNING *"
    (db/uuid-value run-id) feed source final_url sha256 version (boolean not_modified) (boolean stale)
    error fetched_at]
   db/jdbc-opts))

(defn snapshots
  [connectable run-id]
  (jdbc/execute! connectable
                 ["SELECT * FROM alida_sentinel_feed_snapshots WHERE run_id = ? ORDER BY feed"
                  (db/uuid-value run-id)]
                 db/jdbc-opts))

(defn previous-complete-run
  "The newest complete run of `scope` other than `run-id`, the baseline a scan
   diffs against."
  [connectable scope run-id]
  (jdbc/execute-one!
   connectable
   ["SELECT * FROM alida_runs
     WHERE scope = ? AND lifecycle_status = 'complete' AND id <> ?
     ORDER BY started_at DESC LIMIT 1"
    scope (db/uuid-value run-id)]
   db/jdbc-opts))

(defn- decode-finding
  [row]
  (-> row
      (update :aliases db/jsonb-value)
      (update :locations db/jsonb-value)))

(defn run-findings
  [connectable run-id]
  (mapv (fn [row]
          (let [row (decode-finding row)]
            {:id (:vulnerability_id row)
             :aliases (set (:aliases row))
             :ecosystem (:ecosystem row)
             :package (:package row)
             :locations (:locations row)
             :row row}))
        (jdbc/execute! connectable
                       ["SELECT * FROM alida_sentinel_findings WHERE run_id = ? ORDER BY vulnerability_id, ecosystem, package"
                        (db/uuid-value run-id)]
                       db/jdbc-opts)))

(defn save-finding!
  [connectable run-id scope finding]
  (jdbc/execute-one!
   connectable
   ["INSERT INTO alida_sentinel_findings
       (run_id, scope, vulnerability_id, aliases, ecosystem, package, locations, is_new,
        max_cvss, cvss_level, kev, epss, epss_percentile, judgement, level, llm_verdict,
        reasoning, judgement_error, verification_input_hash, llm_result_source,
        attestation_attestor)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     RETURNING *"
    (db/uuid-value run-id) scope (:id finding) (db/jsonb (vec (:aliases finding)))
    (:ecosystem finding) (:package finding) (db/jsonb (:locations finding))
    (boolean (:new finding)) (:max_cvss finding) (:cvss_level finding) (boolean (:kev finding))
    (get-in finding [:epss :score]) (get-in finding [:epss :percentile])
    (:judgement finding) (:level finding) (:llm_verdict finding) (:reasoning finding)
    (:judgement_error finding) (:verification_input_hash finding) (:llm_result_source finding)
    (:attestation_attestor finding)]
   db/jdbc-opts))

(defn enqueue-alert!
  [connectable {:keys [scope run-id finding-id kind delivery entry]}]
  (jdbc/execute-one!
   connectable
   ["INSERT INTO alida_sentinel_alerts (scope, run_id, finding_id, kind, delivery, entry)
     VALUES (?, ?, ?, ?, ?, ?) RETURNING *"
    scope (db/uuid-value run-id) (db/uuid-value finding-id) kind delivery (db/jsonb entry)]
   db/jdbc-opts))

(defn pending-alerts
  [connectable scope delivery]
  (mapv #(update % :entry db/jsonb-value)
        (jdbc/execute! connectable
                       ["SELECT * FROM alida_sentinel_alerts
                         WHERE scope = ? AND delivery = ? AND status = 'pending'
                         ORDER BY created_at, id"
                        scope delivery]
                       db/jdbc-opts)))

(defn mark-alerts!
  "Record a delivery attempt for `ids`: sent, or still pending with its error."
  [connectable ids {:keys [sent error]}]
  (when (seq ids)
    (db/with-connection
      connectable
      (fn [conn]
        (jdbc/execute! conn
                       ["UPDATE alida_sentinel_alerts
                         SET attempts = attempts + 1,
                             status = CASE WHEN ? THEN 'sent' ELSE status END,
                             sent_at = CASE WHEN ? THEN now() ELSE sent_at END,
                             last_error = ?
                         WHERE id = ANY(?::uuid[])"
                        (boolean sent) (boolean sent) error
                        (db/text-array conn (mapv str ids))])))))

(defn last-digest-slot
  [connectable scope]
  (:slot (jdbc/execute-one! connectable
                            ["SELECT slot FROM alida_sentinel_digests WHERE scope = ? ORDER BY slot DESC LIMIT 1"
                             scope]
                            db/jdbc-opts)))

(defn record-digest!
  [connectable scope slot entry-count sent]
  (jdbc/execute-one! connectable
                     ["INSERT INTO alida_sentinel_digests (scope, slot, entry_count, sent)
                       VALUES (?, ?, ?, ?) RETURNING *"
                      scope slot entry-count (boolean sent)]
                     db/jdbc-opts))
