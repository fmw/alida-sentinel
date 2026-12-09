(ns alida.sentinel.run
  "A scan: fetch the feeds, match the SBOMs, diff against the scope's previous
   complete run, judge what is new and queue its alerts. Delivery follows, and
   the digest when its daily slot has passed."
  (:require [alida.core.attestation :as attestation]
            [alida.core.db :as db]
            [alida.core.digest :as digest]
            [alida.core.ledger :as ledger]
            [alida.core.lock :as lock]
            [alida.core.notify.slack :as slack-notify]
            [alida.sentinel.config :as config]
            [alida.sentinel.feeds :as feeds]
            [alida.sentinel.findings :as findings]
            [alida.sentinel.judge :as judge]
            [alida.sentinel.sbom :as sbom]
            [alida.sentinel.scanner :as scanner]
            [alida.sentinel.slack :as slack]
            [alida.sentinel.store :as store]
            [clojure.java.io :as io]
            [com.brunobonacci.mulog :as u]
            [next.jdbc :as jdbc])
  (:import [java.sql Timestamp]
           [java.time Instant ZonedDateTime]))

(def spec store/ledger-spec)

(defn- now
  ^Instant [sys]
  (if-let [now-fn (:sentinel/now sys)] (now-fn) (Instant/now)))

(defn- feed-url
  [cfg k]
  (get-in cfg [:feeds k] (feeds/default-urls k)))

(defn- fetch-osv!
  [sys cfg ds run-id ecosystems]
  (let [cache-dir (get-in cfg [:feeds :cache_dir])]
    (doseq [ecosystem ecosystems]
      (store/save-snapshot! ds run-id
                            (feeds/fetch! sys (str "osv:" ecosystem)
                                          (feeds/osv-url (feed-url cfg :osv_base_url) ecosystem)
                                          (feeds/osv-zip-file cache-dir ecosystem))))))

(defn- fetch-parsed!
  "Fetch one feed, parse it and record its snapshot with the feed's version."
  [sys cfg ds run-id feed url-key file-name parse]
  (let [snapshot (feeds/fetch! sys feed (feed-url cfg url-key)
                               (io/file (get-in cfg [:feeds :cache_dir]) file-name))
        {:keys [version entries]} (parse (:path snapshot))]
    (store/save-snapshot! ds run-id (assoc snapshot :version version))
    entries))

(defn- scan-sboms!
  "Scan, and when osv-scanner names a database the SBOM purls did not predict,
   fetch it and scan once more."
  [sys cfg ds run-id sboms]
  (let [db-dir (feeds/osv-db-dir (get-in cfg [:feeds :cache_dir]))
        paths (mapv :path sboms)
        scan #(scanner/scan! sys (:osv_scanner cfg) db-dir paths)
        first-try (scan)]
    (if-let [missing (:missing-ecosystems first-try)]
      (do
        (fetch-osv! sys cfg ds run-id missing)
        (let [second-try (scan)]
          (when-let [still-missing (:missing-ecosystems second-try)]
            (throw (ex-info (str "osv-scanner still lacks databases for " (vec still-missing))
                            {:type :alida.sentinel/scanner-failed :ecosystems still-missing})))
          (:scan second-try)))
      (:scan first-try))))

(defn- collect-findings!
  [sys cfg ds run-id sboms]
  (fetch-osv! sys cfg ds run-id (sbom/ecosystems sboms))
  (let [kev (fetch-parsed! sys cfg ds run-id "kev" :kev_url "kev.json"
                           #(feeds/parse-kev (slurp %)))
        kubernetes (fetch-parsed! sys cfg ds run-id "kubernetes" :kubernetes_url "kubernetes.json"
                                  #(feeds/parse-kubernetes (slurp %)))
        scan (scan-sboms! sys cfg ds run-id sboms)
        subject-by-path (into {} (map (juxt :path identity)) sboms)
        found (findings/from-scan scan subject-by-path)
        epss (fetch-parsed! sys cfg ds run-id "epss" :epss_url "epss.csv.gz"
                            #(feeds/parse-epss % (findings/cves found)))]
    (mapv #(findings/enrich % {:kev kev :epss epss :kubernetes kubernetes}) found)))

(defn- verification-cfg
  [cfg]
  (when-let [verification (:verification cfg)]
    (when (not= false (:enabled verification)) verification)))

(defn- judge-findings
  "Baseline when the scope has no complete run yet: nothing is judged and one
   summary goes out. Otherwise the new findings are judged and the rest kept
   as known, so the next run can diff against them."
  [sys cfg ds run-id scope sboms policy found]
  (if-let [previous (store/previous-complete-run ds scope run-id)]
    (let [marked (findings/mark-new found (findings/seen-tuples (store/run-findings ds (:id previous))))
          judged (judge/judge-all sys ds (verification-cfg cfg) policy run-id (filterv :new marked))
          by-key (into {} (map (juxt findings/finding-key identity)) judged)]
      {:baseline false
       :findings (mapv #(get by-key (findings/finding-key %) (assoc % :judgement "known")) marked)})
    {:baseline true
     :baseline-entry (slack/baseline-entry found sboms)
     :findings (mapv #(assoc % :new false :judgement "baseline") found)}))

(defn- delivery
  [finding]
  (if (= "now" (:level finding)) "now" "digest"))

(defn- save-results!
  "Findings, their alerts and attestations, and the run's completion in one
   transaction, so a failed run leaves nothing a later run would mistake for
   delivered. A judgement row is saved before its attestation, as core's
   record-verification! orders it."
  [ds cfg policy run-id scope {:keys [baseline baseline-entry] judged :findings} metadata]
  (jdbc/with-transaction [tx ds]
    (doseq [finding judged]
      (let [row (store/save-finding! tx run-id scope finding)]
        (when (contains? #{"judged" "not-judged"} (:judgement finding))
          (store/enqueue-alert! tx {:scope scope :run-id run-id :finding-id (:id row)
                                    :kind "finding" :delivery (delivery finding)
                                    :entry (slack/entry finding)}))
        (when (contains? #{"cache" "provider"} (:llm_result_source finding))
          (attestation/save-result! tx (:verification cfg) policy
                                    (:verification_input_hash finding) (:llm_result finding)))))
    (when baseline
      (store/enqueue-alert! tx {:scope scope :run-id run-id :kind "baseline" :delivery "now"
                                :entry baseline-entry}))
    (let [new-levels (keep :level judged)]
      (ledger/update-run-status! tx spec run-id "complete"
                                 {:verification_verdict (when (seq new-levels)
                                                          (apply findings/strictest new-levels))
                                  :metadata metadata}))))

(defn- label
  [sys]
  (get-in sys [:alida/config :notifications :label]))

(defn deliver-now!
  "Post every pending immediate alert of `scope`; one that fails stays pending
   for the next run."
  [sys ds scope]
  (reduce (fn [counts {:keys [id kind entry]}]
            (let [text (if (= "baseline" kind)
                         (slack/baseline-text (label sys) entry)
                         (slack/now-text (label sys) entry))
                  result (slack-notify/post-text! sys text)]
              (store/mark-alerts! ds [id] {:sent (:sent result)
                                           :error (or (:error result) (some-> (:reason result) name))})
              (update counts (if (:sent result) :sent :failed) inc)))
          {:sent 0 :failed 0}
          (store/pending-alerts ds scope "now")))

(defn digest-slot
  "The latest daily digest time at or before `instant`."
  ^Instant [cfg ^Instant instant]
  (let [zone (config/digest-zone cfg)
        local (.atZone instant zone)
        today (ZonedDateTime/of (.toLocalDate local) (config/digest-time cfg) zone)]
    (.toInstant (if (.isAfter today local) (.minusDays today 1) today))))

(defn- digest-due?
  [ds scope ^Instant slot]
  (let [last-slot (store/last-digest-slot ds scope)]
    (or (nil? last-slot) (.isBefore (.toInstant ^Timestamp last-slot) slot))))

(defn send-digest!
  "Post the pending digest entries as one message and claim `slot`. An empty
   digest claims the slot without posting; a failed post leaves both for the
   next attempt."
  [sys ds scope ^Instant slot]
  (let [pending (store/pending-alerts ds scope "digest")
        entries (mapv :entry pending)]
    (if (empty? entries)
      (do (store/record-digest! ds scope (Timestamp/from slot) 0 false)
          {:entries 0 :sent false})
      (let [result (slack-notify/post-text! sys (slack/digest-text (label sys) entries))]
        (store/mark-alerts! ds (mapv :id pending) {:sent (:sent result)
                                                   :error (or (:error result) (some-> (:reason result) name))})
        (when (:sent result)
          (store/record-digest! ds scope (Timestamp/from slot) (count entries) true))
        {:entries (count entries) :sent (boolean (:sent result))}))))

(defn- deliver!
  [sys cfg ds scope]
  (let [slot (digest-slot cfg (now sys))]
    {:now (deliver-now! sys ds scope)
     :digest (when (digest-due? ds scope slot)
               (send-digest! sys ds scope slot))}))

(defn- locked-error
  [scope e]
  (ex-info (str "Another alida-sentinel process holds scope " scope)
           {:type :alida.sentinel/scope-locked :scope scope}
           e))

(defn- with-scope!
  [ds scope f]
  (try
    (ledger/with-scope-lock! ds spec scope f)
    (catch Exception e
      (if (lock/locked? e) (throw (locked-error scope e)) (throw e)))))

(defn migrate!
  [cfg]
  (db/migrate! (:database cfg) store/migration-dir))

(defn- summary
  [{:keys [baseline] found :findings}]
  {:baseline baseline
   :findings (count found)
   :new (count (filter :new found))
   :judged (count (filter #(= "judged" (:judgement %)) found))
   :not_judged (count (filter #(= "not-judged" (:judgement %)) found))
   :now (count (filter #(= "now" (:level %)) found))})

(defn scan!
  "Run one scan of `scope`. Returns the run summary with its delivery counts."
  [sys {:keys [scope sbom-paths prompt-path]}]
  (let [cfg (:alida/config sys)
        ds (:sentinel/ds sys)
        sboms (sbom/read-all sbom-paths)
        context (judge/read-context! prompt-path)
        policy (judge/policy context)]
    (ledger/reconcile-orphaned-runs! ds spec)
    (with-scope!
      ds scope
      (fn []
        (let [run (ledger/create-run!
                   ds spec
                   {:scope scope
                    :metadata {:sboms (mapv #(select-keys % [:path :sha256 :subject :subject_version]) sboms)
                               :prompt_sha256 (digest/sha-256 context)}})
              run-id (:id run)]
          (try
            (ledger/update-run-status! ds spec run-id "running")
            (let [found (collect-findings! sys cfg ds run-id sboms)
                  result (judge-findings sys cfg ds run-id scope sboms policy found)
                  run-summary (summary result)]
              (save-results! ds cfg policy run-id scope result run-summary)
              (u/log ::scan-complete :run-id (str run-id) :scope scope :summary run-summary)
              (assoc run-summary
                     :run_id (str run-id)
                     :delivery (deliver! sys cfg ds scope)))
            (catch Exception e
              (ledger/update-run-status! ds spec run-id "error" {:error_summary (ex-message e)})
              (throw e))))))))

(defn digest!
  "Deliver pending immediate alerts and send the digest now, whatever the time."
  [sys {:keys [scope]}]
  (let [ds (:sentinel/ds sys)]
    (with-scope!
      ds scope
      #(hash-map :now (deliver-now! sys ds scope)
                 :digest (send-digest! sys ds scope (now sys))))))
