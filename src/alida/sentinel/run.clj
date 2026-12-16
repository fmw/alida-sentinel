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
            [alida.sentinel.clock :as clock]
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
           [java.time Duration Instant ZonedDateTime]))

(def spec store/ledger-spec)

(defn- feed-url
  [cfg k]
  (get-in cfg [:feeds k] (feeds/default-urls k)))

(defn- stale-hours
  [sys {:keys [fetched_at]}]
  (/ (.toMinutes (Duration/between (Instant/parse fetched_at) (clock/now sys))) 60.0))

(defn- require-fresh!
  "A cached copy may stand in for a failed fetch up to `feeds.max_stale_hours`.
   Past that the run fails, so a feed that broke for good stops the scans
   rather than leaving them running blind."
  [sys cfg snapshot]
  (let [limit (get-in cfg [:feeds :max_stale_hours] config/default-max-stale-hours)]
    (when (and (:stale snapshot) (< limit (stale-hours sys snapshot)))
      (throw (ex-info (str "Feed " (:feed snapshot) " could not be fetched and its cached copy, from "
                           (:fetched_at snapshot) ", is older than " limit " hours: " (:error snapshot))
                      {:type :alida.sentinel/feed-too-stale
                       :feed (:feed snapshot)
                       :fetched_at (:fetched_at snapshot)})))
    snapshot))

(defn- fetch-osv!
  [sys cfg ds run-id ecosystems]
  (let [cache-dir (get-in cfg [:feeds :cache_dir])]
    (doseq [ecosystem ecosystems]
      (store/save-snapshot! ds run-id
                            (require-fresh!
                             sys cfg
                             (feeds/fetch! sys (str "osv:" ecosystem)
                                           (feeds/osv-url (feed-url cfg :osv_base_url) ecosystem)
                                           (feeds/osv-zip-file cache-dir ecosystem)))))))

(defn- fetch-feed!
  [sys cfg feed url-key file-name]
  (require-fresh! sys cfg (feeds/fetch! sys feed (feed-url cfg url-key)
                                        (io/file (get-in cfg [:feeds :cache_dir]) file-name))))

(defn- record-parsed!
  "Parse a fetched feed and record its snapshot with the feed's version."
  [ds run-id snapshot parse]
  (let [{:keys [version entries]} (parse (:path snapshot))]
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
  "Every feed is fetched before osv-scanner runs, so a broken feed fails the
   run before the scan rather than after it. EPSS is parsed only after the
   scan, which names the CVEs to keep from it."
  [sys cfg ds run-id sboms]
  (fetch-osv! sys cfg ds run-id (sbom/ecosystems sboms))
  (let [kev-snapshot (fetch-feed! sys cfg "kev" :kev_url "kev.json")
        kubernetes-snapshot (fetch-feed! sys cfg "kubernetes" :kubernetes_url "kubernetes.json")
        epss-snapshot (fetch-feed! sys cfg "epss" :epss_url "epss.csv.gz")
        kev (record-parsed! ds run-id kev-snapshot #(feeds/parse-kev (slurp %)))
        kubernetes (record-parsed! ds run-id kubernetes-snapshot #(feeds/parse-kubernetes (slurp %)))
        scan (scan-sboms! sys cfg ds run-id sboms)
        subject-by-path (into {} (map (juxt :path identity)) sboms)
        found (findings/from-scan scan subject-by-path)
        epss (record-parsed! ds run-id epss-snapshot #(feeds/parse-epss % (findings/cves found)))]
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

(defn- post-outcome
  "Without a webhook nothing is posted, and that is not a failure."
  [{:keys [sent skipped]}]
  (cond sent :sent
        skipped :skipped
        :else :failed))

(defn deliver-now!
  "Post every pending immediate alert of `scope`; one that is not sent stays
   pending for the next run."
  [sys ds scope]
  (reduce (fn [counts {:keys [id kind entry]}]
            (let [text (if (= "baseline" kind)
                         (slack/baseline-text (label sys) entry)
                         (slack/now-text (label sys) entry))
                  result (slack-notify/post-text! sys text)]
              (store/mark-alerts! ds [id] {:sent (:sent result)
                                           :error (or (:error result) (some-> (:reason result) name))})
              (update counts (post-outcome result) inc)))
          {:sent 0 :failed 0 :skipped 0}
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
  "Post the pending digest entries, split over as many messages as Slack's
   length limit needs, and claim `slot` once all are out. An empty digest
   claims the slot without posting. A failed post stops there: its entries and
   the later ones stay pending and the slot unclaimed, for the next attempt."
  [sys ds scope ^Instant slot]
  (let [pending (store/pending-alerts ds scope "digest")
        chunks (slack/digest-chunks (label sys) pending :entry)]
    (if (empty? pending)
      (do (store/record-digest! ds scope (Timestamp/from slot) 0 false)
          {:entries 0 :posts 0 :delivered 0 :failed 0 :sent false})
      (let [{:keys [posted failed]}
            (reduce (fn [acc {:keys [text items]}]
                      (let [result (slack-notify/post-text! sys text)]
                        (store/mark-alerts! ds (mapv :id items)
                                            {:sent (:sent result)
                                             :error (or (:error result) (some-> (:reason result) name))})
                        (case (post-outcome result)
                          :sent (update acc :posted + (count items))
                          :skipped (reduced acc)
                          :failed (reduced (update acc :failed inc)))))
                    {:posted 0 :failed 0}
                    chunks)
            sent (= posted (count pending))]
        (when sent
          (store/record-digest! ds scope (Timestamp/from slot) posted true))
        {:entries (count pending) :posts (count chunks) :delivered posted :failed failed :sent sent}))))

(defn- check-delivered
  "`delivery`, unless a post failed: the process then exits non-zero, so a
   broken webhook shows up in whatever watches the exit code."
  [{:keys [now digest] :as delivery}]
  (let [failed (+ (:failed now) (:failed digest 0))]
    (when (pos? failed)
      (throw (ex-info (str "Slack posts failed: " failed ". Their alerts stay pending for the next run.")
                      {:type :alida.sentinel/delivery-failed :delivery delivery})))
    delivery))

(defn- deliver!
  [sys cfg ds scope]
  (let [slot (digest-slot cfg (clock/now sys))]
    (check-delivered
     {:now (deliver-now! sys ds scope)
      :digest (when (digest-due? ds scope slot)
                (send-digest! sys ds scope slot))})))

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

(defn- stale-feeds
  [sys ds run-id]
  (->> (store/snapshots ds run-id)
       (filter :stale)
       (mapv (fn [{:keys [feed fetched_at error]}]
               (let [fetched-at (str (.toInstant ^Timestamp fetched_at))]
                 {:feed feed
                  :fetched_at fetched-at
                  :age_hours (Math/round ^double (stale-hours sys {:fetched_at fetched-at}))
                  :error error})))))

(defn- warn-unscanned!
  "osv-scanner skips these purls without a word, so the run says it instead."
  [scope unscanned]
  (doseq [[kind {:keys [purls subjects]}] unscanned]
    (u/log ::unscanned-purls :scope scope :kind kind :purls purls :subjects (vec subjects))))

(defn- summary
  [{:keys [baseline] found :findings} stale unscanned]
  {:baseline baseline
   :stale_feeds stale
   :unscanned_purls (update-vals unscanned :purls)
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
        unscanned (sbom/unscanned sboms)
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
              run-id (:id run)
              run-summary
              (try
                (ledger/update-run-status! ds spec run-id "running")
                (warn-unscanned! scope unscanned)
                (let [found (collect-findings! sys cfg ds run-id sboms)
                      result (judge-findings sys cfg ds run-id scope sboms policy found)
                      run-summary (summary result (stale-feeds sys ds run-id) unscanned)]
                  (save-results! ds cfg policy run-id scope result run-summary)
                  (u/log ::scan-complete :run-id (str run-id) :scope scope :summary run-summary)
                  run-summary)
                (catch Exception e
                  (ledger/update-run-status! ds spec run-id "error" {:error_summary (ex-message e)})
                  (throw e)))]
          ;; Outside the try above: the run is committed complete, and marking it
          ;; an error now would make the next scan judge and alert its findings again.
          (try
            (assoc run-summary
                   :run_id (str run-id)
                   :delivery (deliver! sys cfg ds scope))
            (catch Exception e
              (throw (ex-info (str "Run " run-id " completed, but delivering its alerts failed: "
                                   (ex-message e))
                              (assoc (ex-data e) :type :alida.sentinel/delivery-failed :run_id (str run-id))
                              e)))))))))

(defn digest!
  "Deliver pending immediate alerts and send the digest now, whatever the time."
  [sys {:keys [scope]}]
  (let [ds (:sentinel/ds sys)]
    (with-scope!
      ds scope
      #(check-delivered {:now (deliver-now! sys ds scope)
                         :digest (send-digest! sys ds scope (clock/now sys))}))))
