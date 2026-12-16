(ns alida.sentinel.integration.scan-test
  "End to end against PostgreSQL and the real osv-scanner, with the feeds as
   local files and the LLM provider and Slack stubbed at the HTTP client."
  (:require [alida.core.db :as db]
            [alida.core.ledger :as ledger]
            [alida.core.llm.openai :as openai]
            [alida.sentinel.run :as run]
            [alida.sentinel.slack :as slack]
            [alida.sentinel.store :as store]
            [alida.sentinel.test-support :as support]
            [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [next.jdbc :as jdbc])
  (:import [java.time Instant]))

(def test-database-url (System/getenv "ALIDA_TEST_DATABASE_URL"))
(def slack-url "https://slack.example.test/webhook")

(defn- replace-database
  [db-url db-name]
  (str/replace db-url #"/[^/?]+(\?.*)?$" (str "/" db-name "$1")))

(defn- db-config
  [jdbc-url]
  {:jdbc_url jdbc-url
   :user (System/getenv "ALIDA_TEST_DATABASE_USER")
   :password (System/getenv "ALIDA_TEST_DATABASE_PASSWORD")})

(defn- with-temp-database
  [f]
  (if-not test-database-url
    (is true "Skipping PostgreSQL integration test; ALIDA_TEST_DATABASE_URL is not set.")
    (let [db-name (str "alida_sentinel_test_" (str/replace (str (random-uuid)) "-" "_"))
          admin (db-config (replace-database test-database-url "postgres"))
          cfg (db-config (replace-database test-database-url db-name))]
      (with-open [admin-ds (db/datasource admin)]
        (jdbc/execute! admin-ds [(str "CREATE DATABASE " db-name)])
        (try
          (run/migrate! {:database cfg})
          (with-open [ds (db/datasource cfg)]
            (f cfg ds))
          (finally
            (jdbc/execute! admin-ds [(str "DROP DATABASE IF EXISTS " db-name " WITH (FORCE)")])))))))

(def old-record
  (support/osv-record {:id "OSV-OLD-1" :aliases ["CVE-2099-0100"] :ecosystem "PyPI" :package "requests"
                       :fixed "2.20.0" :vector support/medium-vector :summary "Old requests flaw"}))

(def critical-record
  (support/osv-record {:id "OSV-NEW-1" :aliases ["CVE-2099-0001"] :ecosystem "PyPI" :package "requests"
                       :fixed "2.20.0" :vector support/critical-vector :summary "Remote code execution in requests"}))

(def kev-record
  (support/osv-record {:id "OSV-NEW-2" :aliases ["CVE-2099-0002"] :ecosystem "PyPI" :package "jinja2"
                       :fixed "2.11.0" :vector support/medium-vector :summary "Sandbox escape in jinja2"}))

(def unjudged-record
  (support/osv-record {:id "OSV-NEW-3" :aliases ["CVE-2099-0003"] :ecosystem "PyPI" :package "requests"
                       :fixed "2.20.0" :vector support/critical-vector :summary "Header injection in requests"}))

(defn- write-feeds!
  [dir records]
  (support/write-zip! (io/file dir "osv" "PyPI" "all.zip") records)
  (support/write-json! (io/file dir "kev.json") (support/kev-catalog ["CVE-2099-0002"]))
  (spit (io/file dir "epss.csv") (support/epss-csv [["CVE-2099-0001" "0.42" "0.97"]]))
  (support/write-json! (io/file dir "kubernetes.json") (support/kubernetes-feed ["CVE-2099-0001"])))

(defn- file-url
  [file]
  (str (.toURI (io/file file))))

(defn- llm-response
  "Answer by the vulnerability in the prompt, as a provider would."
  [body]
  (let [prompt (get-in (json/read-str body :key-fn keyword) [:messages 1 :content])]
    (cond
      (str/includes? prompt "CVE-2099-0001") (support/openai-response "now" "Reachable from the public API.")
      (str/includes? prompt "CVE-2099-0002") (support/openai-response "digest" "Templates come only from the image.")
      :else (support/openai-response "digest" "Unexpected finding."))))

(defn- system
  [cfg ds posts llm-calls instant]
  {:alida/config cfg
   :sentinel/ds ds
   :sentinel/now (constantly (Instant/parse instant))
   :alida/sleep (fn [_])
   :alida/http-request (fn [{:keys [url body]}]
                         (cond
                           (= url slack-url)
                           (do (swap! posts conj (:text (json/read-str body :key-fn keyword)))
                               {:status 200 :body "ok"})

                           (= url openai/endpoint)
                           (do (swap! llm-calls inc)
                               (llm-response body))

                           :else
                           (throw (ex-info (str "Unexpected request: " url) {}))))})

(defn- query
  [ds sql & params]
  (jdbc/execute! ds (into [sql] params) db/jdbc-opts))

(def llm-cfg
  {:provider "openai" :model "gpt-test" :api_key "test-key"
   :max_retries 1 :prompt_policy_version "1"})

(defn- fixture
  "Two subjects' SBOMs, a prompt file and a config whose feeds are local files.
   `cfg` takes the verification section, nil for none."
  [db-cfg]
  (let [dir (support/temp-dir)
        feeds-dir (io/file dir "feeds")
        sbom-dir (io/file dir "sboms")
        prompt (doto (io/file dir "context.md") (spit "The web image serves the public API."))]
    (support/write-json! (io/file sbom-dir "web.cdx.json")
                         (support/sbom "example/web" "1.0.0"
                                       [["pkg:pypi/requests@2.19.0" "requests" "2.19.0"]
                                        ["pkg:pypi/jinja2@2.10" "jinja2" "2.10"]
                                        ["pkg:rpm/redhat/glibc@2.34-100.el9?arch=x86_64&distro=rhel-9.4" "glibc" "2.34-100.el9"]]
                                       [{:name "alida-sentinel:exposure" :value "internet-facing"}]))
    (support/write-json! (io/file sbom-dir "worker.cdx.json")
                         (support/sbom "example/worker" "3.1.0"
                                       [["pkg:pypi/requests@2.18.0" "requests" "2.18.0"]]))
    {:feeds-dir feeds-dir
     :cfg (fn [verification]
            (cond-> {:database db-cfg
                     :notifications {:slack_webhook_url slack-url :label "test"}
                     :feeds {:cache_dir (str (io/file dir "cache"))
                             :osv_base_url (file-url (io/file feeds-dir "osv"))
                             :kev_url (file-url (io/file feeds-dir "kev.json"))
                             :epss_url (file-url (io/file feeds-dir "epss.csv"))
                             :kubernetes_url (file-url (io/file feeds-dir "kubernetes.json"))}
                     :osv_scanner {:path (or (System/getenv "OSV_SCANNER") "osv-scanner")}}
              verification (assoc :verification verification)))
     :args {:scope "test" :sbom-paths [(str sbom-dir)] :prompt-path (str prompt)}}))

(deftest ^:integration scans-baseline-judge-alert-and-digest
  (with-temp-database
    (fn [db-cfg ds]
      (let [{:keys [feeds-dir cfg args]} (fixture db-cfg)
            llm-on llm-cfg
            posts (atom [])
            llm-calls (atom 0)]

        (testing "the first run is a baseline summary without the LLM"
          (write-feeds! feeds-dir [old-record])
          (let [result (run/scan! (system (cfg llm-on) ds posts llm-calls "2026-12-09T07:00:00Z") args)]
            (is (:baseline result))
            (is (= {"rpm/redhat" 1} (:unscanned_purls result)))
            (is (= 0 @llm-calls))
            (is (= 1 (count @posts)))
            (is (str/includes? (first @posts) "*Vulnerability baseline*: 1 known vulnerability across 2 subjects"))
            (let [snapshots (query ds "SELECT feed, source, final_url FROM alida_sentinel_feed_snapshots
                                       WHERE run_id = ?::uuid"
                                   (:run_id result))]
              (is (= #{"osv:PyPI" "kev" "epss" "kubernetes"} (set (map :feed snapshots))))
              (is (every? #(= (:source %) (:final_url %)) snapshots)))))

        (testing "new findings are judged; now goes out at once, the rest waits for the digest"
          (reset! posts [])
          (write-feeds! feeds-dir [old-record critical-record kev-record])
          (let [result (run/scan! (system (cfg llm-on) ds posts llm-calls "2026-12-09T08:00:00Z") args)
                rows (query ds "SELECT vulnerability_id, judgement, level, llm_verdict, kev, epss,
                                       verification_input_hash
                                FROM alida_sentinel_findings WHERE run_id = ?::uuid ORDER BY vulnerability_id"
                            (:run_id result))]
            (is (= 2 @llm-calls))
            (is (= [["CVE-2099-0001" "judged" "now" "now" false 0.42]
                    ["CVE-2099-0002" "judged" "this-week" "digest" true nil]
                    ["CVE-2099-0100" "known" nil nil false nil]]
                   (mapv (juxt :vulnerability_id :judgement :level :llm_verdict :kev :epss) rows)))
            (testing "the LLM lowered the KEV finding with a reason, and KEV held it at this week"
              (is (= "this-week" (:level (second rows)))))
            (is (= 2 (:count (first (query ds "SELECT count(*) FROM alida_verification_attestations")))))
            (is (= (set (keep :verification_input_hash rows))
                   (set (map :verification_input_hash
                             (query ds "SELECT verification_input_hash FROM alida_verification_attestations")))))
            (is (= 1 (count @posts)))
            (is (str/includes? (first @posts) "*Act now*: <https://osv.dev/vulnerability/CVE-2099-0001|"))
            (is (str/includes? (first @posts) "Why: Reachable from the public API."))
            (is (str/includes? (first @posts) "Kubernetes advisory: https://example.test/CVE-2099-0001"))
            (is (= "now" (:verification_verdict
                          (first (query ds "SELECT verification_verdict FROM alida_runs WHERE id = ?::uuid"
                                        (:run_id result))))))
            (is (= [["digest" "pending"]]
                   (mapv (juxt :delivery :status)
                         (query ds "SELECT delivery, status FROM alida_sentinel_alerts WHERE status = 'pending'"))))))

        (testing "with the LLM off a new finding still alerts, not judged, and the digest goes out after 09:00"
          (reset! posts [])
          (reset! llm-calls 0)
          (write-feeds! feeds-dir [old-record critical-record kev-record unjudged-record])
          (let [result (run/scan! (system (cfg (assoc llm-on :enabled false)) ds posts llm-calls
                                          "2026-12-09T10:00:00Z")
                                  args)]
            (is (= 0 @llm-calls))
            (is (= 1 (:not_judged result)))
            (is (= 2 (count @posts)))
            (is (str/includes? (first @posts) "CVE-2099-0003"))
            (is (str/includes? (first @posts) "Not judged, level from CVSS. LLM verification is disabled by config."))
            (is (str/includes? (second @posts) "*Vulnerability digest*: 1 new finding"))
            (is (str/includes? (second @posts) "*This week* (1)"))
            (is (str/includes? (second @posts) "Why: Templates come only from the image."))
            (is (empty? (query ds "SELECT id FROM alida_sentinel_alerts WHERE status = 'pending'")))))

        (testing "nothing new: no alerts, and the digest is not sent twice in one day"
          (reset! posts [])
          (let [result (run/scan! (system (cfg llm-on) ds posts llm-calls "2026-12-09T11:00:00Z") args)]
            (is (= 0 (:new result)))
            (is (empty? @posts))))))))

(deftest ^:integration a-failed-slack-post-is-retried-by-the-next-run
  (with-temp-database
    (fn [db-cfg ds]
      (let [sys (fn [status posts]
                  {:alida/config {:database db-cfg :notifications {:slack_webhook_url slack-url}}
                   :sentinel/ds ds
                   :alida/http-request (fn [{:keys [body]}]
                                         (swap! posts conj body)
                                         {:status status :body ""})})
            run-id (:id (ledger/create-run! ds run/spec {:scope "retry"}))
            posts (atom [])]
        (store/enqueue-alert! ds {:scope "retry" :run-id run-id :kind "finding" :delivery "now"
                                                  :entry {:id "CVE-2099-0001" :package "requests"
                                                          :ecosystem "PyPI" :subjects []}})
        (is (= {:sent 0 :failed 1 :skipped 0} (run/deliver-now! (sys 500 posts) ds "retry")))
        (is (= {:sent 1 :failed 0 :skipped 0} (run/deliver-now! (sys 200 posts) ds "retry")))
        (is (= {:sent 0 :failed 0 :skipped 0} (run/deliver-now! (sys 200 posts) ds "retry")))
        (is (= 2 (count @posts)))
        (is (= [2 "sent"] ((juxt :attempts :status) (first (query ds "SELECT * FROM alida_sentinel_alerts")))))))))

(deftest ^:integration a-delivery-failure-leaves-the-run-complete
  (with-temp-database
    (fn [db-cfg ds]
      (let [{:keys [feeds-dir cfg args]} (fixture db-cfg)
            posts (atom [])
            llm-calls (atom 0)
            sys #(system (cfg llm-cfg) ds posts llm-calls %)]
        (write-feeds! feeds-dir [old-record])
        (run/scan! (sys "2026-12-09T07:00:00Z") args)
        (write-feeds! feeds-dir [old-record critical-record])
        (let [error (try
                      (with-redefs [slack/now-text (fn [& _] (throw (ex-info "render failed" {})))]
                        (run/scan! (sys "2026-12-09T08:00:00Z") args))
                      nil
                      (catch clojure.lang.ExceptionInfo e e))
              run-id (:run_id (ex-data error))]
          (is (= :alida.sentinel/delivery-failed (:type (ex-data error))))
          (is (= "complete" (:lifecycle_status (first (query ds "SELECT lifecycle_status FROM alida_runs WHERE id = ?::uuid" run-id)))))
          (is (= ["pending"] (mapv :status (query ds "SELECT status FROM alida_sentinel_alerts WHERE run_id = ?::uuid" run-id)))))
        (testing "the next scan neither judges nor queues the finding again, and delivers the pending alert"
          (reset! llm-calls 0)
          (let [result (run/scan! (sys "2026-12-09T08:30:00Z") args)]
            (is (= 0 (:new result)))
            (is (= 0 @llm-calls))
            (is (= {:sent 1 :failed 0 :skipped 0} (get-in result [:delivery :now])))
            (is (str/includes? (last @posts) "CVE-2099-0001"))))))))

(defn- failure
  "The ex-data of what `f` throws, with its message."
  [f]
  (try
    (f)
    nil
    (catch clojure.lang.ExceptionInfo e
      (assoc (ex-data e) :message (ex-message e)))))

(deftest ^:integration a-failed-slack-post-fails-the-scan-and-the-next-one-delivers
  (with-temp-database
    (fn [db-cfg ds]
      (let [{:keys [feeds-dir cfg args]} (fixture db-cfg)
            posts (atom [])
            llm-calls (atom 0)
            slack-status (atom 200)
            sys (fn [instant]
                  (update (system (cfg llm-cfg) ds posts llm-calls instant) :alida/http-request
                          (fn [request]
                            #(if (and (= slack-url (:url %)) (not= 200 @slack-status))
                               {:status @slack-status :body ""}
                               (request %)))))]
        (write-feeds! feeds-dir [old-record])
        (run/scan! (sys "2026-12-09T07:00:00Z") args)
        (write-feeds! feeds-dir [old-record critical-record kev-record])

        (testing "both the immediate post and the digest are tried, and the saved run stays complete"
          (reset! slack-status 404)
          (let [{:keys [type message run_id delivery]} (failure #(run/scan! (sys "2026-12-09T10:00:00Z") args))]
            (is (= :alida.sentinel/delivery-failed type))
            (is (str/includes? message "Slack posts failed: 2"))
            (is (= [1 1] [(get-in delivery [:now :failed]) (get-in delivery [:digest :failed])]))
            (is (= 2 @llm-calls))
            (is (= "complete" (:lifecycle_status (first (query ds "SELECT lifecycle_status FROM alida_runs WHERE id = ?::uuid" run_id)))))
            (is (= #{"pending"} (set (map :status (query ds "SELECT status FROM alida_sentinel_alerts WHERE run_id = ?::uuid" run_id)))))))

        (testing "the next hour delivers both once, without judging the findings again"
          (reset! slack-status 200)
          (reset! posts [])
          (let [result (run/scan! (sys "2026-12-09T11:00:00Z") args)]
            (is (= 0 (:new result)))
            (is (= 2 @llm-calls))
            (is (= {:sent 1 :failed 0 :skipped 0} (get-in result [:delivery :now])))
            (is (= {:entries 1 :posts 1 :delivered 1 :failed 0 :sent true} (get-in result [:delivery :digest])))
            (is (= 2 (count @posts)))
            (is (empty? (query ds "SELECT id FROM alida_sentinel_alerts WHERE status = 'pending'")))))))))

(deftest ^:integration the-digest-command-fails-on-a-failed-post
  (with-temp-database
    (fn [db-cfg ds]
      (let [sys (fn [notifications status]
                  {:alida/config {:database db-cfg :notifications notifications}
                   :sentinel/ds ds
                   :sentinel/now (constantly (Instant/parse "2026-12-09T10:00:00Z"))
                   :alida/http-request (constantly {:status status :body ""})})
            webhook {:slack_webhook_url slack-url}
            run-id (:id (ledger/create-run! ds run/spec {:scope "digest"}))]
        (store/enqueue-alert! ds {:scope "digest" :run-id run-id :kind "finding" :delivery "digest"
                                  :entry {:id "CVE-2099-0001" :package "requests" :ecosystem "PyPI"
                                          :judgement "judged" :level "digest" :subjects []}})
        (is (= :alida.sentinel/delivery-failed
               (:type (failure #(run/digest! (sys webhook 500) {:scope "digest"})))))
        (testing "without a webhook nothing is posted and nothing fails"
          (is (= {:entries 1 :posts 1 :delivered 0 :failed 0 :sent false}
                 (:digest (run/digest! (sys {} 200) {:scope "digest"})))))
        (is (= {:entries 1 :posts 1 :delivered 1 :failed 0 :sent true}
               (:digest (run/digest! (sys webhook 200) {:scope "digest"}))))))))

(deftest ^:integration a-feed-failure-stops-the-run-before-the-scanner
  (with-temp-database
    (fn [db-cfg ds]
      (let [{:keys [feeds-dir cfg args]} (fixture db-cfg)
            scanner-runs (atom 0)
            sys (assoc (system (cfg nil) ds (atom []) (atom 0) "2026-12-09T07:00:00Z")
                       :sentinel/run-process (fn [_]
                                               (swap! scanner-runs inc)
                                               {:exit 0 :out "" :err ""}))]
        (write-feeds! feeds-dir [old-record])
        (io/delete-file (io/file feeds-dir "epss.csv"))
        (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Could not fetch feed epss"
                              (run/scan! sys args)))
        (is (= 0 @scanner-runs))
        (is (= "error" (:lifecycle_status (first (query ds "SELECT lifecycle_status FROM alida_runs")))))))))

(deftest ^:integration a-stale-feed-is-reported-then-fails-the-run
  (with-temp-database
    (fn [db-cfg ds]
      (let [{:keys [feeds-dir cfg args]} (fixture db-cfg)
            sys #(system (assoc-in (cfg nil) [:feeds :max_stale_hours] 24) ds (atom []) (atom 0) %)]
        (write-feeds! feeds-dir [old-record])
        (run/scan! (sys "2026-12-09T07:00:00Z") args)
        (io/delete-file (io/file feeds-dir "kev.json"))
        (testing "within the limit the cached copy is used and the summary names it"
          (let [result (run/scan! (sys "2026-12-09T19:00:00Z") args)]
            (is (= [{:feed "kev" :fetched_at "2026-12-09T07:00:00Z" :age_hours 12}]
                   (mapv #(select-keys % [:feed :fetched_at :age_hours]) (:stale_feeds result))))))
        (testing "past the limit the run fails"
          (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Feed kev could not be fetched.*older than 24 hours"
                                (run/scan! (sys "2026-12-10T08:00:00Z") args)))
          (is (= "error" (:lifecycle_status (first (query ds "SELECT lifecycle_status FROM alida_runs ORDER BY started_at DESC LIMIT 1"))))))))))

(deftest ^:integration a-digest-split-over-posts-resumes-where-a-post-failed
  (with-temp-database
    (fn [db-cfg ds]
      (let [run-id (:id (ledger/create-run! ds run/spec {:scope "split"}))
            statuses (atom [200 500])
            posts (atom [])
            sys {:alida/config {:database db-cfg :notifications {:slack_webhook_url slack-url}}
                 :sentinel/ds ds
                 :alida/http-request (fn [{:keys [body]}]
                                       (swap! posts conj (:text (json/read-str body :key-fn keyword)))
                                       (let [status (or (first @statuses) 200)]
                                         (swap! statuses rest)
                                         {:status status :body ""}))}
            slot (Instant/parse "2026-12-09T09:00:00Z")
            reasoning (apply str (repeat 900 "x"))]
        (doseq [i (range 120)]
          (store/enqueue-alert! ds {:scope "split" :run-id run-id :kind "finding" :delivery "digest"
                                    :entry {:id (str "CVE-2099-" i) :package "requests" :ecosystem "PyPI"
                                            :judgement "judged" :level "digest" :reasoning reasoning
                                            :subjects [{:subject "example/web" :version "1" :new true}]}}))
        (let [first-try (run/send-digest! sys ds "split" slot)
              sent-first (count (query ds "SELECT id FROM alida_sentinel_alerts WHERE status = 'sent'"))]
          (is (not (:sent first-try)))
          (is (< 0 sent-first 120))
          (is (= sent-first (:delivered first-try)))
          (is (nil? (store/last-digest-slot ds "split")))
          (let [second-try (run/send-digest! sys ds "split" slot)]
            (is (:sent second-try))
            (is (= 120 (+ sent-first (:delivered second-try))))
            (is (some? (store/last-digest-slot ds "split")))
            (is (every? #(<= (count %) slack/max-post-chars) @posts))
            (is (empty? (query ds "SELECT id FROM alida_sentinel_alerts WHERE status = 'pending'")))))))))
