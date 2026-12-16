(ns alida.sentinel.main-test
  (:require [alida.core.db :as db]
            [alida.sentinel.config :as config]
            [alida.sentinel.main :as main]
            [alida.sentinel.run :as run]
            [clojure.string :as str]
            [clojure.test :refer [deftest is]])
  (:import [java.io Closeable]
           [java.time Instant]))

(deftest usage-errors-exit-with-two
  (doseq [[argv expected] [[[] "Unknown command: (none)"]
                          [["frobnicate" "--config" "c.yaml"] "Unknown command: frobnicate"]
                          [["scan" "--prompt" "p.md" "--sbom" "a.cdx.json"] "--config is required"]
                          [["scan" "--config" "c.yaml" "--sbom" "a.cdx.json"] "scan needs --prompt"]
                          [["scan" "--config" "c.yaml" "--prompt" "p.md"] "scan needs at least one --sbom"]
                          [["digest" "--config" "c.yaml" "extra"] "Unexpected arguments: extra"]]]
    (let [{:keys [exit-code message]} (main/run argv)]
      (is (= 2 exit-code) (pr-str argv))
      (is (str/starts-with? message expected) (pr-str argv)))))

(deftest help-exits-with-zero
  (is (= 0 (:exit-code (main/run ["--help"])))))

(deftest a-scan-whose-alerts-were-not-delivered-exits-with-one
  (with-redefs [config/load! (constantly {})
                run/migrate! (constantly nil)
                db/datasource (fn [& _] (reify Closeable (close [_])))]
    (let [argv ["scan" "--config" "c.yaml" "--prompt" "p.md" "--sbom" "a.cdx.json"]]
      (with-redefs [run/scan! (fn [& _] {:delivery {:now {:sent 1 :failed 0}}})]
        (is (= 0 (:exit-code (main/run argv)))))
      (with-redefs [run/scan! (fn [& _] (throw (ex-info "Slack posts failed: 1."
                                                        {:type :alida.sentinel/delivery-failed})))]
        (let [{:keys [exit-code message]} (main/run argv)]
          (is (= 1 exit-code))
          (is (str/starts-with? message "alida-sentinel scan failed: Slack posts failed: 1.")))))))

(deftest digest-slot-is-the-latest-daily-time-passed
  (let [cfg {:digest {:time "09:00" :timezone "Europe/Paris"}}]
    (is (= (Instant/parse "2026-12-09T08:00:00Z")
           (run/digest-slot cfg (Instant/parse "2026-12-09T08:00:00Z"))))
    (is (= (Instant/parse "2026-12-08T08:00:00Z")
           (run/digest-slot cfg (Instant/parse "2026-12-09T07:59:59Z"))))
    (is (= (Instant/parse "2026-12-09T09:00:00Z")
           (run/digest-slot {} (Instant/parse "2026-12-09T23:00:00Z"))))))
