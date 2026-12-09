(ns alida.sentinel.feeds-test
  (:require [alida.core.digest :as digest]
            [alida.sentinel.feeds :as feeds]
            [alida.sentinel.test-support :as support]
            [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]])
  (:import [java.util.zip GZIPOutputStream]))

(deftest osv-url-encodes-the-ecosystem
  (is (= "https://osv.example/PyPI/all.zip" (feeds/osv-url "https://osv.example/" "PyPI")))
  (is (= "https://osv.example/Red%20Hat/all.zip" (feeds/osv-url "https://osv.example" "Red Hat"))))

(defn- stub-sys
  [responses requests]
  {:alida/http-request (fn [request]
                         (swap! requests conj request)
                         (let [response (first @responses)]
                           (swap! responses rest)
                           (if (instance? Exception response) (throw response) response)))
   :alida/sleep (fn [_])})

(deftest fetch-caches-and-revalidates
  (let [file (io/file (support/temp-dir) "kev.json")
        requests (atom [])
        responses (atom [{:status 200 :headers {"etag" "\"v1\""} :body "first"}
                         {:status 304 :headers {} :body nil}
                         {:status 200 :headers {"etag" "\"v2\""} :body "second"}])
        sys (stub-sys responses requests)
        first-snapshot (feeds/fetch! sys "kev" "https://feed.example/kev.json" file)
        second-snapshot (feeds/fetch! sys "kev" "https://feed.example/kev.json" file)
        third-snapshot (feeds/fetch! sys "kev" "https://feed.example/kev.json" file)]
    (is (= (digest/sha-256 "first") (:sha256 first-snapshot)))
    (is (false? (:not_modified first-snapshot)))
    (testing "a 304 reuses the cached copy and its hash"
      (is (= "\"v1\"" (get-in (second @requests) [:headers "If-None-Match"])))
      (is (= (:sha256 first-snapshot) (:sha256 second-snapshot)))
      (is (:not_modified second-snapshot)))
    (is (= (digest/sha-256 "second") (:sha256 third-snapshot)))
    (is (= "second" (slurp file)))))

(deftest fetch-falls-back-to-a-stale-cache
  (let [file (io/file (support/temp-dir) "kev.json")
        requests (atom [])]
    (feeds/fetch! (assoc (stub-sys (atom [{:status 200 :headers {} :body "cached"}]) requests)
                         :sentinel/now (constantly (java.time.Instant/parse "2026-12-09T00:00:00Z")))
                  "kev" "https://feed.example/kev.json" file)
    (let [snapshot (feeds/fetch! (assoc (stub-sys (atom (repeat 4 {:status 503 :headers {}})) requests)
                                        :sentinel/now (constantly (java.time.Instant/parse "2026-12-11T00:00:00Z")))
                                 "kev" "https://feed.example/kev.json" file)]
      (is (:stale snapshot))
      (is (= (digest/sha-256 "cached") (:sha256 snapshot)))
      (testing "the snapshot keeps the time of the last successful fetch"
        (is (= "2026-12-09T00:00:00Z" (:fetched_at snapshot))))))
  (testing "without a cached copy the failure stops the run"
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"Could not fetch feed kev"
                          (feeds/fetch! (stub-sys (atom [{:status 404 :headers {}}]) (atom []))
                                        "kev" "https://feed.example/kev.json"
                                        (io/file (support/temp-dir) "kev.json"))))))

(deftest fetch-reads-file-urls
  (let [source (io/file (support/temp-dir) "feed.json")
        _ (spit source "local")
        snapshot (feeds/fetch! {} "kev" (str (.toURI source)) (io/file (support/temp-dir) "kev.json"))]
    (is (= (digest/sha-256 "local") (:sha256 snapshot)))
    (is (= "local" (slurp (:path snapshot))))))

(deftest parsers
  (is (= {:version "2026.12.09" :due "2026-12-22"}
         (let [{:keys [version entries]} (feeds/parse-kev (json/write-str (support/kev-catalog ["CVE-2026-1"])))]
           {:version version :due (get-in entries ["CVE-2026-1" :dueDate])})))
  (is (= {:version "2026-12-01T00:00:00Z"
          :entries {"CVE-2026-1" {:title "CVE-2026-1 example advisory"
                                  :url "https://example.test/CVE-2026-1"
                                  :published "2026-12-01T00:00:00Z"}}}
         (feeds/parse-kubernetes (json/write-str (assoc-in (support/kubernetes-feed ["CVE-2026-1"])
                                                           [:_kubernetes_io :updated_at]
                                                           "2026-12-01T00:00:00Z"))))))

(deftest parse-epss-keeps-only-the-asked-cves-and-reads-gzip
  (let [csv (support/epss-csv [["CVE-2026-1" "0.97" "0.999"] ["CVE-2026-2" "0.01" "0.2"]])
        plain (io/file (support/temp-dir) "epss.csv")
        gz (io/file (support/temp-dir) "epss.csv.gz")]
    (spit plain csv)
    (with-open [out (GZIPOutputStream. (io/output-stream gz))]
      (.write out (.getBytes ^String csv "UTF-8")))
    (doseq [f [plain gz]]
      (is (= {:version "2026-12-09T00:00:00+0000"
              :entries {"CVE-2026-1" {:score 0.97 :percentile 0.999}}}
             (feeds/parse-epss f #{"CVE-2026-1"}))))))
