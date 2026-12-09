(ns alida.sentinel.judge-test
  (:require [alida.core.llm.openai]
            [alida.sentinel.judge :as judge]
            [alida.sentinel.test-support :as support]
            [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]))

(def verification
  {:provider "openai" :model "gpt-test" :api_key "test-key"
   :max_retries 1 :attestations {:enabled false}})

(def finding
  {:id "CVE-2026-1" :aliases #{"CVE-2026-1" "GHSA-1"} :ecosystem "PyPI" :package "requests"
   :max_cvss 9.8 :cvss_level "now" :kev false
   :locations [{:subject "example/web" :version "2.19.0" :new true :properties {}}]
   :records [{:id "GHSA-1" :summary "Example flaw" :details (apply str (repeat 5000 "x"))}]})

(defn- sys-with
  [responses requests]
  {:alida/http-request (fn [request]
                         (swap! requests conj (json/read-str (:body request) :key-fn keyword))
                         (let [response (first @responses)]
                           (swap! responses rest)
                           response))
   :alida/sleep (fn [_])})

(deftest the-system-prompt-carries-the-deployment-context
  (let [prompt (judge/system-prompt "  Only the web service is internet-facing.\n")]
    (is (str/starts-with? prompt judge/instructions))
    (is (str/includes? prompt "<<<\nOnly the web service is internet-facing.\n>>>"))))

(deftest the-finding-prompt-has-no-run-identifiers-and-bounded-details
  (let [parsed (json/read-str (judge/prompt finding) :key-fn keyword)]
    (is (= "now" (:cvss_level parsed)))
    (is (= ["CVE-2026-1" "GHSA-1"] (:aliases parsed)))
    (is (< (count (get-in parsed [:records 0 :details])) 4100))
    (is (= (judge/prompt finding) (judge/prompt finding)))))

(deftest read-context-refuses-empty-and-oversized-files
  (let [dir (support/temp-dir)
        empty-file (doto (java.io.File. dir "empty.md") (spit " \n"))
        big (doto (java.io.File. dir "big.md") (spit (apply str (repeat (inc judge/max-context-bytes) "x"))))]
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"empty" (judge/read-context! (str empty-file))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"exceeds" (judge/read-context! (str big))))))

(deftest judged-findings-carry-the-verdict-and-input-hash
  (let [requests (atom [])
        sys (sys-with (atom [(support/openai-response "digest" "The vulnerable parser is not used.")]) requests)
        [judged] (judge/judge-all sys nil verification (judge/policy "context") "run-1" [finding])]
    (is (= "judged" (:judgement judged)))
    (is (= "digest" (:level judged)))
    (is (= "digest" (:llm_verdict judged)))
    (is (= "provider" (:llm_result_source judged)))
    (is (= 64 (count (:verification_input_hash judged))))
    (testing "the run id stays out of what the provider sees"
      (is (not (str/includes? (pr-str @requests) "run-1"))))))

(deftest a-failed-or-disabled-llm-leaves-findings-not-judged-at-cvss-level
  (testing "disabled"
    (let [[result] (judge/judge-all {} nil nil (judge/policy "context") "run-1" [finding])]
      (is (= "not-judged" (:judgement result)))
      (is (= "now" (:level result)))
      (is (str/includes? (:judgement_error result) "disabled"))))
  (testing "provider errors stop after three consecutive failures"
    (let [requests (atom [])
          sys (sys-with (atom (repeat {:status 401 :body "{}" :headers {}})) requests)
          results (judge/judge-all sys nil verification (judge/policy "context") "run-1"
                                   (repeat 5 finding))]
      (is (every? #(= "not-judged" (:judgement %)) results))
      (is (= 3 (count @requests)))
      (is (str/includes? (:judgement_error (last results)) "repeated provider failures"))))
  (testing "a verdict off the scale is a failure, not a level"
    (let [sys (sys-with (atom [(support/openai-response "pass" "fine")]) (atom []))
          [result] (judge/judge-all sys nil verification (judge/policy "context") "run-1" [finding])]
      (is (= "not-judged" (:judgement result))))))
