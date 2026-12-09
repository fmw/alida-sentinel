(ns alida.sentinel.slack-test
  (:require [alida.sentinel.slack :as slack]
            [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]))

(def entry
  {:id "CVE-2026-1" :ecosystem "PyPI" :package "requests" :summary "Flaw <in> parser"
   :max_cvss 9.8 :kev true :kev_due "2026-12-22" :epss {:score 0.5}
   :judgement "judged" :level "now" :reasoning "Reachable from the internet."
   :subjects [{:subject "example/web" :subject_version "1.4.2" :version "2.19.0" :new true}]})

(deftest now-text-shows-the-finding-and-its-reason
  (let [text (slack/now-text "test" entry)]
    (is (str/starts-with? text "[test] :rotating_light: *Act now*"))
    (is (str/includes? text "<https://osv.dev/vulnerability/CVE-2026-1|CVE-2026-1>"))
    (is (str/includes? text "Flaw &lt;in&gt; parser"))
    (is (str/includes? text "CVSS 9.8 · KEV, due 2026-12-22 · EPSS 0.500"))
    (is (str/includes? text "Affects: example/web 1.4.2 (requests 2.19.0) *new*"))
    (is (str/includes? text "Why: Reachable from the internet."))))

(deftest not-judged-findings-say-so
  (let [text (slack/now-text nil (assoc entry :judgement "not-judged" :reasoning nil
                                        :judgement_error "LLM verification failed: timeout"))]
    (is (str/includes? text "not judged"))
    (is (str/includes? text "Not judged, level from CVSS. LLM verification failed: timeout"))
    (is (not (str/includes? text "Why:")))))

(deftest digest-text-groups-by-level
  (let [text (slack/digest-text nil [(assoc entry :level "digest" :id "CVE-2026-2")
                                     (assoc entry :level "this-week")])]
    (is (str/starts-with? text "*Vulnerability digest*: 2 new findings"))
    (is (< (str/index-of text "*This week* (1)") (str/index-of text "*Digest* (1)")))))

(deftest baseline-text-summarises
  (let [found [{:id "CVE-1" :package "a" :max_cvss 9.8 :cvss_level "now" :kev false}
               {:id "CVE-2" :package "b" :max_cvss 5.0 :cvss_level "digest" :kev true}]
        text (slack/baseline-text nil (slack/baseline-entry found [{:subject "x"} {:subject "x"}]))]
    (testing "counts survive a JSON round trip, whose keys come back as keywords"
      (is (= text (slack/baseline-text nil (json/read-str
                                            (json/write-str
                                             (slack/baseline-entry found [{:subject "x"}]))
                                            :key-fn keyword)))))
    (is (str/includes? text "2 known vulnerabilities across 1 subject, 1 in KEV"))
    (is (str/includes? text "now 1, this week 0, digest 1"))
    (is (str/includes? text "Most severe: CVE-2 in b (5.0) KEV, CVE-1 in a (9.8)"))))

(defn- big-entry
  [i level]
  (assoc entry
         :id (str "CVE-2026-" i)
         :level level
         :reasoning (apply str (repeat 40 "Reachable through the public API. "))
         :subjects (mapv (fn [s] {:subject (str "example/service-" s) :subject_version "1.0.0"
                                  :version "2.19.0" :new (even? s)})
                         (range 6))))

(deftest digest-chunks-stay-under-slacks-limit-and-carry-every-entry-once
  (let [items (mapv (fn [i] {:id i :entry (big-entry i (if (zero? (mod i 3)) "this-week" "digest"))})
                    (range 100))
        chunks (slack/digest-chunks "test" items :entry)
        texts (map :text chunks)]
    (is (< 1 (count chunks)))
    (is (every? #(<= (count %) slack/max-post-chars) texts))
    (is (= (sort (map :id items)) (sort (map :id (mapcat :items chunks)))))
    (testing "every entry's id appears in exactly one message"
      (is (every? (fn [{:keys [entry]}]
                    (= 1 (count (filter #(str/includes? % (str "|" (:id entry) ">")) texts))))
                  items)))
    (testing "this-week entries come first, and each part says which it is"
      (is (every? #(= "this-week" (get-in % [:entry :level])) (:items (first chunks))))
      (is (str/includes? (first texts) (str "100 new findings, part 1 of " (count chunks)))))))

(deftest a-single-small-digest-is-one-unnumbered-message
  (let [[chunk :as chunks] (slack/digest-chunks nil [{:entry entry}] :entry)]
    (is (= 1 (count chunks)))
    (is (str/starts-with? (:text chunk) "*Vulnerability digest*: 1 new finding\n"))))

(deftest one-entry-stays-bounded
  (let [subjects (mapv (fn [s] {:subject (str "example/s" s) :version "1" :new (= s 14)}) (range 15))
        text (slack/now-text nil (assoc entry :subjects subjects
                                        :reasoning (apply str (repeat 5000 "x"))))]
    (is (str/includes? text "example/s14 (requests 1) *new*, example/s0"))
    (is (str/includes? text " and 5 more"))
    (is (< (count text) 2500))))
