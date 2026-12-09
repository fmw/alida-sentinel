(ns alida.sentinel.findings-test
  (:require [alida.sentinel.findings :as findings]
            [clojure.test :refer [deftest is testing]]))

(deftest cvss-level-thresholds
  (is (= "now" (findings/cvss-level 9.0)))
  (is (= "this-week" (findings/cvss-level 8.9)))
  (is (= "this-week" (findings/cvss-level 7.0)))
  (is (= "digest" (findings/cvss-level 6.9)))
  (is (= "digest" (findings/cvss-level nil))))

(deftest judged-level-lets-the-llm-lower-with-a-reason
  (let [critical {:cvss_level "now" :kev false}]
    (is (= "digest" (findings/judged-level critical {:verdict "digest" :reasoning "Not reachable."})))
    (testing "a lower verdict without a reason keeps the CVSS level"
      (is (= "now" (findings/judged-level critical {:verdict "digest" :reasoning "  "}))))
    (testing "a higher verdict needs no reason"
      (is (= "now" (findings/judged-level {:cvss_level "digest" :kev false}
                                          {:verdict "now" :reasoning ""}))))))

(deftest kev-findings-never-go-below-this-week
  (is (= "this-week" (findings/judged-level {:cvss_level "now" :kev true}
                                            {:verdict "digest" :reasoning "Mitigated."})))
  (is (= "now" (findings/judged-level {:cvss_level "digest" :kev true}
                                      {:verdict "now" :reasoning "Exposed."})))
  (is (= "this-week" (findings/unjudged-level {:cvss_level "digest" :kev true})))
  (is (= "now" (findings/unjudged-level {:cvss_level "now" :kev false}))))

(deftest representative-id-prefers-cves
  (is (= "CVE-2026-0001" (findings/representative-id #{"GHSA-aaaa" "CVE-2026-0001" "PYSEC-1"})))
  (is (= "GHSA-aaaa" (findings/representative-id #{"PYSEC-1" "GHSA-aaaa"}))))

(defn- scan-result
  [path package version groups]
  {:source {:path path :type "sbom"}
   :packages [{:package {:name package :version version :ecosystem "PyPI"
                         :purl (str "pkg:pypi/" package "@" version)}
               :groups groups
               :vulnerabilities [{:id "GHSA-1" :summary "Example flaw"}]}]})

(def subjects
  {"/sbom/web.cdx.json" {:subject "example/web" :subject_version "1.0" :properties {}}
   "/sbom/worker.cdx.json" {:subject "example/worker" :subject_version "2.0" :properties {}}})

(deftest from-scan-groups-one-vulnerability-per-package-across-subjects
  (let [group {:ids ["GHSA-1"] :aliases ["CVE-2026-1" "GHSA-1"] :max_severity "9.8"}
        scan {:results [(scan-result "/sbom/web.cdx.json" "requests" "2.19.0" [group])
                        (scan-result "/sbom/worker.cdx.json" "requests" "2.18.0"
                                     [(assoc group :max_severity "7.5")])]}
        [finding :as all] (findings/from-scan scan subjects)]
    (is (= 1 (count all)))
    (is (= "CVE-2026-1" (:id finding)))
    (is (= 9.8 (:max_cvss finding)))
    (is (= "now" (:cvss_level finding)))
    (is (= [["example/web" "2.19.0"] ["example/worker" "2.18.0"]]
           (mapv (juxt :subject :version) (:locations finding))))
    (is (= ["GHSA-1"] (mapv :id (:records finding))))))

(deftest mark-new-matches-on-any-alias-and-subject
  (let [previous [{:ecosystem "PyPI" :package "requests" :aliases #{"GHSA-1"}
                   :locations [{:subject "example/web"}]}]
        current [{:id "CVE-2026-1" :ecosystem "PyPI" :package "requests"
                  :aliases #{"GHSA-1" "CVE-2026-1"}
                  :locations [{:subject "example/web" :version "2.19.1"}
                              {:subject "example/worker" :version "2.18.0"}]}
                 {:id "CVE-2026-2" :ecosystem "PyPI" :package "requests"
                  :aliases #{"CVE-2026-2"}
                  :locations [{:subject "example/web" :version "2.19.1"}]}]
        [gained-alias other] (findings/mark-new current (findings/seen-tuples previous))]
    (testing "a version bump and a gained CVE alias stay known; a new subject is new"
      (is (:new gained-alias))
      (is (= [false true] (mapv :new (:locations gained-alias)))))
    (is (:new other))
    (testing "nothing is new against the same findings"
      (is (not-any? :new (findings/mark-new previous (findings/seen-tuples previous)))))))

(deftest enrich-looks-up-every-alias
  (let [finding (findings/enrich {:aliases #{"GHSA-1" "CVE-2026-1"}}
                                 {:kev {"CVE-2026-1" {:dueDate "2026-12-22"}}
                                  :epss {"CVE-2026-1" {:score 0.5 :percentile 0.9}}
                                  :kubernetes {}})]
    (is (:kev finding))
    (is (= {:score 0.5 :percentile 0.9} (:epss finding)))
    (is (nil? (:kubernetes_advisory finding)))))
