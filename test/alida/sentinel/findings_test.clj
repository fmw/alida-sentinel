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

(defn- bitnami-record
  "A Bitnami OSV record as osv-scanner returns it, trimmed: its CVSS vector
   sits only under affected[]."
  [id aliases package fixed vector-type vector]
  {:id id
   :aliases aliases
   :summary (str "Flaw in " package)
   :database_specific {:severity "High"}
   :affected [{:package {:ecosystem "Bitnami" :name package :purl (str "pkg:bitnami/" package)}
               :ranges [{:type "SEMVER" :events [{:introduced "0"} {:fixed fixed}]}]
               :severity [{:type vector-type :score vector}]}]})

(defn- bitnami-result
  [package version id aliases record]
  {:source {:path "/sbom/gitlab.cdx.json" :type "sbom"}
   :packages [{:package {:name package :version version :ecosystem "Bitnami"
                         :purl (str "pkg:bitnami/" package "@" version)}
               :groups [{:ids [id] :aliases (into [id] aliases) :max_severity ""}]
               :vulnerabilities [record]}]})

(deftest from-scan-scores-bitnami-vectors-under-affected
  (let [v3 (bitnami-record "BIT-redis-2022-24834" ["CVE-2022-24834" "GHSA-p8x2-9v9q-c838"] "redis" "7.0.12"
                           "CVSS_V3" "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H")
        v4 (bitnami-record "BIT-gitlab-2025-25291" ["CVE-2025-25291" "GHSA-4vc4-m8qh-g8jm"] "gitlab" "17.9.2"
                           "CVSS_V4" (str "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
                                          "/E:X/CR:X/IR:X/AR:X/MAV:X/MAC:X/MAT:X/MPR:X/MUI:X/MVC:X/MVI:X/MVA:X"
                                          "/MSC:X/MSI:X/MSA:X/S:X/AU:X/R:X/V:X/RE:X/U:X"))
        unparsable (assoc-in v3 [:affected 0 :severity 0 :score] "CVSS:3.1/AV:Q")
        scan {:results [(bitnami-result "redis" "7.0.0" "BIT-redis-2022-24834" (:aliases v3) v3)
                        (bitnami-result "gitlab" "17.8.0" "BIT-gitlab-2025-25291" (:aliases v4) v4)]}
        subjects {"/sbom/gitlab.cdx.json" {:subject "bitnami/gitlab" :subject_version "17.8.0" :properties {}}}
        by-id (into {} (map (juxt :id identity)) (findings/from-scan scan subjects))]
    (is (= [8.8 "this-week"] ((juxt :max_cvss :cvss_level) (by-id "CVE-2022-24834"))))
    (testing "a CVSS 4.0 vector is scored too"
      (is (= [9.3 "now"] ((juxt :max_cvss :cvss_level) (by-id "CVE-2025-25291")))))
    (testing "osv-scanner's own max_severity wins when it has one"
      (let [scored (assoc-in scan [:results 0 :packages 0 :groups 0 :max_severity] "9.0")]
        (is (= 9.0 (:max_cvss (first (findings/from-scan scored subjects)))))))
    (testing "a vector that does not parse leaves the score empty"
      (let [broken (assoc-in scan [:results 0 :packages 0 :vulnerabilities 0] unparsable)]
        (is (nil? (:max_cvss (first (findings/from-scan broken subjects)))))))))
