(ns alida.sentinel.findings
  "Findings are vulnerabilities in packages of the scanned subjects. One finding
   is one vulnerability in one package, across every subject that contains it,
   so a library shared by many images is judged and alerted once."
  (:require [alida.core.verdict :as verdict]
            [clojure.string :as str])
  (:import [us.springett.cvss Cvss MalformedVectorException]))

(def scale
  "Urgency levels, least urgent first as core's verdict scales are ordered."
  {:verdicts ["digest" "this-week" "now"]
   :outcome-labels {"digest" "digest"
                    "this-week" "this week"
                    "now" "now"}})

(def kev-floor "this-week")

(defn level-label
  [level]
  (verdict/outcome-label scale level))

(defn- rank
  [level]
  (.indexOf ^java.util.List (verdict/verdicts scale) level))

(defn lower?
  [level than]
  (< (rank level) (rank than)))

(defn strictest
  [& levels]
  (apply verdict/strictest scale levels))

(defn cvss-level
  "The level the CVSS base score suggests. It is the LLM's starting point and
   the level of a finding the LLM did not judge, never a floor on a judged one."
  [max-cvss]
  (cond
    (nil? max-cvss) "digest"
    (>= max-cvss 9.0) "now"
    (>= max-cvss 7.0) "this-week"
    :else "digest"))

(defn floor-level
  "A known exploited vulnerability never goes below this-week."
  [{:keys [kev]}]
  (if kev kev-floor "digest"))

(defn unjudged-level
  [finding]
  (strictest (:cvss_level finding) (floor-level finding)))

(defn judged-level
  "The LLM verdict, held at the KEV floor. A verdict below the CVSS level must
   carry a reason; without one the CVSS level stands."
  [finding {:keys [verdict reasoning]}]
  (let [chosen (if (and (lower? verdict (:cvss_level finding))
                        (str/blank? reasoning))
                 (:cvss_level finding)
                 verdict)]
    (strictest chosen (floor-level finding))))

(defn representative-id
  "A CVE when the group has one, since KEV, EPSS and the Kubernetes feed key on
   CVEs; otherwise the first id. Sorted so the choice is stable across runs."
  [ids]
  (let [sorted (sort ids)]
    (or (first (filter #(str/starts-with? % "CVE-") sorted))
        (first sorted))))

(defn- parse-score
  [s]
  (when-not (str/blank? s)
    (try (Double/parseDouble (str/trim s)) (catch NumberFormatException _ nil))))

(defn- vector-score
  "The base score of a CVSS v2, v3.x or v4.0 vector; nil when it does not parse."
  [vector]
  (when (string? vector)
    (try
      (some-> (Cvss/fromVector vector) .calculateScore .getBaseScore)
      (catch MalformedVectorException _ nil))))

(defn- affected-cvss
  "The highest score among the records' per-package severities. osv-scanner's
   max_severity reads only a record's top-level severity, and Bitnami puts its
   vectors under affected[] alone."
  [records]
  (some->> records
           (mapcat :affected)
           (mapcat :severity)
           (keep (comp vector-score :score))
           seq
           (apply max)))

(defn- match-rows
  "Flatten osv-scanner's JSON into one row per vulnerability group, package and
   SBOM. `subject-by-path` maps an SBOM's canonical path to its subject."
  [scan subject-by-path]
  (for [{:keys [source packages]} (:results scan)
        :let [sbom (subject-by-path (:path source))]
        {:keys [package groups vulnerabilities]} packages
        {:keys [ids aliases max_severity]} groups
        :let [all-ids (into (sorted-set) (concat ids aliases))
              records (filterv #(contains? (set ids) (:id %)) vulnerabilities)]]
    {:id (representative-id all-ids)
     :aliases all-ids
     :ecosystem (:ecosystem package)
     :package (:name package)
     :max_cvss (or (parse-score max_severity) (affected-cvss records))
     :records records
     :location {:subject (:subject sbom (:path source))
                :subject_version (:subject_version sbom)
                :properties (:properties sbom {})
                :version (:version package)
                :purl (:purl package)}}))

(defn finding-key
  [{:keys [id ecosystem package]}]
  [id ecosystem package])

(defn- merge-rows
  [rows]
  (let [first-row (first rows)
        records (->> rows (mapcat :records) (reduce #(assoc %1 (:id %2) %2) (sorted-map)) vals vec)
        max-cvss (some->> rows (keep :max_cvss) seq (apply max))]
    {:id (:id first-row)
     :aliases (into (sorted-set) (mapcat :aliases) rows)
     :ecosystem (:ecosystem first-row)
     :package (:package first-row)
     :max_cvss max-cvss
     :cvss_level (cvss-level max-cvss)
     :records records
     :locations (->> rows
                     (map :location)
                     distinct
                     (sort-by (juxt :subject :version))
                     vec)}))

(defn from-scan
  [scan subject-by-path]
  (->> (match-rows scan subject-by-path)
       (group-by finding-key)
       (sort-by key)
       (mapv (comp merge-rows val))))

(defn- location-tuples
  [{:keys [ecosystem package aliases]} {:keys [subject]}]
  (map (fn [alias] [subject ecosystem package alias]) aliases))

(defn seen-tuples
  "Every (subject, ecosystem, package, alias) of a run's findings. Matching on
   any alias keeps a finding known when its advisory later gains a CVE alias
   and its representative id changes."
  [findings]
  (into #{}
        (mapcat (fn [finding]
                  (mapcat #(location-tuples finding %) (:locations finding))))
        findings))

(defn mark-new
  "Flag each location absent from the previous run's `seen` tuples, and each
   finding with at least one such location."
  [findings seen]
  (mapv (fn [finding]
          (let [locations (mapv (fn [location]
                                  (assoc location :new (not-any? seen (location-tuples finding location))))
                                (:locations finding))]
            (assoc finding
                   :locations locations
                   :new (boolean (some :new locations)))))
        findings))

(defn cves
  [findings]
  (into (sorted-set)
        (comp (mapcat :aliases) (filter #(str/starts-with? % "CVE-")))
        findings))

(defn enrich
  "Attach the KEV entry, EPSS score and Kubernetes advisory of the first alias
   that has one."
  [finding {:keys [kev epss kubernetes]}]
  (let [lookup (fn [m] (some #(get m %) (:aliases finding)))
        kev-entry (lookup kev)]
    (assoc finding
           :kev (some? kev-entry)
           :kev_entry kev-entry
           :epss (lookup epss)
           :kubernetes_advisory (lookup kubernetes))))
