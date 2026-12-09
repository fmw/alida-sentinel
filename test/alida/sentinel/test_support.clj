(ns alida.sentinel.test-support
  (:require [clojure.data.json :as json]
            [clojure.java.io :as io])
  (:import [java.nio.file Files]
           [java.nio.file.attribute FileAttribute]
           [java.util.zip ZipEntry ZipOutputStream]))

(defn temp-dir
  ^java.io.File []
  (.toFile (Files/createTempDirectory "alida-sentinel-test" (make-array FileAttribute 0))))

(defn write-json!
  [file value]
  (io/make-parents file)
  (spit file (json/write-str value))
  (io/file file))

(defn write-zip!
  "An OSV export zip holding one JSON file per record."
  [file records]
  (io/make-parents file)
  (with-open [out (ZipOutputStream. (io/output-stream file))]
    (doseq [record records]
      (.putNextEntry out (ZipEntry. (str (:id record) ".json")))
      (.write out (.getBytes ^String (json/write-str record) "UTF-8"))
      (.closeEntry out)))
  (io/file file))

(defn sbom
  ([subject version components]
   (sbom subject version components []))
  ([subject version components properties]
   {:bomFormat "CycloneDX"
    :specVersion "1.6"
    :version 1
    :metadata {:component {:type "container" :name subject :version version}
               :properties properties}
    :components (mapv (fn [[purl name pkg-version]]
                        {:type "library" :name name :version pkg-version :purl purl})
                      components)}))

(defn osv-record
  [{:keys [id aliases ecosystem package fixed vector summary]}]
  (cond-> {:id id
           :modified "2026-12-01T00:00:00Z"
           :published "2026-12-01T00:00:00Z"
           :aliases (or aliases [])
           :summary summary
           :details (str summary ".")
           :affected [{:package {:ecosystem ecosystem :name package}
                       :ranges [{:type "ECOSYSTEM"
                                 :events [{:introduced "0"} {:fixed fixed}]}]}]}
    vector (assoc :severity [{:type "CVSS_V3" :score vector}])))

(def critical-vector "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
(def medium-vector "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:N")

(defn kev-catalog
  [cves]
  {:catalogVersion "2026.12.09"
   :vulnerabilities (mapv (fn [cve] {:cveID cve
                                     :vendorProject "Example"
                                     :product "Example"
                                     :vulnerabilityName "Example flaw"
                                     :dateAdded "2026-12-01"
                                     :dueDate "2026-12-22"
                                     :requiredAction "Apply updates."
                                     :knownRansomwareCampaignUse "Unknown"})
                          cves)})

(defn epss-csv
  [rows]
  (apply str "#model_version:v2026.01.01,score_date:2026-12-09T00:00:00+0000\n"
         "cve,epss,percentile\n"
         (map (fn [[cve score percentile]] (str cve "," score "," percentile "\n")) rows)))

(defn kubernetes-feed
  [items]
  {:version "https://jsonfeed.org/version/1.1"
   :_kubernetes_io {:updated_at "2026-12-09T00:00:00Z"}
   :items (mapv (fn [cve] {:id cve
                           :url (str "https://example.test/" cve)
                           :title (str cve " example advisory")
                           :date_published "2026-12-01T00:00:00Z"})
                items)})

(defn openai-response
  [verdict reasoning]
  {:status 200
   :body (json/write-str
          {:choices [{:message {:content (json/write-str {:verdict verdict
                                                          :reasoning reasoning
                                                          :findings []
                                                          :security_findings []})}}]})})
