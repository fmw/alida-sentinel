(ns alida.sentinel.scanner
  "Matching SBOMs against the cached OSV databases with osv-scanner, offline."
  (:require [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.java.process :as process]
            [clojure.string :as str])
  (:import [java.io File]))

;; osv-scanner exit codes: 1 means vulnerabilities were found and 128 that the
;; SBOMs listed no packages it could match; both are successful scans.
(def ^:private success-exit-codes #{0 1 128})

(defn- run-process!
  "Run a command and return {:exit :out :err}. Tests replace it through
   :sentinel/run-process in the system map."
  [sys {:keys [command env]}]
  (if-let [run-fn (:sentinel/run-process sys)]
    (run-fn {:command command :env env})
    (let [proc (apply process/start {:env env :out :pipe :err :pipe} command)
          out (future (slurp (process/stdout proc)))
          err (future (slurp (process/stderr proc)))]
      {:exit (.waitFor ^Process proc)
       :out @out
       :err @err})))

(defn missing-ecosystems
  "Ecosystems whose offline database osv-scanner reported missing."
  [stderr]
  (into (sorted-set)
        (map second)
        (re-seq #"could not load db for (.+?) ecosystem" (or stderr ""))))

(defn scan!
  "Scan the SBOM files against the databases under `db-dir`. Returns
   {:scan parsed-json} or {:missing-ecosystems #{...}} when databases are absent."
  [sys {:keys [path]} db-dir sbom-paths]
  (let [output (File/createTempFile "osv-scanner" ".json")]
    (try
      (let [{:keys [exit err]} (run-process!
                                sys
                                {:command (concat [(or path "osv-scanner") "scan" "source"
                                                   "--offline" "--format" "json"
                                                   "--output-file" (.getPath output)]
                                                  (mapcat (fn [p] ["-L" p]) sbom-paths))
                                 :env {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY" (.getPath (io/file db-dir))}})
            missing (missing-ecosystems err)]
        (cond
          (seq missing)
          {:missing-ecosystems missing}

          (contains? success-exit-codes exit)
          {:scan (let [content (slurp output)]
                   (if (str/blank? content)
                     {:results []}
                     (json/read-str content :key-fn keyword)))}

          :else
          (throw (ex-info (str "osv-scanner failed with exit code " exit)
                          {:type :alida.sentinel/scanner-failed
                           :exit exit
                           :stderr (some-> err str/trim (subs 0 (min 4000 (count (str/trim err)))))}))))
      (finally
        (.delete output)))))
