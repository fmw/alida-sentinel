(ns alida.sentinel.sbom
  "CycloneDX JSON SBOMs: each file describes one subject, a deployed artifact
   such as a container image, whose components are matched by purl."
  (:require [alida.core.digest :as digest]
            [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]))

(def file-suffix ".cdx.json")
(def property-prefix "alida-sentinel:")

(defn- invalid!
  [message data]
  (throw (ex-info message (assoc data :type :alida.sentinel/invalid-sbom))))

(defn expand-paths
  "The SBOM files named by `paths`: a file as given, a directory as every
   *.cdx.json directly inside it. osv-scanner recognises a CycloneDX file by
   that suffix, so a file without it is refused."
  [paths]
  (let [files (mapcat (fn [path]
                        (let [f (io/file path)]
                          (cond
                            (.isDirectory f)
                            (->> (.listFiles f)
                                 (filter #(and (.isFile ^java.io.File %)
                                               (str/ends-with? (.getName ^java.io.File %) file-suffix)))
                                 (sort-by #(.getName ^java.io.File %)))

                            (.isFile f)
                            [f]

                            :else
                            (invalid! (str "SBOM path does not exist: " path) {:path path}))))
                      paths)]
    (doseq [^java.io.File f files
            :when (not (str/ends-with? (.getName f) file-suffix))]
      (invalid! (str "SBOM file name must end in " file-suffix ": " f) {:path (str f)}))
    (when-not (seq files)
      (invalid! "No SBOM files found" {:paths (vec paths)}))
    (mapv #(.getCanonicalPath ^java.io.File %) files)))

(defn- subject-properties
  [metadata]
  (into (sorted-map)
        (keep (fn [{:keys [name value]}]
                (when (and (string? name) (str/starts-with? name property-prefix))
                  [name (str value)])))
        (:properties metadata)))

(defn- component-purls
  "Depth first, since osv-scanner also scans components nested in components."
  [components]
  (mapcat (fn [{:keys [purl components]}]
            (cons purl (component-purls components)))
          (filter map? components)))

(defn parse
  "One SBOM file's subject and purls. The subject name must stay stable across
   versions, because the diff between runs keys on it; the file name is the
   fallback when metadata.component.name is absent."
  [path content]
  (let [doc (try
              (json/read-str content :key-fn keyword)
              (catch Exception e
                (invalid! (str "SBOM is not valid JSON: " path) {:path path :cause (ex-message e)})))
        _ (when-not (and (map? doc) (= "CycloneDX" (:bomFormat doc)))
            (invalid! (str "SBOM is not CycloneDX JSON: " path) {:path path}))
        component (get-in doc [:metadata :component])
        file-name (.getName (io/file path))]
    {:path path
     :sha256 (digest/sha-256 content)
     :subject (or (not-empty (str/trim (str (:name component))))
                  (subs file-name 0 (- (count file-name) (count file-suffix))))
     :subject_version (some-> (:version component) str not-empty)
     :properties (subject-properties (:metadata doc))
     :purls (->> (component-purls (:components doc))
                 (filter string?)
                 distinct
                 vec)}))

(defn read-all
  [paths]
  (mapv #(parse % (slurp %)) (expand-paths paths)))

;; osv-scanner loads one database per OSV ecosystem. These are the purl types
;; it scans from a CycloneDX SBOM; it drops every other purl, rpm among them,
;; as unscannable without failing, so `unscanned` reports what is left out.
(def ^:private purl-type-ecosystems
  {"pypi" "PyPI"
   "npm" "npm"
   "golang" "Go"
   "maven" "Maven"
   "cargo" "crates.io"
   "gem" "RubyGems"
   "nuget" "NuGet"
   "composer" "Packagist"
   "hex" "Hex"
   "pub" "Pub"
   "hackage" "Hackage"
   "cran" "CRAN"
   "bitnami" "Bitnami"
   "swift" "SwiftURL"
   "conan" "ConanCenter"
   "github" "GitHub Actions"})

(def ^:private distro-ecosystems
  {["deb" "debian"] "Debian"
   ["deb" "ubuntu"] "Ubuntu"
   ["apk" "alpine"] "Alpine"
   ["apk" "wolfi"] "Wolfi"
   ["apk" "chainguard"] "Chainguard"})

(def ^:private os-purl-types #{"apk" "deb" "rpm"})

(defn purl-ecosystem
  [purl]
  (when-let [[_ purl-type namespace] (re-find #"^pkg:([^/]+)/([^/@?#]+)" (or purl ""))]
    (let [purl-type (str/lower-case purl-type)]
      (or (purl-type-ecosystems purl-type)
          (distro-ecosystems [purl-type (str/lower-case namespace)])
          ;; osv-scanner reads any other apk purl, even one without a namespace, as Alpine.
          (when (= "apk" purl-type) "Alpine")))))

(defn ecosystems
  [sboms]
  (into (sorted-set) (keep purl-ecosystem) (mapcat :purls sboms)))

(defn- purl-kind
  "The purl type, with the distro for OS packages, whose ecosystem depends on it."
  [purl]
  (if-let [[_ purl-type namespace] (re-find #"^pkg:([^/]+)/(?:([^/@?#]+)/)?" purl)]
    (let [purl-type (str/lower-case purl-type)]
      (if (and namespace (os-purl-types purl-type))
        (str purl-type "/" (str/lower-case namespace))
        purl-type))
    "not a purl"))

(defn unscanned
  "The purls no ecosystem covers, by kind: how many, and in which subjects."
  [sboms]
  (->> sboms
       (mapcat (fn [{:keys [subject purls]}]
                 (for [purl purls
                       :when (nil? (purl-ecosystem purl))]
                   [(purl-kind purl) subject])))
       (group-by first)
       (into (sorted-map)
             (map (fn [[kind pairs]]
                    [kind {:purls (count pairs)
                           :subjects (into (sorted-set) (map second) pairs)}])))))
