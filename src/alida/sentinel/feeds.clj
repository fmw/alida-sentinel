(ns alida.sentinel.feeds
  "Fetching the vulnerability feeds into a local cache and parsing them. Every
   fetch returns a snapshot, the feed's source, SHA-256 and version, which the
   run records so that a verdict can be traced to the data behind it."
  (:require [alida.core.retry :as retry]
            [alida.sentinel.clock :as clock]
            [clojure.data.json :as json]
            [clojure.edn :as edn]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [com.brunobonacci.mulog :as u]
            [hato.client :as http])
  (:import [java.io BufferedInputStream File InputStream]
           [java.net URLEncoder URI]
           [java.nio.file Files StandardCopyOption]
           [java.security DigestInputStream MessageDigest]
           [java.time Instant]
           [java.util.zip GZIPInputStream]))

(def default-urls
  {:osv_base_url "https://osv-vulnerabilities.storage.googleapis.com"
   :kev_url "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
   :epss_url "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
   :kubernetes_url "https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json"})

(def default-request-timeout-ms 300000)

(defn osv-db-dir
  "The directory to pass to osv-scanner as OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY."
  [cache-dir]
  (io/file cache-dir "osv"))

(defn osv-zip-file
  "Where osv-scanner looks for an ecosystem's offline database."
  [cache-dir ecosystem]
  (io/file (osv-db-dir cache-dir) "osv-scalibr" ecosystem "all.zip"))

(defn osv-url
  [base-url ecosystem]
  (str (str/replace base-url #"/+$" "")
       "/" (str/replace (URLEncoder/encode ^String ecosystem "UTF-8") "+" "%20")
       "/all.zip"))

(defn- meta-file
  ^File [^File file]
  (io/file (str (.getPath file) ".meta.edn")))

(defn- read-meta
  [file]
  (let [f (meta-file file)]
    (when (and (.isFile f) (.isFile ^File file))
      (some-> (try (edn/read-string (slurp f)) (catch Exception _ nil))
              (update :fetched_at #(or % (str (Instant/ofEpochMilli (.lastModified f)))))))))

(defn- hex
  [^bytes bs]
  (apply str (map #(format "%02x" %) bs)))

(defn- write-atomically!
  "Copy `body` to `file` through a temporary sibling and return its SHA-256.
   The rename keeps a concurrent reader from seeing a half-written file."
  [body ^File file]
  (io/make-parents file)
  (let [tmp (File/createTempFile (.getName file) ".part" (.getParentFile file))
        md (MessageDigest/getInstance "SHA-256")]
    (try
      (with-open [in (DigestInputStream. (io/input-stream (if (string? body) (.getBytes ^String body "UTF-8") body)) md)
                  out (io/output-stream tmp)]
        (io/copy in out))
      (Files/move (.toPath tmp) (.toPath file)
                  (into-array StandardCopyOption [StandardCopyOption/REPLACE_EXISTING
                                                  StandardCopyOption/ATOMIC_MOVE]))
      (hex (.digest md))
      (finally
        (.delete tmp)))))

(defn- http-get!
  [sys url headers]
  (let [request-fn (or (:alida/http-request sys) http/request)
        response (request-fn {:method :get
                              :url url
                              :headers headers
                              :as :stream
                              :throw-exceptions false
                              ;; EPSS's current-scores URL answers a 302 with a relative Location.
                              ;; :normal follows redirects, but never from https to http.
                              :http-client {:redirect-policy :normal
                                            :connect-timeout 30000}
                              :timeout default-request-timeout-ms})
        status (:status response)]
    (if (or (<= 200 status 299) (= 304 status))
      response
      (throw (ex-info (str "Feed request failed with HTTP " status ": " url)
                      {:type :alida.sentinel/feed-http-error
                       :status status
                       :url url
                       :retryable (retry/retryable-status? status)})))))

(defn- header
  [response k]
  (some (fn [[hk v]] (when (= k (str/lower-case (name hk))) v))
        (:headers response)))

(defn- fetch-http!
  [sys url ^File file]
  (let [cached (read-meta file)
        response (retry/with-retries
                   sys
                   {:max_retries 3 :retry_initial_ms 2000 :retry_jitter_ms 500
                    :operation "feed-fetch" :error-context {:url url}}
                   #(http-get! sys url (cond-> {}
                                         (:etag cached) (assoc "If-None-Match" (:etag cached))
                                         (:last_modified cached) (assoc "If-Modified-Since" (:last_modified cached)))))
        final-url (or (:uri response) url)]
    (if (and (= 304 (:status response)) cached)
      (do
        (some-> ^InputStream (:body response) .close)
        (assoc cached :not_modified true :final_url final-url))
      {:sha256 (write-atomically! (:body response) file)
       :etag (header response "etag")
       :last_modified (header response "last-modified")
       :final_url final-url
       :not_modified false})))

(defn- fetch-file!
  "A file: URL, for a mirrored feed on local disk."
  [url ^File file]
  (with-open [in (io/input-stream (io/file (URI. url)))]
    (let [sha256 (write-atomically! in file)]
      {:sha256 sha256 :final_url url :not_modified (= sha256 (:sha256 (read-meta file)))})))

(defn fetch!
  "Fetch `url` into `file` and return the snapshot, whose :final_url is where
   redirects led. When the fetch fails and an earlier copy is cached, the
   snapshot is that copy, marked stale with the time it was last fetched; the
   caller decides whether it is too old."
  [sys feed url ^File file]
  (let [snapshot (try
                   (let [fetched (assoc (if (str/starts-with? url "file:")
                                          (fetch-file! url file)
                                          (fetch-http! sys url file))
                                        :fetched_at (str (clock/now sys)))]
                     (spit (meta-file file) (pr-str (dissoc fetched :not_modified)))
                     fetched)
                   (catch Exception e
                     (if-let [cached (read-meta file)]
                       (do
                         (u/log ::fetch-failed-using-cache :feed feed :url url :message (ex-message e))
                         (assoc cached :stale true :error (ex-message e)))
                       (throw (ex-info (str "Could not fetch feed " feed ": " (ex-message e))
                                       {:type :alida.sentinel/feed-unavailable :feed feed :url url}
                                       e)))))]
    (-> snapshot
        (select-keys [:sha256 :final_url :not_modified :stale :error :fetched_at])
        (assoc :feed feed :source url :path (.getPath file)))))

;; Parsers. Each returns {:version ... :entries {CVE value}} so the snapshot can
;; record the feed's own version next to its hash.

(defn parse-kev
  [content]
  (let [doc (json/read-str content :key-fn keyword)]
    {:version (:catalogVersion doc)
     :entries (into {}
                    (map (fn [v]
                           [(:cveID v)
                            (select-keys v [:cveID :vendorProject :product :vulnerabilityName
                                            :dateAdded :dueDate :shortDescription :requiredAction
                                            :knownRansomwareCampaignUse])]))
                    (:vulnerabilities doc))}))

(defn- gzip?
  [^BufferedInputStream in]
  (.mark in 2)
  (let [b1 (.read in) b2 (.read in)]
    (.reset in)
    (and (= 0x1f b1) (= 0x8b b2))))

(defn parse-epss
  "EPSS rows for `cves` only: the full file has every published CVE. The
   first line is a comment carrying the model version and score date."
  [path cves]
  (with-open [raw (BufferedInputStream. (io/input-stream path))
              in (if (gzip? raw) (GZIPInputStream. raw) raw)
              reader (io/reader in)]
    (let [lines (line-seq reader)
          comments (take-while #(str/starts-with? % "#") lines)
          version (some #(second (re-find #"score_date:([^,\s]+)" %)) comments)
          rows (map #(str/split % #",") (drop (inc (count comments)) lines))]
      {:version version
       :entries (into {}
                      (keep (fn [[cve score percentile]]
                              (when (contains? cves cve)
                                [cve {:score (parse-double score)
                                      :percentile (parse-double percentile)}])))
                      rows)})))

(defn parse-kubernetes
  "The official Kubernetes CVE feed, a JSON Feed whose item ids are CVEs."
  [content]
  (let [doc (json/read-str content :key-fn keyword)]
    {:version (or (get-in doc [:_kubernetes_io :updated_at])
                  (get-in doc [:_kubernetes_io :feed_refreshed_at]))
     :entries (into {}
                    (keep (fn [item]
                            (when (string? (:id item))
                              [(:id item)
                               {:title (:title item (:summary item))
                                :url (or (:url item) (:external_url item))
                                :published (:date_published item)}])))
                    (:items doc))}))
