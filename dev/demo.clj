(ns demo
  "A local run of the CLI end to end: fake feed items in local files, a stub
   LLM provider and a Slack sink on one local port. Run with `bb demo`; it
   needs SENTINEL_DATABASE_URL (and _USER, _PASSWORD) and osv-scanner on PATH.
   Each run uses its own scope, so it leaves earlier demo runs alone."
  (:require [babashka.fs :as fs]
            [babashka.process :as process]
            [cheshire.core :as json]
            [clojure.java.io :as io]
            [clojure.string :as str]
            [org.httpkit.server :as server])
  (:import [java.util.zip ZipEntry ZipOutputStream]))

(def port 18089)
(def base-url (str "http://127.0.0.1:" port))

(defn- record
  [id cve package fixed vector summary]
  {:id id :modified "2026-12-01T00:00:00Z" :published "2026-12-01T00:00:00Z"
   :aliases [cve] :summary summary :details (str summary ".")
   :severity [{:type "CVSS_V3" :score vector}]
   :affected [{:package {:ecosystem "PyPI" :name package}
               :ranges [{:type "ECOSYSTEM" :events [{:introduced "0"} {:fixed fixed}]}]}]})

(def critical "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
(def medium "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:N")

(def known (record "DEMO-0100" "CVE-2099-0100" "urllib3" "2.0.0" medium "Known urllib3 flaw"))
(def now-item (record "DEMO-0001" "CVE-2099-0001" "requests" "2.20.0" critical "Remote code execution in requests"))
(def kev-item (record "DEMO-0002" "CVE-2099-0002" "jinja2" "2.11.0" medium "Sandbox escape in jinja2"))
(def unjudged-item (record "DEMO-0003" "CVE-2099-0003" "requests" "2.20.0" critical "Header injection in requests"))

(defn- write-feeds!
  [dir records]
  (let [zip (io/file dir "osv" "PyPI" "all.zip")]
    (io/make-parents zip)
    (with-open [out (ZipOutputStream. (io/output-stream zip))]
      (doseq [r records]
        (.putNextEntry out (ZipEntry. (str (:id r) ".json")))
        (.write out (.getBytes (json/generate-string r) "UTF-8"))
        (.closeEntry out))))
  (spit (io/file dir "kev.json")
        (json/generate-string {:catalogVersion "demo"
                               :vulnerabilities [{:cveID "CVE-2099-0002" :dateAdded "2026-12-01"
                                                  :dueDate "2026-12-22" :requiredAction "Apply updates."}]}))
  (spit (io/file dir "epss.csv")
        "#model_version:demo,score_date:2026-12-09T00:00:00+0000\ncve,epss,percentile\nCVE-2099-0001,0.42,0.97\n")
  (spit (io/file dir "kubernetes.json") (json/generate-string {:items []})))

(defn- llm-answer
  [prompt]
  (cond
    (str/includes? prompt "CVE-2099-0001")
    {:verdict "now" :reasoning "Remote code execution in an internet-facing image."}
    (str/includes? prompt "CVE-2099-0002")
    {:verdict "digest" :reasoning "Templates ship inside the image; users cannot supply them."}
    :else {:verdict "digest" :reasoning "Not reachable in this deployment."}))

(defn- handler
  [posts {:keys [uri body]}]
  (let [payload (json/parse-string (slurp body) true)]
    (if (= "/slack" uri)
      (do (swap! posts conj (:text payload))
          {:status 200 :body "ok"})
      {:status 200
       :headers {"Content-Type" "application/json"}
       :body (json/generate-string
              {:choices [{:message {:content (json/generate-string
                                              (llm-answer (get-in payload [:messages 1 :content])))}}]})})))

(defn- config-yaml
  [dir llm-enabled]
  (str "database:\n"
       "  jdbc_url: ${SENTINEL_DATABASE_URL}\n"
       "  user: ${SENTINEL_DATABASE_USER}\n"
       "  password: ${SENTINEL_DATABASE_PASSWORD}\n"
       "verification:\n"
       "  enabled: " llm-enabled "\n"
       "  provider: azure-openai\n"
       "  endpoint: " base-url "\n"
       "  deployment_name: demo\n"
       "  model: demo\n"
       "  api_key: demo\n"
       "  max_retries: 1\n"
       "notifications:\n"
       "  slack_webhook_url: " base-url "/slack\n"
       "  label: demo\n"
       "feeds:\n"
       "  cache_dir: " (fs/path dir "cache") "\n"
       "  osv_base_url: " (.toUri (fs/path dir "feeds" "osv")) "\n"
       "  kev_url: " (.toUri (fs/path dir "feeds" "kev.json")) "\n"
       "  epss_url: " (.toUri (fs/path dir "feeds" "epss.csv")) "\n"
       "  kubernetes_url: " (.toUri (fs/path dir "feeds" "kubernetes.json")) "\n"))

(defn- sentinel!
  [& args]
  (let [{:keys [exit out err]} (apply process/shell {:out :string :err :string :continue true}
                                      "clojure" "-M:run" args)]
    (println "$ alida-sentinel" (str/join " " args))
    (println " exit" exit "→" (last (str/split-lines (str/trim (if (zero? exit) out err)))))
    (when-not (zero? exit) (System/exit exit))))

(defn- show!
  [posts title]
  (println (str "\n== " title " (" (count @posts) " Slack posts)"))
  (doseq [p @posts] (println (str "---\n" p)))
  (println)
  (reset! posts []))

(defn -main
  [& _]
  (let [dir (fs/file (fs/create-temp-dir {:prefix "alida-sentinel-demo"}))
        feeds (fs/file dir "feeds")
        posts (atom [])
        stop (server/run-server #(handler posts %) {:port port :ip "127.0.0.1"})
        scope (str "demo-" (System/currentTimeMillis))
        config (str (fs/path dir "config.yaml"))
        config-off (str (fs/path dir "config-llm-off.yaml"))
        scan-args ["--scope" scope "--prompt" "examples/context.md" "--sbom" "examples/sboms"]]
    (try
      (spit config (config-yaml dir true))
      (spit config-off (config-yaml dir false))
      (write-feeds! feeds [known])
      (apply sentinel! "scan" "--config" config scan-args)
      (show! posts "1. first run: baseline")
      (write-feeds! feeds [known now-item kev-item])
      (apply sentinel! "scan" "--config" config scan-args)
      (show! posts "2. two new items: the critical one alerts now, the KEV one waits for the digest")
      (sentinel! "digest" "--config" config "--scope" scope)
      (show! posts "3. the digest (forced here; a scan sends it once the daily time has passed)")
      (write-feeds! feeds [known now-item kev-item unjudged-item])
      (apply sentinel! "scan" "--config" config-off scan-args)
      (show! posts "4. LLM off: the new item still alerts, not judged")
      (finally
        (stop)
        (fs/delete-tree dir)))))

(-main)
