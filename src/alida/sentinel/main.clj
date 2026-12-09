(ns alida.sentinel.main
  (:gen-class)
  (:require [alida.core.db :as db]
            [alida.core.env :as env]
            [alida.core.llm.azure-openai]
            [alida.core.llm.openai]
            [alida.core.llm.vertex-ai]
            [alida.sentinel.config :as config]
            [alida.sentinel.run :as run]
            [clojure.data.json :as json]
            [clojure.string :as str]
            [clojure.tools.cli :as cli]
            [com.brunobonacci.mulog :as u]))

(def usage
  "Usage: alida-sentinel <command> [options]

Commands:
  scan     --config FILE --prompt FILE --sbom PATH [--sbom PATH ...] [--scope NAME]
  digest   --config FILE [--scope NAME]
  migrate  --config FILE

Options:")

(def cli-options
  [[nil "--config FILE" "YAML config file"]
   [nil "--prompt FILE" "Deployment context for the LLM (scan)"]
   [nil "--sbom PATH" "CycloneDX JSON SBOM file, or a directory of *.cdx.json files; repeatable (scan)"
    :multi true :default [] :update-fn conj]
   [nil "--scope NAME" "What the run covers; diffs and digests are kept per scope"
    :default "default"]
   ["-h" "--help"]])

(def event-names
  {:retry {:namespace "alida.sentinel.retry"}
   :verify {:namespace "alida.sentinel.judge"}})

(defn- usage-error
  [summary message]
  {:exit-code 2 :message (str message "\n\n" usage "\n" summary)})

(defn- check-args
  [command {:keys [config prompt sbom]}]
  (cond
    (not (#{"scan" "digest" "migrate"} command)) (str "Unknown command: " (or command "(none)"))
    (not config) "--config is required"
    (and (= "scan" command) (not prompt)) "scan needs --prompt"
    (and (= "scan" command) (empty? sbom)) "scan needs at least one --sbom"))

(defn- execute
  [command {:keys [config prompt sbom scope]}]
  (let [cfg (config/load! config)]
    (run/migrate! cfg)
    (when-not (= "migrate" command)
      (with-open [ds (db/datasource (:database cfg) {:pool-name "alida-sentinel"})]
        (let [sys {:alida/config cfg
                   :alida/event-names event-names
                   :sentinel/ds ds}]
          (case command
            "scan" (run/scan! sys {:scope scope :sbom-paths sbom :prompt-path prompt})
            "digest" (run/digest! sys {:scope scope})))))))

(defn run
  "Parse `argv` and run the command. Returns {:exit-code :message}: 0 on
   success, 1 when the run failed, 2 for a usage error."
  [argv]
  (let [{:keys [options arguments errors summary]} (cli/parse-opts argv cli-options)
        command (first arguments)]
    (cond
      (:help options) {:exit-code 0 :message (str usage "\n" summary)}
      (seq errors) (usage-error summary (str/join "\n" errors))
      (seq (rest arguments)) (usage-error summary (str "Unexpected arguments: " (str/join " " (rest arguments))))
      :else
      (if-let [problem (check-args command options)]
        (usage-error summary problem)
        (try
          (let [result (execute command options)]
            {:exit-code 0 :message (when result (json/write-str result))})
          (catch Exception e
            (u/log ::failed :command command :message (ex-message e) :type (:type (ex-data e)))
            {:exit-code 1
             :message (str "alida-sentinel " command " failed: " (ex-message e)
                           (when-let [data (ex-data e)]
                             (str "\n" (pr-str (env/redact data)))))}))))))

(defn -main
  [& argv]
  (let [stop-publisher (u/start-publisher! {:type :console-json})
        {:keys [exit-code message]} (run argv)]
    ;; mulog publishes asynchronously: let it drain so the result prints last.
    (Thread/sleep 300)
    (stop-publisher)
    (when (seq message)
      (binding [*out* (if (zero? exit-code) *out* *err*)]
        (println message)))
    (shutdown-agents)
    (System/exit exit-code)))
