(ns alida.sentinel.scanner-test
  (:require [alida.sentinel.scanner :as scanner]
            [clojure.data.json :as json]
            [clojure.test :refer [deftest is testing]]))

(defn- output-path
  [command]
  (second (drop-while #(not= "--output-file" %) command)))

(deftest scan-runs-offline-and-parses-json
  (let [calls (atom [])
        sys {:sentinel/run-process (fn [{:keys [command] :as call}]
                                     (swap! calls conj call)
                                     (spit (output-path command) (json/write-str {:results [{:packages []}]}))
                                     {:exit 1 :out "" :err ""})}
        result (scanner/scan! sys {:path "/opt/osv-scanner"} "/cache/osv" ["/a.cdx.json" "/b.cdx.json"])
        {:keys [command env]} (first @calls)]
    (is (= {:results [{:packages []}]} (:scan result)))
    (is (= ["/opt/osv-scanner" "scan" "source" "--offline" "--format" "json"] (take 6 command)))
    (is (= ["-L" "/a.cdx.json" "-L" "/b.cdx.json"] (take-last 4 command)))
    (is (= {"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY" "/cache/osv"} env))))

(deftest scan-reports-missing-databases-and-failures
  (testing "missing databases are named for the caller to fetch"
    (is (= {:missing-ecosystems #{"Red Hat" "Ubuntu"}}
           (scanner/scan! {:sentinel/run-process
                           (constantly {:exit 127
                                        :err (str "could not load db for Ubuntu ecosystem: no offline version\n"
                                                  "could not load db for Red Hat ecosystem: no offline version\n")})}
                          {} "/cache" ["/a.cdx.json"]))))
  (testing "no packages is an empty scan"
    (is (= {:scan {:results []}}
           (scanner/scan! {:sentinel/run-process (constantly {:exit 128 :err ""})} {} "/cache" ["/a.cdx.json"]))))
  (testing "other exit codes fail the run"
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"exit code 127"
                          (scanner/scan! {:sentinel/run-process (constantly {:exit 127 :err "boom"})}
                                         {} "/cache" ["/a.cdx.json"])))))
