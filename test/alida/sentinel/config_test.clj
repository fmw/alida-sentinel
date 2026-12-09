(ns alida.sentinel.config-test
  (:require [alida.core.config :as core-config]
            [alida.sentinel.config :as config]
            [clojure.test :refer [deftest is testing]]))

(deftest the-example-config-is-valid
  (is (map? (config/validate! (core-config/read-yaml "examples/config.yaml")))))

(def minimal
  {:database {:jdbc_url "jdbc:postgresql://localhost/sentinel"}
   :feeds {:cache_dir "/tmp/cache"}})

(deftest validation
  (is (= minimal (config/validate! minimal)))
  (testing "unknown keys, bad digest times and zones, and incomplete providers are refused"
    (doseq [cfg [(assoc minimal :feed {})
                 (assoc minimal :digest {:time "9:00"})
                 (assoc minimal :digest {:timezone "Mars/Olympus"})
                 (assoc minimal :verification {:provider "openai"})]]
      (is (thrown? clojure.lang.ExceptionInfo (config/validate! cfg)) (pr-str cfg)))))
