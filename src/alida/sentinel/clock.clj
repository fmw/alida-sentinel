(ns alida.sentinel.clock
  (:import [java.time Instant]))

(defn now
  "The current instant; tests set :sentinel/now in the system map."
  ^Instant [sys]
  (if-let [now-fn (:sentinel/now sys)] (now-fn) (Instant/now)))
