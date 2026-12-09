(ns alida.sentinel.config
  (:require [alida.core.config :as config]
            [alida.core.config.schema :as schema])
  (:import [java.time LocalTime ZoneId]))

(def Feeds
  [:map {:closed true}
   [:cache_dir :string]
   [:osv_base_url {:optional true} :string]
   [:kev_url {:optional true} :string]
   [:epss_url {:optional true} :string]
   [:kubernetes_url {:optional true} :string]
   [:max_stale_hours {:optional true} pos-int?]])

(def Digest
  [:map {:closed true}
   [:time {:optional true} [:re #"^([01]\d|2[0-3]):[0-5]\d$"]]
   [:timezone {:optional true} :string]])

(def Config
  [:map {:closed true}
   [:database schema/Database]
   [:verification {:optional true} schema/Verification]
   [:notifications {:optional true} schema/Notifications]
   [:feeds Feeds]
   [:osv_scanner {:optional true} [:map {:closed true} [:path {:optional true} :string]]]
   [:digest {:optional true} Digest]])

(def default-digest-time "09:00")
(def default-max-stale-hours 48)
(def default-digest-timezone "UTC")

(defn digest-time
  ^LocalTime [cfg]
  (LocalTime/parse (get-in cfg [:digest :time] default-digest-time)))

(defn digest-zone
  ^ZoneId [cfg]
  (ZoneId/of (get-in cfg [:digest :timezone] default-digest-timezone)))

(defn validate!
  [cfg]
  (config/validate-schema! Config cfg)
  (when-let [verification (:verification cfg)]
    (config/validate-verification! verification))
  (try
    (digest-zone cfg)
    (catch Exception _
      (throw (ex-info (str "Invalid digest timezone: " (get-in cfg [:digest :timezone]))
                      {:type :alida.config/invalid}))))
  cfg)

(defn load!
  [path]
  (validate! (config/load-yaml path)))
