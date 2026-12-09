(ns alida.sentinel.slack
  "Slack messages: one per finding that needs action now, a daily digest for
   the rest, and the summary of a scope's first, baseline run."
  (:require [alida.sentinel.findings :as findings]
            [clojure.string :as str]))

(def osv-url "https://osv.dev/vulnerability/")

(defn entry
  "What an alert needs to render later, stored with it so the digest does not
   depend on the run's other rows."
  [finding]
  {:id (:id finding)
   :aliases (vec (:aliases finding))
   :ecosystem (:ecosystem finding)
   :package (:package finding)
   :summary (some :summary (:records finding))
   :max_cvss (:max_cvss finding)
   :cvss_level (:cvss_level finding)
   :kev (boolean (:kev finding))
   :kev_due (get-in finding [:kev_entry :dueDate])
   :epss (:epss finding)
   :kubernetes_url (get-in finding [:kubernetes_advisory :url])
   :judgement (:judgement finding)
   :level (:level finding)
   :reasoning (:reasoning finding)
   :judgement_error (:judgement_error finding)
   :subjects (mapv #(select-keys % [:subject :subject_version :version :new])
                   (:locations finding))})

(defn- escape
  [s]
  (-> (str s)
      (str/replace "&" "&amp;")
      (str/replace "<" "&lt;")
      (str/replace ">" "&gt;")))

(defn- prefix
  [label]
  (if (str/blank? label) "" (str "[" (escape label) "] ")))

(defn- badges
  [{:keys [max_cvss kev kev_due epss judgement]}]
  (str/join " · "
            (cond-> []
              max_cvss (conj (str "CVSS " max_cvss))
              kev (conj (str "KEV" (when kev_due (str ", due " kev_due))))
              (:score epss) (conj (format "EPSS %.3f" (double (:score epss))))
              (= "not-judged" judgement) (conj "not judged"))))

(defn- subjects-line
  [package subjects]
  (str/join ", "
            (map (fn [{:keys [subject subject_version version new]}]
                   (str (escape subject) (when subject_version (str " " (escape subject_version)))
                        " (" (escape package) " " (escape version) ")" (when new " *new*")))
                 subjects)))

(defn- finding-lines
  [{:keys [id ecosystem package summary reasoning judgement judgement_error kubernetes_url subjects]
    :as e}]
  (cond-> [(str "<" osv-url id "|" (escape id) "> in " (escape package) " (" (escape ecosystem) ")"
                (when summary (str ": " (escape summary))))
           (badges e)
           (str "Affects: " (subjects-line package subjects))]
    (= "judged" judgement) (conj (str "Why: " (escape reasoning)))
    (= "not-judged" judgement) (conj (str "Not judged, level from CVSS. " (escape judgement_error)))
    kubernetes_url (conj (str "Kubernetes advisory: " kubernetes_url))))

(defn now-text
  [label e]
  (str (prefix label) ":rotating_light: *Act now*: "
       (str/join "\n" (finding-lines e))))

(defn digest-text
  [label entries]
  (let [by-level (group-by :level entries)
        section (fn [level title]
                  (when-let [es (seq (get by-level level))]
                    (str "*" title "* (" (count es) ")\n"
                         (str/join "\n\n" (map #(str/join "\n" (finding-lines %)) es)))))]
    (str (prefix label) "*Vulnerability digest*: " (count entries) " new "
         (if (= 1 (count entries)) "finding" "findings") "\n\n"
         (str/join "\n\n" (keep identity [(section "this-week" "This week")
                                          (section "digest" "Digest")])))))

(defn baseline-entry
  [all-findings sboms]
  {:subjects (count (distinct (map :subject sboms)))
   :findings (count all-findings)
   :kev (count (filter :kev all-findings))
   :by_cvss_level (frequencies (map :cvss_level all-findings))
   :top (->> all-findings
             (filter #(or (:kev %) (= "now" (:cvss_level %))))
             (sort-by (juxt (comp not :kev) (comp - #(or % 0) :max_cvss)))
             (take 10)
             (mapv #(select-keys % [:id :package :max_cvss :kev])))})

(defn baseline-text
  [label {:keys [subjects findings kev by_cvss_level top]}]
  (str (prefix label) "*Vulnerability baseline*: " findings " known "
       (if (= 1 findings) "vulnerability" "vulnerabilities") " across " subjects
       (if (= 1 subjects) " subject" " subjects") ", " kev " in KEV. By CVSS level: "
       (str/join ", " (map (fn [level]
                             (str (findings/level-label level) " "
                                  (get by_cvss_level level (get by_cvss_level (keyword level) 0))))
                           ["now" "this-week" "digest"]))
       ". Later scans alert on what is new."
       (when (seq top)
         (str "\nMost severe: "
              (str/join ", " (map (fn [{:keys [id package max_cvss kev]}]
                                    (str (escape id) " in " (escape package)
                                         (when max_cvss (str " (" max_cvss ")"))
                                         (when kev " KEV")))
                                  top))))))
