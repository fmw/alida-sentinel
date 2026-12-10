(ns alida.sentinel.sbom-test
  (:require [alida.sentinel.sbom :as sbom]
            [alida.sentinel.test-support :as support]
            [clojure.data.json :as json]
            [clojure.java.io :as io]
            [clojure.test :refer [deftest is testing]]))

(deftest expand-paths-takes-files-and-directories
  (let [dir (support/temp-dir)
        a (support/write-json! (io/file dir "a.cdx.json") {})
        _ (support/write-json! (io/file dir "b.cdx.json") {})
        _ (spit (io/file dir "notes.txt") "")
        other (support/write-json! (io/file (support/temp-dir) "c.cdx.json") {})]
    (is (= [(.getCanonicalPath (io/file dir "a.cdx.json"))
            (.getCanonicalPath (io/file dir "b.cdx.json"))
            (.getCanonicalPath other)]
           (sbom/expand-paths [(str dir) (str other)])))
    (testing "a file without the CycloneDX suffix is refused"
      (let [bad (support/write-json! (io/file dir "bom.json") {})]
        (is (thrown-with-msg? clojure.lang.ExceptionInfo #"must end in \.cdx\.json"
                              (sbom/expand-paths [(str bad)])))))
    (is (thrown-with-msg? clojure.lang.ExceptionInfo #"does not exist"
                          (sbom/expand-paths [(str a ".missing")])))))

(deftest parse-reads-subject-properties-and-purls
  (let [doc (support/sbom "example/web" "1.2.3"
                          [["pkg:pypi/requests@2.19.0" "requests" "2.19.0"]
                           ["pkg:pypi/requests@2.19.0" "requests" "2.19.0"]]
                          [{:name "alida-sentinel:exposure" :value "internet-facing"}
                           {:name "other:ignored" :value "x"}])
        parsed (sbom/parse "/x/web.cdx.json" (json/write-str doc))]
    (is (= "example/web" (:subject parsed)))
    (is (= "1.2.3" (:subject_version parsed)))
    (is (= {"alida-sentinel:exposure" "internet-facing"} (:properties parsed)))
    (is (= ["pkg:pypi/requests@2.19.0"] (:purls parsed)))
    (is (= 64 (count (:sha256 parsed)))))
  (testing "nested components are read too, as osv-scanner reads them"
    (let [doc {:bomFormat "CycloneDX"
               :components [{:type "application" :name "kafka"
                             :components [{:type "library" :name "glibc"
                                           :purl "pkg:rpm/redhat/glibc@2.34-100.el9?arch=x86_64&distro=rhel-9.4"
                                           :components [{:type "library" :purl "pkg:pypi/requests@2.19.0"}]}]}
                            {:type "library" :purl "pkg:maven/org.apache.kafka/kafka-clients@3.8.0"}]}
          parsed (sbom/parse "/x/kafka.cdx.json" (json/write-str doc))]
      (is (= ["pkg:rpm/redhat/glibc@2.34-100.el9?arch=x86_64&distro=rhel-9.4"
              "pkg:pypi/requests@2.19.0"
              "pkg:maven/org.apache.kafka/kafka-clients@3.8.0"]
             (:purls parsed)))
      (is (= {"rpm/redhat" {:purls 1 :subjects #{"kafka"}}}
             (sbom/unscanned [parsed])))))
  (testing "the file name stands in for a missing subject name"
    (is (= "web" (:subject (sbom/parse "/x/web.cdx.json" "{\"bomFormat\":\"CycloneDX\"}")))))
  (is (thrown-with-msg? clojure.lang.ExceptionInfo #"not CycloneDX"
                        (sbom/parse "/x/web.cdx.json" "{\"spdxVersion\":\"SPDX-2.3\"}"))))

(deftest ecosystems-from-purls
  (is (= #{"PyPI" "Go" "Debian" "Alpine" "Wolfi" "Bitnami"}
         (sbom/ecosystems [{:purls ["pkg:pypi/requests@1"
                                    "pkg:golang/k8s.io/kubernetes@v1.31.2"
                                    "pkg:deb/debian/openssl@3?distro=debian-12"
                                    "pkg:apk/alpine/busybox@1.36"
                                    "pkg:apk/wolfi/glibc@2.38"
                                    "pkg:bitnami/redis@7.2.4-r0?arch=amd64&distro=debian-12"
                                    "pkg:rpm/redhat/glibc@2.34"
                                    "not-a-purl"]}]))))

(deftest unscanned-counts-purls-without-an-ecosystem
  (let [ubi-purls ["pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?arch=x86_64&distro=rhel-9.4&epoch=1&upstream=openssl-3.0.7-27.el9.src.rpm"
                   "pkg:rpm/redhat/glibc@2.34-100.el9_4.2?arch=x86_64&distro=rhel-9.4&upstream=glibc-2.34-100.el9_4.2.src.rpm"]
        sboms [{:subject "quay.io/strimzi/kafka"
                :purls (into ubi-purls ["pkg:maven/org.apache.kafka/kafka-clients@3.8.0"
                                        "pkg:generic/java@21.0.5"])}
               {:subject "quay.io/strimzi/operator"
                :purls (conj ubi-purls "pkg:maven/io.strimzi/api@0.44.0")}
               {:subject "docker.io/bitnami/gitlab"
                :purls ["pkg:bitnami/gitlab@17.8.0" "pkg:deb/debian/libc6@2.36-9?distro=debian-12"
                        "pkg:rpm/libfoo@1.0" "not-a-purl"]}]]
    (is (= {"generic" {:purls 1 :subjects #{"quay.io/strimzi/kafka"}}
            "not a purl" {:purls 1 :subjects #{"docker.io/bitnami/gitlab"}}
            "rpm" {:purls 1 :subjects #{"docker.io/bitnami/gitlab"}}
            "rpm/redhat" {:purls 4 :subjects #{"quay.io/strimzi/kafka" "quay.io/strimzi/operator"}}}
           (sbom/unscanned sboms)))
    (testing "osv-scanner reads any apk purl outside Wolfi and Chainguard as Alpine, but skips other deb distros"
    (is (= {"deb/raspbian" {:purls 1 :subjects #{"pi"}}}
           (sbom/unscanned [{:subject "pi" :purls ["pkg:apk/busybox@1.36.1-r15"
                                                   "pkg:apk/postmarketos/postmarketos-base@1"
                                                   "pkg:deb/raspbian/libc6@2.36-9"]}]))))
  (is (= {} (sbom/unscanned [{:subject "web" :purls ["pkg:pypi/requests@2.19.0"]}])))))
