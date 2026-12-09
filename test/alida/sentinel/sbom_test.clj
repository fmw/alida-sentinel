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
  (testing "the file name stands in for a missing subject name"
    (is (= "web" (:subject (sbom/parse "/x/web.cdx.json" "{\"bomFormat\":\"CycloneDX\"}")))))
  (is (thrown-with-msg? clojure.lang.ExceptionInfo #"not CycloneDX"
                        (sbom/parse "/x/web.cdx.json" "{\"spdxVersion\":\"SPDX-2.3\"}"))))

(deftest ecosystems-from-purls
  (is (= #{"PyPI" "Go" "Debian" "Alpine"}
         (sbom/ecosystems [{:purls ["pkg:pypi/requests@1"
                                    "pkg:golang/k8s.io/kubernetes@v1.31.2"
                                    "pkg:deb/debian/openssl@3?distro=debian-12"
                                    "pkg:apk/alpine/busybox@1.36"
                                    "pkg:rpm/redhat/glibc@2.34"
                                    "not-a-purl"]}]))))
