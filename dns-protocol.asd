(defsystem "dns-protocol"
  :version "0.13.0"
  :description "DNS for cl-stack: record queries (A, AAAA, MX, TXT, SRV, CNAME, PTR, NS, SOA, SVCB, HTTPS), strict wire codec, resolver protocol, conditions"
  :author "Nikolai Matiushev"
  :license "MIT"
  :depends-on ((:version "ip-protocol" "0.3.0") (:version "secrets-protocol" "0.4.0")
               ;; the privacy policy of SERVER-RESOLVER, on the default Datalog backend
               (:version "policy-protocol" "0.6.1") (:version "logic-backend-datalog" "0.8.1")
               (:version "concurrency-protocol" "0.2.0")
               ;; SVCB: base64 (ech), UTF-8 (dohpath)
               (:version "encoding-protocol" "0.19.0"))
  :serial t
  :pathname "src"
  :components ((:file "package")
               (:file "conditions")
               (:file "types")
               (:file "names")
               (:file "records")
               (:file "message")
               (:file "wire")
               (:file "svcb")
               (:file "protocol")
               (:file "cache")
               (:file "servers")
               (:file "ddr"))
  :in-order-to ((test-op (test-op "dns-protocol/tests"))))

;;; Cross-check with Python's dnspython through uv. Skips without uv on a
;;; dev machine.
(defsystem "dns-protocol/parity"
  :depends-on ("dns-protocol" (:version "rove" "0.15.1") "process-protocol" "process-backend-uiop")
  :pathname "parity"
  :serial t
  :components ((:file "package")
               (:static-file "dnspython-gold.py")
               (:static-file "dnspython-check.py")
               (:file "runner")))

(defsystem "dns-protocol/tests"
  :depends-on ("dns-protocol" "dns-protocol/parity" (:version "rove" "0.15.1")
               (:version "rove-fixtures" "0.1.2")
               ;; a secrets backend: MAKE-QUERY's ids come from secrets-protocol
               (:version "crypto-backend-ironclad" "0.6.0")
               (:version "concurrency-protocol" "0.2.0"))
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:static-file "gold.sexp")
               (:static-file "svcb-gold.sexp")
               (:file "names-test")
               (:file "codes-test")
               (:file "codec-test")
               (:file "gold-test")
               (:file "malformed-test")
               (:file "svcb-test")
               (:file "svcb-defaults-test")
               (:file "print-readably-test")
               (:file "resolve-test")
               (:file "servers-test")
               (:file "cache-test")
               (:file "stale-test")
               (:file "lifetime-test")
               (:file "ddr-test")
               (:file "record-text-test")
               (:file "string-rest-test")
               (:file "parity-test"))
  :perform (test-op (o c)
             (unless (symbol-call :rove :run c)
               (error "tests failed for ~A" (component-name c)))))
