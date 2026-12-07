(defpackage #:dns-protocol/tests
  (:use #:cl #:rove #:dns-protocol)
  (:import-from #:dns-protocol/parity #:octets-hex #:hex-octets))

(in-package #:dns-protocol/tests)

(defun gold ()
  "tests/gold.sexp → (values good bad)."
  (let ((form (with-open-file (in (asdf:system-relative-pathname "dns-protocol" "tests/gold.sexp")
                                  :external-format :utf-8)
                (with-standard-io-syntax
                  (let ((*read-eval* nil)) (read in))))))
    (values (getf form :good) (getf form :bad))))
