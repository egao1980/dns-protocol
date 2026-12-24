(in-package #:dns-protocol/tests)

;;; Messages under *PRINT-READABLY* t (#34): WITH-STANDARD-IO-SYNTAX, as in a
;;; server thread, still gets the DNS condition, not PRINT-NOT-READABLE.

(deftest encode-error-under-standard-io-syntax
  (let ((m (make-dns-message
            :answers (list (make-record :svcb "x.test" :priority 1 :target "."
                                        :params '((:ipv4hint "192.0.2.1")
                                                  (:port . 70000)))))))
    (ok (signals (with-standard-io-syntax (encode-message m)) 'dns-syntax-error))
    (ok (search "params" (handler-case (with-standard-io-syntax (encode-message m))
                           (dns-syntax-error (e) (princ-to-string e)))))))

(deftest field-error-under-standard-io-syntax
  (ok (signals (with-standard-io-syntax
                   (encode-message
                    (make-dns-message
                     :answers (list (make-record :a "x.test" :address (make-hash-table))))))
               'dns-syntax-error)))
