(in-package #:dns-protocol/tests)

;;; MAKE-RECORD without :PARAMS (#32): an empty SvcParams list.

(deftest svcb-make-record-without-params
  (dolist (type '(:svcb :https))
    (let* ((r (make-record type "alias.example.com" :ttl 300 :priority 0
                           :target "svc.example.com"))
           (back (first (dns-message-answers
                         (decode-message
                          (encode-message (make-dns-message :id 1 :qr t :answers (list r))))))))
      (ok (null (svcb-params r)))
      (ok (string= (format nil "alias.example.com. 300 IN ~a 0 svc.example.com." type)
                   (record-text r)))
      (ok (svcb-alias-mode-p back))
      (ok (null (svcb-params back))))))
