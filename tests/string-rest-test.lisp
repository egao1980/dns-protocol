(in-package #:dns-protocol/tests)

;;; #44: the :STRING-REST field kind, one character-string to the end of the
;;; RDATA (URI target, RFC 7553). Contract: docs/brief-string-rest.md.

;;; Until the kind exists this signals DNS-SYNTAX-ERROR (unknown kind): the
;;; cases below then fail one by one instead of the whole system.
(handler-case
    (define-record-type test-target-record 65284
      (priority :u16)
      (weight :u16)
      (target :string-rest))
  (dns-syntax-error () nil))

(defun target-record (&rest initargs)
  (apply #'make-record 65284 "uri.example" :ttl 60 initargs))

(deftest string-rest-fields
  (let ((r (target-record :priority 10 :weight 1 :target "https://x/")))
    (ok (typep r 'test-target-record))
    (ok (equalp (map 'vector #'char-code "https://x/") (slot-value r 'target))
        "a string is kept as its octets")
    (ok (equalp #(1 2 3) (slot-value (target-record :priority 1 :weight 1 :target #(1 2 3)) 'target))
        "octets as given")
    (ok (equal "10 1 \"https://x/\"" (rdata-text r)) "text: one quoted string")))

(deftest string-rest-wire
  ;; no length octet: the rest of the RDATA
  (let ((r (target-record :priority 10 :weight 1 :target "https://x/")))
    (ok (equal "00010000000000010000000003757269076578616d706c6500ff0400010000003c000e000a000168747470733a2f2f782f"
               (record-wire r)))
    (let ((back (first (dns-message-answers (decode-message (hex-octets (record-wire r)))))))
      (ok (typep back 'test-target-record))
      (ok (equal (rdata-text r) (rdata-text back))))))

(deftest string-rest-reads-back
  ;; the issue's case: record-text → parse-record-text
  (dolist (r (list (target-record :priority 10 :weight 1 :target "https://x/")
                   (target-record :priority 0 :weight 0 :target "")
                   (target-record :priority 1 :weight 2 :target #(34 92 0 200 32))))
    (let ((back (handler-case (parse-record-text (record-text r))
                  (dns-syntax-error () nil))))
      (ok back (format nil "~a reads" (record-text r)))
      (when back
        (ok (eq (class-of r) (class-of back)))
        (ok (equal (record-text r) (record-text back)))
        (ok (equal (record-wire r) (record-wire back)))))))

(deftest-parametrize string-rest-from-text
    ((text expected)
     ("10 1 \"https://x/\"" "10 1 \"https://x/\"")
     ("10 1 https://x/" "10 1 \"https://x/\"")
     ("  10 1 \"a b\"  " "10 1 \"a b\"")
     ("10 1 \"a\\\"b\\\\c\\200\"" "10 1 \"a\\\"b\\\\c\\200\"")
     ("10 1 \"\\104i\"" "10 1 \"hi\"")
     ("10 1 \"\"" "10 1 \"\""))
  (let ((r (handler-case (make-record 65284 "uri.example" :text text)
             (dns-syntax-error () nil))))
    (ok (typep r 'test-target-record) text)
    (ok (equal expected (and r (rdata-text r))) (format nil "~s → ~s" text expected))))

(deftest string-rest-no-255-limit
  (let* ((long (make-string 300 :initial-element #\x))
         (r (handler-case (make-record 65284 "uri.example" :text (format nil "1 2 ~s" long))
              (dns-syntax-error () nil))))
    (ok (typep r 'test-target-record))
    (when r
      (ok (= 300 (length (slot-value r 'target))))
      ;; 12 header + 13 owner + 10 fixed + 4 + 300
      (ok (= (* 2 339) (length (record-wire r)))))))

(deftest string-rest-from-rdata
  (let ((r (handler-case (make-record 65284 "u.example" :rdata (hex-octets "000a000168747470733a2f2f782f"))
             (dns-format-error () nil)))
        (empty (handler-case (make-record 65284 "u.example" :rdata #(0 10 0 1))
                 (dns-format-error () nil))))
    (ok (typep r 'test-target-record))
    (ok (equal "10 1 \"https://x/\"" (and r (rdata-text r))))
    (ok (typep empty 'test-target-record))
    (ok (equal "10 1 \"\"" (and empty (rdata-text empty))))))

(deftest-parametrize string-rest-from-text-errors
    ((text)
     ("10 1")
     ("10 1 \"a\" \"b\"")
     ("10 1 a b")
     ("10 1 \"abc")
     ("10 1 \"\\300\"")
     ("10 1 \"\\12\"")
     ("10 1 a\"b"))
  (ok (typep (find-class 'test-target-record nil) 'class))
  (ok (eq 'test-target-record (type-of (target-record :priority 1 :weight 1 :target "x")))
      "the type is registered")
  (ok (signals (setf *sink* (make-record 65284 "uri.example" :text text))
               'dns-syntax-error)
      text))

(deftest string-rest-documented
  (ok (search ":STRING-REST" (documentation 'define-record-type 'function))))
