(in-package #:dns-protocol)

;;;; Code points: record types, classes, opcodes, response codes (IANA).
;;;; Keywords on the Lisp side; an unknown code stays an integer.

(deftype octets () '(simple-array (unsigned-byte 8) (*)))
(deftype u16 () '(unsigned-byte 16))
(deftype u32 () '(unsigned-byte 32))

(defparameter *rr-types*
  '((:a . 1) (:ns . 2) (:cname . 5) (:soa . 6) (:ptr . 12) (:hinfo . 13)
    (:mx . 15) (:txt . 16) (:aaaa . 28) (:srv . 33) (:naptr . 35) (:ds . 43)
    (:opt . 41) (:sshfp . 44) (:rrsig . 46) (:nsec . 47) (:dnskey . 48)
    (:tlsa . 52) (:svcb . 64) (:https . 65) (:spf . 99) (:ixfr . 251)
    (:axfr . 252) (:any . 255) (:caa . 257))
  "Record type keyword ↔ code.")

(defparameter *rr-classes*
  '((:in . 1) (:ch . 3) (:hs . 4) (:none . 254) (:any . 255)))

(defparameter *opcodes*
  '((:query . 0) (:iquery . 1) (:status . 2) (:notify . 4) (:update . 5)))

(defparameter *rcodes*
  '((:noerror . 0) (:formerr . 1) (:servfail . 2) (:nxdomain . 3) (:notimp . 4)
    (:refused . 5) (:yxdomain . 6) (:yxrrset . 7) (:nxrrset . 8) (:notauth . 9)
    (:notzone . 10) (:badvers . 16)))

(defun %code (table what value bits)
  (etypecase value
    (integer (unless (< -1 value (expt 2 bits))
               (error 'dns-syntax-error
                      :message (format nil "~a ~d out of range" what value)))
             value)
    (keyword (or (cdr (assoc value table))
                 (error 'dns-syntax-error :message (format nil "unknown ~a ~s" what value))))
    (string (%code table what (%parse-mnemonic value table what (string-upcase what)) bits))))

(defun %parse-mnemonic (string table what prefix)
  "\"MX\" → :MX; \"TYPE65\" → 65 (RFC 3597)."
  (let ((up (string-upcase string)))
    (if (and (> (length up) (length prefix))
             (string= prefix up :end2 (length prefix))
             (every #'digit-char-p (subseq up (length prefix))))
        (parse-integer up :start (length prefix))
        (or (car (find up table
                       :key (lambda (e) (symbol-name (car e)))
                       :test #'string=))
            (error 'dns-syntax-error :message (format nil "unknown ~a ~s" what string))))))

(defun %symbol (table code)
  (or (car (rassoc code table)) code))

(defun rr-type-code (type)
  "TYPE (keyword, integer or text such as \"MX\" / \"TYPE65\") → its code."
  (%code *rr-types* "type" type 16))

(defun rr-type-keyword (code)
  "CODE → its keyword, or CODE itself when unknown."
  (%symbol *rr-types* code))

(defun rr-class-code (class)
  (%code *rr-classes* "class" class 16))

(defun rr-class-keyword (code)
  (%symbol *rr-classes* code))

(defun rcode-keyword (code)
  (%symbol *rcodes* code))

(defun rcode-code (rcode)
  (if (integerp rcode) rcode (or (cdr (assoc rcode *rcodes*))
                                 (error 'dns-syntax-error
                                        :message (format nil "unknown rcode ~s" rcode)))))

(defun opcode-keyword (code)
  (%symbol *opcodes* code))

(defun opcode-code (opcode)
  (if (integerp opcode) opcode (or (cdr (assoc opcode *opcodes*))
                                   (error 'dns-syntax-error
                                          :message (format nil "unknown opcode ~s" opcode)))))

(defun %mnemonic-text (value prefix)
  (if (integerp value) (format nil "~a~d" prefix value) (symbol-name value)))

(defun rr-type-text (type)
  "Presentation text: \"MX\", \"TYPE999\"."
  (%mnemonic-text (rr-type-keyword (rr-type-code type)) "TYPE"))

(defun rr-class-text (class)
  (%mnemonic-text (rr-class-keyword (rr-class-code class)) "CLASS"))
