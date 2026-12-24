(in-package #:dns-protocol)

;;;; Code points: record types, classes, opcodes, response codes (IANA).
;;;; Keywords on the Lisp side; an unknown code stays an integer.

(deftype octets () '(simple-array (unsigned-byte 8) (*)))
(deftype u16 () '(unsigned-byte 16))
(deftype u32 () '(unsigned-byte 32))

(defun %code (table prefix value bits)
  "VALUE (keyword, integer, or text: a mnemonic or PREFIXnn) → its code in
TABLE, BITS wide. Anything else signals DNS-SYNTAX-ERROR."
  (let ((what (string-downcase prefix)))
    (typecase value
      (integer (unless (< -1 value (expt 2 bits))
                 (error 'dns-syntax-error
                        :message (%text "~a ~d out of range" what value)))
               value)
      (keyword (or (cdr (assoc value table))
                   (error 'dns-syntax-error :message (%text "unknown ~a ~s" what value))))
      (string (%code table prefix (%parse-mnemonic value table what prefix) bits))
      (t (error 'dns-syntax-error
                :message (%text "~a ~s is not a keyword, an integer or text" what value))))))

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
            (error 'dns-syntax-error :message (%text "unknown ~a ~s" what string))))))

(defun %symbol (table code)
  (or (car (rassoc code table)) code))

(defun %mnemonic-text (value prefix)
  (if (integerp value) (format nil "~a~d" prefix value) (symbol-name value)))

(defmacro define-code-table (name (table &key bits prefix) &body entries)
  "Define TABLE (keyword . code) from ENTRIES and three functions with one
contract. Each takes a keyword, an integer or text (a mnemonic such as \"MX\", or
PREFIXnn such as \"TYPE65\"), checks it against the table and BITS, and signals
DNS-SYNTAX-ERROR otherwise:

- NAME-CODE → the integer code
- NAME-KEYWORD → the keyword, or the integer when the code has none
- NAME-TEXT → presentation text: the mnemonic, or PREFIXnn"
  (flet ((fn (suffix) (intern (format nil "~a-~a" (symbol-name name) suffix) (symbol-package name))))
    (let ((code (fn "CODE")) (keyword (fn "KEYWORD")) (text (fn "TEXT"))
          (what (string-downcase prefix)))
      `(progn
         (defparameter ,table ',entries)
         (defun ,code (value)
           ,(format nil "~@(~a~) (keyword, integer, or text such as ~s) → its code."
                    what (format nil "~a1" prefix))
           (%code ,table ,prefix value ,bits))
         (defun ,keyword (value)
           ,(format nil "~@(~a~) → its keyword, or the integer code when it has none." what)
           (%symbol ,table (,code value)))
         (defun ,text (value)
           ,(format nil "~@(~a~) → presentation text: the mnemonic, or ~aNN." what prefix)
           (%mnemonic-text (,keyword value) ,prefix))))))

(define-code-table rr-type (*rr-types* :bits 16 :prefix "TYPE")
  (:a . 1) (:ns . 2) (:cname . 5) (:soa . 6) (:ptr . 12) (:hinfo . 13)
  (:mx . 15) (:txt . 16) (:aaaa . 28) (:srv . 33) (:naptr . 35) (:ds . 43)
  (:opt . 41) (:sshfp . 44) (:rrsig . 46) (:nsec . 47) (:dnskey . 48)
  (:tlsa . 52) (:svcb . 64) (:https . 65) (:spf . 99) (:ixfr . 251)
  (:axfr . 252) (:any . 255) (:caa . 257))

(define-code-table rr-class (*rr-classes* :bits 16 :prefix "CLASS")
  (:in . 1) (:ch . 3) (:hs . 4) (:none . 254) (:any . 255))

(define-code-table opcode (*opcodes* :bits 4 :prefix "OPCODE")
  (:query . 0) (:iquery . 1) (:status . 2) (:notify . 4) (:update . 5))

(define-code-table rcode (*rcodes* :bits 12 :prefix "RCODE") ; 4 header + 8 EDNS bits
  (:noerror . 0) (:formerr . 1) (:servfail . 2) (:nxdomain . 3) (:notimp . 4)
  (:refused . 5) (:yxdomain . 6) (:yxrrset . 7) (:nxrrset . 8) (:notauth . 9)
  (:notzone . 10) (:badvers . 16))
