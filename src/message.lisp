(in-package #:dns-protocol)

;;;; DNS messages (RFC 1035 §4, EDNS0 RFC 6891).

(defstruct (dns-question (:constructor %make-dns-question (name type class)))
  (name "" :type string)
  (type :a)
  (class :in))

(defun make-dns-question (name type &key (class :in))
  "Question for NAME and TYPE (keyword, code or \"MX\")."
  (%make-dns-question (normalize-name name)
                      (rr-type-keyword (rr-type-code type))
                      (rr-class-keyword (rr-class-code class))))

(defstruct (dns-edns (:constructor %make-dns-edns (version udp-size flags options)))
  "The OPT pseudo-record of EDNS0."
  (version 0 :type (unsigned-byte 8))
  (udp-size 1232 :type u16)
  (flags 0 :type u16)                   ; the 16 EDNS flag bits (DO is bit 15)
  (options '() :type list))             ; list of (code . octets)

(defun dns-edns-dnssec-ok (edns)
  "True when EDNS has the DO bit (bit 15 of its flags, RFC 3225)."
  (logbitp 15 (dns-edns-flags edns)))

(defun (setf dns-edns-dnssec-ok) (value edns)
  (setf (ldb (byte 1 15) (dns-edns-flags edns)) (if value 1 0))
  value)

(defun make-dns-edns (&key (version 0) (udp-size 1232) (flags 0)
                        (dnssec-ok nil dnssec-ok-p) (options '()))
  "An OPT pseudo-record. DNSSEC-OK, when given, sets or clears bit 15 of FLAGS."
  (let ((e (%make-dns-edns version udp-size flags options)))
    (when dnssec-ok-p
      (setf (dns-edns-dnssec-ok e) dnssec-ok))
    e))

(defstruct dns-message
  (id 0 :type u16)
  (qr nil) (opcode :query) (aa nil) (tc nil) (rd nil) (ra nil) (ad nil) (cd nil)
  (rcode :noerror)
  (questions '() :type list)
  (answers '() :type list)
  (authority '() :type list)
  (additional '() :type list)           ; the OPT record is EDNS, not here
  (edns nil :type (or null dns-edns)))

(defparameter *header-flags*
  '((:qr 15 dns-message-qr "QR") (:aa 10 dns-message-aa "AA") (:tc 9 dns-message-tc "TC")
    (:rd 8 dns-message-rd "RD") (:ra 7 dns-message-ra "RA") (:ad 5 dns-message-ad "AD")
    (:cd 4 dns-message-cd "CD"))
  "Header flags: (initarg bit accessor text), in wire order.")

(defparameter *sections*
  '(("ANSWER" dns-message-answers :answers)
    ("AUTHORITY" dns-message-authority :authority)
    ("ADDITIONAL" dns-message-additional :additional))
  "Record sections: (title accessor initarg), in wire order.")

(defun %flags-word (message)
  "The header flag bits set in MESSAGE."
  (loop for (nil bit accessor) in *header-flags*
        when (funcall accessor message) sum (ash 1 bit)))

(defun %flags-initargs (word)
  "MAKE-DNS-MESSAGE flag arguments for the header flags WORD."
  (loop for (initarg bit) in *header-flags* append (list initarg (logbitp bit word))))

(defun %flag-names (message)
  (loop for (nil nil accessor text) in *header-flags*
        when (funcall accessor message) collect text))

(defun random-message-id ()
  "A random 16-bit query id from secrets-protocol's CSPRNG: RANDOM-BYTES on
SECRETS-PROTOCOL:*SECRETS-BACKEND*, or the OS CSPRNG when that is NIL.
A backend that cannot supply the bytes signals SECRETS-PROTOCOL:SECRETS-ERROR;
there is no weaker fallback."
  (let ((octets (secrets-protocol:random-bytes 2)))
    (logior (ash (aref octets 0) 8) (aref octets 1))))

(defun make-query (name type &key (class :in) id (recursion-desired t)
                              (edns t) (udp-size 1232) dnssec-ok checking-disabled)
  "A query message for NAME and TYPE. EDNS T adds an OPT record that
advertises UDP-SIZE (the 2020 DNS flag day value by default)."
  (make-dns-message :id (or id (random-message-id))
                    :rd recursion-desired
                    :cd checking-disabled
                    :questions (list (make-dns-question name type :class class))
                    :edns (and edns (make-dns-edns :udp-size udp-size :dnssec-ok dnssec-ok))))

(defun message-text (message)
  "MESSAGE in the text form dnspython's Message.to_text() prints."
  (string-right-trim
   '(#\Newline)
   (with-output-to-string (s)
     (format s "id ~d~%" (dns-message-id message))
     (format s "opcode ~a~%" (%mnemonic-text (dns-message-opcode message) "OPCODE"))
     (format s "rcode ~a~%" (%mnemonic-text (dns-message-rcode message) "RCODE"))
     (format s "flags~{ ~a~}~%" (%flag-names message))
     (let ((e (dns-message-edns message)))
       (when e
         (format s "edns ~d~%" (dns-edns-version e))
         ;; dnspython keeps the extended rcode bits among its EDNS flags, so
         ;; it prints an eflags line (maybe empty) whenever any bit is set
         (when (or (/= 0 (dns-edns-flags e))
                   (> (rcode-code (dns-message-rcode message)) 15))
           (format s "eflags ~:[~;DO~]~%" (dns-edns-dnssec-ok e)))
         (format s "payload ~d~%" (dns-edns-udp-size e))
         ;; dnspython's text of an option it has no class for (padding among
         ;; them); NSID, ECS, COOKIE, EDE and REPORTCHANNEL it prints its own way
         (loop for (code) in (dns-edns-options e)
               do (format s "option Generic ~d~%" code))))
     (format s ";QUESTION~%")
     (dolist (q (dns-message-questions message))
       (format s "~a ~a ~a~%" (name-text (dns-question-name q))
               (rr-class-text (dns-question-class q)) (rr-type-text (dns-question-type q))))
     (loop for (title accessor) in *sections*
           do (format s ";~a~%" title)
              (dolist (r (funcall accessor message))
                (format s "~a~%" (record-text r)))))))
