(in-package #:dns-protocol/parity)

;;; dnspython through uv: uv fetches it into its cache, no environment to set up.

(defvar *uv-command* '("uv" "run" "--quiet" "--no-project" "--with" "dnspython"
                       "python" "-I")
  "Prefix that runs a Python script with dnspython importable.")

(defun %script (name)
  (namestring (asdf:system-relative-pathname "dns-protocol" (format nil "parity/~a" name))))

(defun %backend () (process-backend-uiop:make-uiop-process-backend))

(defun dnspython-available-p ()
  "True when *UV-COMMAND* can import dnspython."
  (handler-case
      (zerop (process-protocol:run (append *uv-command* '("-c" "import dns.message"))
                                   :output nil :error-output nil :timeout 300
                                   :backend (%backend)))
    (process-protocol:process-error () nil)))

(defun octets-hex (octets)
  (format nil "~(~{~2,'0x~}~)" (coerce octets 'list)))

(defun hex-octets (hex)
  (let ((v (make-array (floor (length hex) 2) :element-type '(unsigned-byte 8))))
    (dotimes (i (length v) v)
      (setf (aref v i) (parse-integer hex :start (* 2 i) :end (+ 2 (* 2 i)) :radix 16)))))

(defun dnspython-decode (cases)
  "CASES: list of (name octets). dnspython decodes each one.
→ list of (name text) or (name :error \"ExceptionName\")."
  (let ((input (format nil "~{~{~a ~a~}~%~}"
                       (mapcar (lambda (c) (list (first c) (octets-hex (second c)))) cases))))
    (multiple-value-bind (code out err)
        (process-protocol:run (append *uv-command* (list (%script "dnspython-check.py")))
                              :input input :output :string :error-output :string
                              :timeout 300 :backend (%backend))
      (unless (zerop code)
        (error 'dns-error :message (format nil "dnspython-check.py exited ~d: ~a" code err)))
      (with-standard-io-syntax
        (let ((*read-eval* nil))
          (read-from-string out))))))
