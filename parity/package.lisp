(defpackage #:dns-protocol/parity
  (:use #:cl #:dns-protocol)
  (:export #:*uv-command* #:dnspython-available-p #:dnspython-decode
           #:octets-hex #:hex-octets))

(in-package #:dns-protocol/parity)
