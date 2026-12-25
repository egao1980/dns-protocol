(defpackage #:dns-protocol
  (:use #:cl)
  (:nicknames #:stack-dns)
  (:export
   ;; conditions
   #:dns-error #:dns-error-message #:dns-error-name #:dns-error-rr-type #:dns-error-cause
   #:dns-syntax-error
   #:dns-format-error #:dns-format-error-offset
   #:dns-response-error #:dns-response-error-rcode #:dns-response-error-response
   #:dns-name-error #:dns-server-failure #:dns-refused
   #:dns-no-answer #:dns-no-answer-response
   #:dns-timeout #:dns-timeout-seconds
   #:dns-no-nameservers #:dns-no-nameservers-errors
   #:retry
   ;; transports (0.3.0)
   #:dns-transport-error #:dns-transport-error-server
   #:dns-http-error #:dns-http-error-status #:dns-http-error-content-type
   #:dns-tls-error #:dns-tls-authentication-error
   #:dns-tls-pin-error #:dns-tls-pin-error-pins #:dns-tls-pin-error-actual
   #:dns-privacy-downgrade #:dns-privacy-downgrade-kind #:dns-privacy-downgrade-server
   #:dns-privacy-downgrade-cause
   #:dns-exchange-failed #:dns-exchange-failed-server #:dns-exchange-failed-error
   #:dns-exchange-failed-attempt #:dns-exchange-failed-time-left
   #:try-next-server #:retry-exchange
   ;; codes
   #:rr-type-code #:rr-type-keyword #:rr-type-text
   #:rr-class-code #:rr-class-keyword #:rr-class-text
   #:rcode-code #:rcode-keyword #:rcode-text
   #:opcode-code #:opcode-keyword #:opcode-text
   ;; names
   #:name-labels #:labels-name #:name-text #:normalize-name #:name-equal #:reverse-name
   ;; records
   #:dns-record #:record-name #:record-type #:record-class #:record-ttl
   #:a-record #:aaaa-record #:record-address
   #:name-record #:ns-record #:cname-record #:ptr-record #:record-target
   #:mx-record #:mx-preference #:mx-exchange
   #:txt-record #:txt-data #:txt-strings #:txt-text
   #:srv-record #:srv-priority #:srv-weight #:srv-port #:srv-target
   #:soa-record #:soa-mname #:soa-rname #:soa-serial #:soa-refresh #:soa-retry
   #:soa-expire #:soa-minimum
   #:svcb-record
   #:https-record
   #:svcb-priority
   #:svcb-target
   #:svcb-params
   #:svcb-param
   #:svcb-alias-mode-p
   #:generic-record #:record-data
   #:make-record #:rdata-text #:record-text
   ;; messages
   #:dns-question #:make-dns-question #:dns-question-name #:dns-question-type
   #:dns-question-class
   #:dns-edns #:make-dns-edns #:dns-edns-version #:dns-edns-udp-size
   #:dns-edns-dnssec-ok #:dns-edns-flags #:dns-edns-options
   #:dns-message #:make-dns-message #:copy-dns-message
   #:dns-message-id #:dns-message-qr #:dns-message-opcode #:dns-message-aa
   #:dns-message-tc #:dns-message-rd #:dns-message-ra #:dns-message-ad
   #:dns-message-cd #:dns-message-rcode #:dns-message-questions
   #:dns-message-answers #:dns-message-authority #:dns-message-additional
   #:dns-message-edns
   #:make-query #:random-message-id #:message-text
   #:encode-message #:decode-message
   #:response-matches-query-p
   ;; resolving
   #:dns-resolver #:*dns-resolver* #:resolver-query #:resolver-candidate-names
   #:resolver-make-query
   ;; server lists, padding (0.3.0)
   #:server-resolver #:resolver-exchange #:resolver-servers #:resolver-timeout
   #:resolver-attempts #:resolver-lifetime #:resolver-rotate #:resolver-search
   #:resolver-ndots #:resolver-padding #:resolver-privacy #:resolver-fallback
   #:resolver-response-matches-p
   #:+edns-padding-option+ #:pad-message #:message-padding
   #:query #:resolve #:resolve-addresses #:reverse-lookup #:answer-records #:define-record-type #:dns-no-nameservers-refusals #:dns-privacy-downgrade-decision #:*dns-privacy-policy* #:server-label #:dns-cache #:make-dns-cache #:dns-cache-max-entries #:dns-cache-max-ttl #:dns-cache-max-negative-ttl #:dns-cache-size #:dns-cache-hits #:dns-cache-misses #:dns-cache-flush #:resolver-cache #:dns-cache-stale-window #:dns-cache-stale-ttl #:dns-cache-stale-hits #:dns-stale-answer #:dns-stale-answer-name #:dns-stale-answer-rr-type #:dns-stale-answer-age #:dns-stale-answer-cause #:discover-designated-resolvers #:dns-designation #:doh-designation #:dot-designation #:designation-protocol #:designation-target #:designation-port #:designation-dohpath #:designation-alpn #:designation-addresses #:designation-priority #:designation-resolver-address #:designation-mode #:designation-decision #:designation-ttl #:designation-record #:designation-url #:make-designated-resolver #:dns-designation-unsupported #:dns-designation-unsupported-designation #:make-ddr-resolver #:ddr-resolver #:ddr-resolver-designation #:ddr-resolver-current #:ddr-resolver-discoveries #:dns-no-designation #:use-plain-resolver #:resolver-response-lifetime #:parse-record-text))

(in-package #:dns-protocol)
