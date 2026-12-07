(defsystem "dns-protocol"
  :version "0.0.1"
  :description "DNS for cl-stack: record queries (A, AAAA, MX, TXT, SRV, CNAME, PTR), wire codec, conditions"
  :author "egao1980"
  :license "MIT"
  :depends-on ()
  :serial t
  :pathname "src"
  :components ((:file "package")))
