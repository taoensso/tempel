(ns taoensso.tempel-compat-tests
  (:require
   [clojure.edn     :as edn]
   [clojure.java.io :as io]
   [clojure.test    :refer [deftest is]]
   [taoensso.tempel :as tempel]))

(deftest read-v1-2-0
  (let [fixture (edn/read-string (slurp (io/resource "taoensso/fixtures/v1.2.0.edn")))
        field   (fn [k] (.decode (java.util.Base64/getDecoder) ^String (fixture k)))
        content (.getBytes "Tempel v1.2.0 fixture" "UTF-8")
        pub     (tempel/keychain-thaw-public (field :public))
        prv     (tempel/keychain-decrypt (field :private) {:key-sym (byte-array (range 32))})]
    (is (java.util.Arrays/equals content ^bytes (tempel/decrypt-with-1-keypair (field :encrypted) prv)))
    (is (java.util.Arrays/equals content ^bytes (tempel/signed (field :signed) pub
                                                  {:ba-content content :return :ba-content})))))
