(ns taoensso.tempel-compat-tests
  (:require
   [clojure.edn     :as edn]
   [clojure.java.io :as io]
   [clojure.test    :refer [deftest is]]
   [taoensso.encore.bytes :as bytes]
   [taoensso.tempel.df    :as df]
   [taoensso.tempel.impl  :as impl]
   [taoensso.tempel :as tempel]))

(defn- fixture-bytes [file]
  (let [fixture (edn/read-string (slurp (io/resource (str "taoensso/fixtures/" file))))]
    (fn [k] (.decode (java.util.Base64/getDecoder) ^String (fixture k)))))

(defn- pq-jvm? [] @@#'impl/pq-jvm?_) ; Tempel's own check, see `tempel-pq-tests/jca?`

(deftest read-v1-2-0
  (let [field   (fixture-bytes "v1.2.0.edn")
        content (.getBytes "Tempel v1.2.0 fixture" "UTF-8")
        pub     (tempel/keychain-thaw-public (field :public))
        prv     (tempel/keychain-decrypt (field :private) {:key-sym (byte-array (range 32))})]
    (is (java.util.Arrays/equals content ^bytes (tempel/decrypt-with-1-keypair (field :encrypted) prv)))
    (is (java.util.Arrays/equals content ^bytes (tempel/signed (field :signed) pub
                                                  {:ba-content content :return :ba-content})))))

(deftest read-independent-ml-kem-envelope
  ;; OpenSSL ML-KEM. 768: Python HKDF/AES-KW, Go AES-GCM. 1024: Node.js.
  (doseq [kem [:ml-kem-768 :ml-kem-1024]
          :when (pq-jvm?)]
    (let [field (fixture-bytes (str (name kem) ".edn"))
          kc    (tempel/keychain-add-asymmetric-keypair (tempel/keychain {:empty? true})
                  {:key-algo kem :key-prv (field :private)})]
      (is (= {:cnt "PQ interop" :aad "Tempel fixture"}
            (tempel/decrypt-with-1-keypair (field :encrypted) kc {:return :_test})) kem))))

(deftest decapsulate-composite-ml-kem-vector
  ;; Published `id-MLKEM768-X25519-SHA3-256` vector, see fixture
  (let [field  (fixture-bytes "ml-kem-768-x25519.edn")
        ^bytes dk (field :dk)
        ^bytes ek (field :ek)
        hex    #(.parseHex (java.util.HexFormat/of) %)
        pkcs8  (bytes/ba-join (hex "3054020100300b060960864801650304040204428040") (java.util.Arrays/copyOf dk 64))] ; Seed format
    (when (try (.generatePrivate (java.security.KeyFactory/getInstance "ML-KEM-768") (java.security.spec.PKCS8EncodedKeySpec. pkcs8))
               (catch Exception _ nil)) ; Needs JVM support incl. seed-format PKCS#8
      (let [ba-prv ; Tempel encoding, see `df/reference-data-formats`
            (bytes/with-out [out] 256
              (bytes/write-dynamic-ba out pkcs8)
              (bytes/write-dynamic-ba out (bytes/ba-join (hex "302e020100300506032b656e04220420") (java.util.Arrays/copyOfRange dk 64 96))))]
        [(is (java.util.Arrays/equals ^bytes (field :k) ^bytes (#'impl/hybrid-decapsulate (impl/as-key-prv :ml-kem-768-x25519 nil ba-prv) (field :c))))
         (is (java.util.Arrays/equals ek (.getEncoded (impl/as-key-pub :ml-kem-768-x25519 nil ek))))]))))

(deftest verify-independent-ml-dsa-envelope
  ;; OpenSSL ML-DSA-65 signature, Python transcript and envelope.
  (when (pq-jvm?)
    (let [field  (fixture-bytes "ml-dsa-65.edn")
          pub    (field :public) ; X.509 SubjectPublicKeyInfo, verify-only
          akm    (.getBytes "Tempel fixture AKM" "UTF-8")
          verify #(tempel/signed (field :signed) pub (assoc % :return :_test))]
      [(is (= {:cnt "PQ signature interop" :aad "Tempel fixture"} (verify {:ba-akm akm})))
       (is (nil? (verify {}))                                     "Missing AKM")
       (is (nil? (verify {:ba-akm akm, :ba-content (.getBytes "Other" "UTF-8")})) "Other content")])))

(deftest sha-256-ecdsa-ids
  (let [write #(bytes/with-out [out] 1 (df/write-kid out :sig-algo %))
        read  #(bytes/with-in  [in] (byte-array [%]) (df/read-kid in :sig-algo))]
    [(is (= [4] (vec (write :sha-256-ecdsa))) "Written with v1.2 id")
     (is (= :sha-256-ecdsa (read 3) (read 4)) "Both ids read")]))
