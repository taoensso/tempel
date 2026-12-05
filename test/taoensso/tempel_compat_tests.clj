(ns taoensso.tempel-compat-tests
  (:require
   [clojure.edn     :as edn]
   [clojure.java.io :as io]
   [clojure.test    :refer [deftest is]]
   [taoensso.truss  :refer [throws?]]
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

(deftest upgrade-v1-2-0-keychain
  (when (pq-jvm?)
    (let [field   (fixture-bytes "v1.2.0.edn")
          content (.getBytes "Tempel v1.2.0 fixture" "UTF-8")
          ba-key  (byte-array (range 32))
          persist #(tempel/keychain-decrypt (tempel/keychain-encrypt % {:key-sym ba-key}) {:key-sym ba-key})
          kc      (persist (tempel/keychain-add-missing-recommended-keys (tempel/keychain-decrypt (field :private) {:key-sym ba-key})
                             {:asymmetric-keypairs [:dh-3072 :ml-kem-768-x25519 :ml-dsa-65]}))
          pub     (tempel/keychain-thaw-public (tempel/keychain-freeze-public kc))
          algo    #(:key-algo (tempel/public-data %))]
      [(is (= [:x25519 :ed25519] (map (comp :key-algo @kc) ["1" "2"])) "Existing ids kept")
       (is (java.util.Arrays/equals content ^bytes (tempel/decrypt-with-1-keypair (field :encrypted) kc)))
       (is (java.util.Arrays/equals content ^bytes (tempel/signed (field :signed) pub {:ba-content content :return :ba-content})))
       (is (= [:ml-kem-768-x25519 :ml-dsa-65] [(algo (tempel/encrypt-with-1-keypair content pub)) (algo (tempel/sign content kc))]))])))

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

(deftest read-independent-signed-with-2-keypairs-envelope
  ;; Node.js built-in crypto, see `fixtures/signed-with-2-keypairs.mjs`
  (doseq [[file kem sig pq?] [["signed-with-2-keypairs.edn"           :x25519            :ed25519           false]
                              ["signed-with-2-keypairs-pq.edn"        :ml-kem-768        :ml-dsa-65         true]
                              ["signed-with-2-keypairs-pq-1024.edn"   :ml-kem-1024       :ml-dsa-87         true]
                              ["signed-with-2-keypairs-pq-hybrid.edn" :ml-kem-768-x25519 :ml-dsa-65-ed25519 true]]
          :when (or (not pq?) (pq-jvm?))]
    (let [field (fixture-bytes file)
          kc    (fn [key-id algo prv pub]
                  (tempel/keychain-add-asymmetric-keypair (tempel/keychain {:empty? true})
                    (cond-> {:key-algo algo} prv (assoc :key-prv (field prv)) pub (assoc :key-pub (field pub)))
                    {:key-id key-id}))
          bob   (kc "bob-1"   kem :receiver-private    :receiver-public)
          read  (kc "read-1"  kem :sender-read-private :sender-read-public)
          alice (kc "alice-1" sig nil                  :sender-public)
          dec   (fn [k opts] (tempel/decrypt-signed-with-2-keypairs (field k)
                               (merge {:require-pq? pq?, :ba-akm (.getBytes "Tempel fixture AKM" "UTF-8"), :return :_test} opts)))
          ok    {:cnt "Signed for Bob" :aad "Tempel fixture AAD"}]
      [(doseq [opts [{:as-receiver bob, :from alice}
                     {:as-sender alice, :sender-read-key read, :to bob}
                     {:backup-key (kc "backup-1" kem :backup-private nil), :from alice, :to bob}]]
         (is (= ok (dec :encrypted opts)) file)
         (is (throws? :ex-info "Failed to verify" (dec :encrypted-other-akm opts)) "Signed for other AKM"))
       (is (throws? :ex-info "Failed to verify" (dec :encrypted {:as-receiver bob, :from (tempel/keypair-create sig)})) "Other sender")])))

(deftest sha-256-ecdsa-ids
  (let [write #(bytes/with-out [out] 1 (df/write-kid out :sig-algo %))
        read  #(bytes/with-in  [in] (byte-array [%]) (df/read-kid in :sig-algo))]
    [(is (= [4] (vec (write :sha-256-ecdsa))) "Written with v1.2 id")
     (is (= :sha-256-ecdsa (read 3) (read 4)) "Both ids read")]))
