(ns taoensso.tempel-pq-tests
  (:require
   [clojure.test          :refer [deftest is testing]]
   [taoensso.truss        :refer [throws?]]
   [taoensso.encore       :as enc]
   [taoensso.encore.bytes :as bytes :refer [as-ba ba=]]
   [taoensso.tempel.df    :as df]
   [taoensso.tempel.impl  :as impl]
   [taoensso.tempel.keys  :as keys]
   [taoensso.tempel       :as tempel]))

(defn- jca?
  "Returns true iff `pset` is expected to work: provided, on a JVM that reads
  seed-format PQ private keys. Independent of Tempel's own check."
  [pset]
  (let [v (Runtime/version), u (.update v)]
    (and (some? (java.security.Security/getProviders (str "KeyPairGenerator." pset)))
      (case (.feature v) 17 (>= u 21), 21 (>= u 13), 25 (>= u 4), 26 (>= u 2), (>= (.feature v) 27)))))

(deftest _pq-keys
  (doseq [[key-algo pset other-pset unsupported-pset]
          [[:ml-kem-768  "ML-KEM-768"  "ML-KEM-1024" "ML-KEM-512"]
           [:ml-kem-1024 "ML-KEM-1024" "ML-KEM-768"  "ML-KEM-512"]
           [:ml-dsa-65   "ML-DSA-65"   "ML-DSA-87"   "ML-DSA-44"]
           [:ml-dsa-87   "ML-DSA-87"   "ML-DSA-65"   "ML-DSA-44"]]]
    (if-not (jca? pset)
      (is (throws? :ex-info "needs JVM support" (tempel/keypair-create key-algo)))
      (let [gen  #(.generateKeyPair (java.security.KeyPairGenerator/getInstance ^String %))
            ^java.security.KeyPair kp    (tempel/keypair-create key-algo)
            ^java.security.KeyPair other (gen other-pset) ; Other supported set
            add  #(tempel/keychain-add-asymmetric-keypair (tempel/keychain {:empty? true}) %)
            algo #(-> % deref vals first :key-algo)]
        [(is (= key-algo (algo (add kp))
               (algo (add {:key-algo key-algo, :key-pub (.getEncoded (.getPublic  kp))}))
               (algo (add {:key-algo key-algo, :key-prv (.getEncoded (.getPrivate kp))}))) "Generated, public-only, private-only")
         (is (throws? :ex-info "needs JVM support" (with-redefs [impl/pq-jvm?_ (delay false)] (add (gen pset)))) "Own keypair, JVM can't read seed format")
         (is (throws? :ex-info "Unsupported asymmetric keypair" (add (gen unsupported-pset))) "Unsupported parameter sets rejected")
         (is (throws? :ex-info "Failed to prepare" (add {:key-algo key-algo, :key-pub (.getEncoded (.getPublic other))})) "Other set imported as this one")
         (is (throws? :ex-info "Unmatched" (add (java.security.KeyPair. (.getPublic other) (.getPrivate kp)))) "Mixed parameter sets")
         (is (throws? :ex-info "Unmatched" (add (java.security.KeyPair. (.getPublic kp) (.getPrivate other)))) "Mixed parameter sets")]))))

(deftest _pq-nonexportable-key
  (when (and (resolve 'java.security.AsymmetricKey) (jca? "ML-KEM-768"))
    (let [add (fn [pset]
                (let [prv (proxy [java.security.PrivateKey] []
                            (getAlgorithm [] "ML-KEM")
                            (getFormat    [] nil)
                            (getEncoded   [] (throw (UnsupportedOperationException. "Non-exportable key")))
                            (getParams    [] (java.security.spec.NamedParameterSpec. ^String pset)))]
                  (tempel/keychain-add-asymmetric-keypair (tempel/keychain {:empty? true})
                    (java.security.KeyPair. nil prv))))]
      (is (= :ml-kem-768  (-> (add "ML-KEM-768")  deref vals first :key-algo)))
      (is (= :ml-kem-1024 (-> (add "ML-KEM-1024") deref vals first :key-algo)))
      (is (throws? :ex-info "Unsupported asymmetric keypair" (add "ML-KEM-512"))))))

(deftest _pq-key-without-params ; E.g. from other providers
  (when (every? jca? ["ML-KEM-768" "ML-KEM-1024"])
    (let [key (fn [ba] (proxy [java.security.PublicKey] [] (getAlgorithm [] "ML-KEM") (getFormat [] "X.509") (getEncoded [] ba) (getParams [] nil)))
          ba  #(.getEncoded (.getPublic (tempel/keypair-create %)))]
      [(is (= :ml-kem-768  (impl/keypair-algo (key (ba :ml-kem-768)))))
       (is (= :ml-kem-1024 (impl/keypair-algo (key (ba :ml-kem-1024)))))
       (is (nil? (impl/keypair-algo (key (byte-array 8)))) "Fails closed")])))

(deftest _pq-keychain
  (when (every? jca? ["ML-KEM-768" "ML-DSA-65" "ML-KEM-1024" "ML-DSA-87"])
    (doseq [pq-algos [[:ml-kem-1024 :ml-dsa-87 :ml-kem-768  :ml-dsa-65] ; Mixed sets, last added has top priority
                      [:ml-kem-768  :ml-dsa-65 :ml-kem-1024 :ml-dsa-87]]]
      (let [top    (take-last 2 pq-algos)
            kc     (tempel/keychain {:only? true, :symmetric-keys [:random], :asymmetric-keypairs (into [:x25519] pq-algos)})
            kc-pub (tempel/keychain-thaw-public (tempel/keychain-freeze-public kc))
            ba-key (byte-array (range 32))
            ba-enc (tempel/encrypt-with-1-keypair (as-ba "cnt") kc-pub)
            ba-sig (tempel/sign (as-ba "cnt") kc)]
        [(is (= kc (tempel/keychain-decrypt (tempel/keychain-encrypt kc {:key-sym ba-key}) {:key-sym ba-key})) "Private freeze/thaw")
         (is (enc/submap? @kc @kc-pub) "Public freeze/thaw")
         (is (= top (mapv (comp :key-algo tempel/public-data) [ba-enc ba-sig])) "Top-priority ML-KEM and ML-DSA")
         (is (ba= (as-ba "cnt") (tempel/decrypt-with-1-keypair ba-enc kc)))
         (is (ba= (as-ba "cnt") (tempel/signed ba-sig kc-pub {:return :ba-content})))]))))

(defn- relabel
  "Returns copy of `ba` with first occurrence of byte seq `from` replaced by `to`."
  [ba from to]
  (let [ba (aclone ^bytes ba), i (java.util.Collections/indexOfSubList (vec ba) (mapv byte from))]
    (assert (nat-int? i) "Expected bytes not found")
    (dotimes [j (count to)] (aset-byte ba (+ i j) (nth to j)))
    ba))

(deftest _ml-kem
  (doseq [[algo pset kid aid other-aid] ; Ids: key-algo, asym-cipher-algo (see df)
          [[:ml-kem-768        "ML-KEM-768"  15 3 4]
           [:ml-kem-1024       "ML-KEM-1024" 17 4 3]
           [:ml-kem-768-x25519 "ML-KEM-768"  19 5 3]]
          :when (jca? pset)]
    (let [[kp kp-b kp-x] (map tempel/keypair-create [algo algo :x25519])
          [cnt aad akm]  (map as-ba ["cnt" "aad" "akm"])
          d1     tempel/decrypt-with-1-keypair
          ba-enc (tempel/encrypt-with-1-keypair cnt kp ; Writer upgrades weaker opts
                   {:ba-aad aad, :ba-akm akm, :backup-key kp-b, :embed-hmac? false, :hash-algo :md5, :sym-cipher-algo :aes-gcm-128-v1})
          ids    [kid -128 3 2 aid] ; Profile: ml-kem-<n>, nil key-id, sha-256, aes-gcm-256, ml-kem-<n>-kw
          ids?   (fn [ba ids] (nat-int? (java.util.Collections/indexOfSubList (vec ba) (mapv byte ids))))]
      [(testing "Roundtrip, AAD, AKM, HMAC, backup"
         [(is (= {:aad "aad" :cnt "cnt"} (d1 ba-enc kp  {:ba-akm akm, :return :_test})))
          (is (= {:aad "aad" :cnt "cnt"} (d1 ba-enc nil {:backup-key kp-b, :return :_test})))
          (is (throws? (d1 ba-enc kp))                 "Missing AKM")
          (is (throws? (d1 ba-enc kp-b {:ba-akm akm})) "Wrong key")
          (is (enc/submap? (tempel/public-data ba-enc) {:key-algo algo, :has-hmac? true}))
          (is (ba= cnt (d1 (tempel/encrypt-with-1-keypair cnt kp-x {:backup-key kp-b}) nil {:backup-key kp-b})) "Classical primary")])
       (testing "256-bit AEAD content cipher, weaker requests upgraded"
         (let [cfg #(binding [tempel/*config* (assoc tempel/*config* :sym-cipher-algo %)] (tempel/encrypt-with-1-keypair cnt kp))
               ba  (cfg :chacha20-poly1305-v1)]
           [(is (ids? ba-enc ids) "Call option")
            (is (ids? (cfg :aes-gcm-128-v1) ids) "Config")
            (is (ids? ba [kid -128 3 5 aid]) "ChaCha20-Poly1305 honoured")
            (is (ba= cnt (d1 ba kp)))
            (is (every? #(throws? :ex-info "Unexpected argument" (tempel/encrypt-with-1-keypair cnt kp %))
                  [{:hash-algo :sha-265} {:sym-cipher-algo :aes-265-gcm}]) "Unknown algos never upgraded")]))
       (testing "Unexpected metadata rejected"
         [(is (throws? :ex-info "Unexpected algorithms for ML-KEM" (d1 (relabel ba-enc ids [kid -128 1 2 aid]) kp   {:ba-akm akm})) "Hash")
            (is (throws? :ex-info "Unexpected algorithms for ML-KEM" (d1 (relabel ba-enc ids [kid -128 3 1 aid]) kp   {:ba-akm akm})) "Sym cipher")
            (is (throws? :ex-info "Unexpected algorithms for ML-KEM" (d1 (relabel ba-enc ids [kid -128 3 2 other-aid]) kp {:ba-akm akm})) "Other ML-KEM suite")
            (is (throws? :ex-info "Unexpected algorithms for ML-KEM" (d1 (relabel ba-enc ids [13  -128 3 2 aid]) kp-x {:ba-akm akm})) "Classical key algo")
            (is (throws? :ex-info "Unexpected algorithms for ML-KEM" (d1 (relabel ba-enc ids [kid -128 3 1 aid]) nil  {:backup-key kp-b})) "Via backup")
            (is (throws? :ex-info "Unexpected `:simple`" ; Never unwrap an ML-KEM key as content
                  (d1 (bytes/with-out [out] 16
                        (df/write-head out) (df/write-kid out :envelope :encrypted-with-1-keypair-simple-v1) (df/write-flags out nil nil)
                        (df/write-kid  out :key-algo algo) (bytes/write-dynamic-ba out nil)
                        (df/write-kid  out :asym-cipher-algo (keyword (str (name algo) "-aes-kw-v1"))) (bytes/write-dynamic-ba out (byte-array 8)) (df/write-resv out))
                    kp)))])
       (testing "Tampering detected via primary and backup keys"
         (let [n0   (alength ^bytes (tempel/encrypt-with-1-keypair cnt kp {:ba-aad aad})) ; Same layout without backup
               flip #(doto (aclone ^bytes ba-enc) (aset-byte % (unchecked-byte (bit-not (aget ^bytes ba-enc (int %))))))
               bad-ekey0  (flip (- n0 200)) ; Trailers < 200 bytes, ML-KEM wrapped keys > 1000 bytes
               bad-ekey1b (flip (- (alength ^bytes ba-enc) 200))]
           [(is (throws? :ex-info "Unexpected HMAC" (d1 bad-ekey1b kp {:ba-akm akm, :ignore-hmac? true})) "HMAC mandatory")
            (is (throws? (d1 bad-ekey1b nil {:backup-key kp-b})))
            (is (throws? (d1 bad-ekey0  kp  {:ba-akm akm})))
            (is (throws? (d1 bad-ekey0  nil {:backup-key kp-b})))]))
       (let [kc  (tempel/keychain {:only? true, :symmetric-keys [:random]})
             ekc (tempel/keychain-encrypt kc {:key-pub kp, :ba-akm akm, :backup-key kp-b})]
         [(is (= kc (tempel/keychain-decrypt ekc {:key-prv kp, :ba-akm akm})))
          (is (= kc (tempel/keychain-decrypt ekc {:backup-key kp-b})))
          (is (nil? (tempel/keychain-decrypt ekc {:key-prv kp})) "Missing AKM")
          (let [i (- (alength ^bytes ekc) 2) ; Last byte of envelope MAC
                bad (doto (aclone ^bytes ekc) (aset-byte i (unchecked-byte (bit-not (aget ^bytes ekc i)))))]
            (is (nil? (tempel/keychain-decrypt bad {:key-prv kp :ba-akm akm :ignore-hmac? true})))
            (is (throws? (tempel/keychain-decrypt bad {:backup-key kp-b :ignore-hmac? true}))))
          (testing "No classical backup for ML-KEM primary"
            [(is (throws? :ex-info "needs an ML-KEM `:backup-key`" (tempel/encrypt-with-1-keypair cnt kp {:backup-key kp-x})))
             (is (throws? :ex-info "needs an ML-KEM `:backup-key`" (tempel/keychain-encrypt kc {:key-pub kp, :backup-key kp-x})))
             (binding [tempel/*config* (assoc tempel/*config* :backup-key kp-x)]
               [(is (throws? :ex-info "needs an ML-KEM `:backup-key`" (tempel/encrypt-with-1-keypair cnt kp))     "Global")
                (is (throws? :ex-info "needs an ML-KEM `:backup-key`" (tempel/keychain-encrypt kc {:key-pub kp})) "Global")])])])])))

(deftest _ml-kem-roles
  (doseq [[algo pset] [[:ml-kem-768 "ML-KEM-768"] [:ml-kem-1024 "ML-KEM-1024"] [:ml-kem-768-x25519 "ML-KEM-768"]]
          :when (jca? pset)]
    (let [kp     (tempel/keypair-create algo)
          aalgo  (keyword (str (name algo) "-aes-kw-v1"))
          ba-key (byte-array (range 32))
          roles  [:message :backup-key :keychain :signed-receiver :signed-sender :signed-backup]
          wrap   (fn [role]    (impl/encrypt-asymmetric aalgo algo kp ba-key role))
          unwrap (fn [ba role] (impl/decrypt-asymmetric aalgo algo kp ba role))]
      (doseq [role roles, :let [wrapped (wrap role)], expected roles]
        (if (= expected role)
          (is (ba= ba-key (unwrap wrapped expected)))
          (is (throws? (unwrap wrapped expected)) (str role " read as " expected)))))))

(deftest _hybrid-kem
  (when (and (jca? "ML-KEM-768") (jca? "ML-DSA-65"))
    (let [algo   :ml-kem-768-x25519
          [^java.security.KeyPair kp1 ^java.security.KeyPair kp2
           ^java.security.KeyPair kp3 ^java.security.KeyPair kp4] (repeatedly 4 #(tempel/keypair-create algo))
          cnt    (as-ba "cnt")
          ba-key (byte-array (range 32))
          encd   #(.getEncoded ^java.security.Key %)
          kps    #(reduce tempel/keychain-add-asymmetric-keypair (tempel/keychain {:empty? true}) %&) ; Last has top priority
          pub    #(tempel/keychain-thaw-public (tempel/keychain-freeze-public %))
          e1     #(tempel/encrypt-with-1-keypair cnt %1 %2)
          d1     #(tempel/decrypt-with-1-keypair %1 %2 %3)]

      [(testing "`KeyChain` entries and encodings"
         (let [kc (kps kp1 {:key-algo algo, :key-pub (encd (.getPublic kp2))} {:key-algo algo, :key-prv (encd (.getPrivate kp3))} algo)]
           [(is (= [algo algo algo algo] (map :key-algo (vals @kc))))
            (let [kc* (tempel/keychain-decrypt (tempel/keychain-encrypt kc {:key-sym ba-key}) {:key-sym ba-key})]
              (is (= [kc (hash kc)] [kc* (hash kc*)]) "Private freeze/thaw"))
            (is (enc/submap? @kc @(pub kc)) "Public freeze/thaw")
            (is (= kc (tempel/keychain-decrypt (tempel/keychain-encrypt kc {:key-pub (pub kc)}) {:key-prv kc})) "Encrypted `KeyChain`")
            (is (ba= cnt (d1 (e1 (pub kc) nil)                       kc  nil)) "Generated entry")
            (is (ba= cnt (d1 (e1 (get-in @kc ["2" :key-pub]) nil)    kp2 nil)) "Public-only entry")
            (is (ba= cnt (d1 (e1 (.getPublic kp3) nil)               kc  nil)) "Private-only entry")]))

       (testing "Signed encryption: receiver, sender copy, backup"
         (let [alice  (tempel/keychain {:only? true, :asymmetric-keypairs [algo :ml-dsa-65]})
               bob    (kps kp1)
               backup (kps kp2)
               dec    #(tempel/decrypt-signed-with-2-keypairs %1 (assoc %2 :require-pq? true))
               ba     (tempel/encrypt-signed-with-2-keypairs cnt {:from alice, :to (pub bob), :backup-key (pub backup), :require-pq? true})]
           [(is (= algo (:key-algo (tempel/public-data ba))))
            (is (ba= cnt (dec ba {:as-receiver bob, :from (pub alice)})))
            (is (ba= cnt (dec ba {:as-sender alice, :to (pub bob)})))
            (is (ba= cnt (dec ba {:backup-key backup, :from (pub alice), :to (pub bob)})))
            (is (throws? :ex-info "Failed to decrypt" (dec ba {:as-receiver (kps kp3), :from (pub alice)})) "Wrong receiver")]))

       (testing "Wraps need both components and bind receiver's X25519 key"
         (let [aalgo   :ml-kem-768-x25519-aes-kw-v1
               wrap    #(impl/encrypt-asymmetric aalgo algo %  (byte-array 32) :message)
               unwrap  #(impl/decrypt-asymmetric aalgo algo %2 %1 :message)
               kw-fail #(throws? javax.crypto.IllegalBlockSizeException (unwrap %1 %2)) ; AES-KW integrity, as for ML-KEM
               flip    #(doto (aclone ^bytes %1) (aset-byte %2 (unchecked-byte (bit-not (aget ^bytes %1 (int %2))))))
               x25519  #(bytes/ba-join (java.util.Arrays/copyOf ^bytes %1 (- (alength ^bytes %1) 32)) %2) ; Replace trailing X25519 public key
               x-other (java.util.Arrays/copyOfRange ^bytes (encd (.getPublic kp4)) 1184 1216)
               wrapped (wrap kp1)]
           [(is (ba= (byte-array 32) (unwrap wrapped kp1)))
            (is (kw-fail (flip wrapped 0)    kp1) "ML-KEM ciphertext")
            (is (kw-fail (flip wrapped 1100) kp1) "X25519 ciphertext")
            (is (kw-fail (flip wrapped 1150) kp1) "AES-KW")
            (is (kw-fail wrapped kp2) "Wrong key")
            (is (kw-fail (wrap (impl/as-key-pub algo nil (x25519 (encd (.getPublic  kp1)) x-other))) kp1) "Other X25519 public key")]))

       (let [^taoensso.tempel.impl.HybridKemPub pk (.getPublic kp1)
             x  ^java.security.PublicKey (.-x25519 pk)
             x* (reify java.security.PublicKey ; Same key from another provider
                  (getAlgorithm [_] "XDH") (getFormat [_] "X.509") (getEncoded [_] (.getEncoded x)))
             pk* (taoensso.tempel.impl.HybridKemPub. (.-ml-kem pk) x*)]
         (is (= [pk (hash pk)] [pk* (hash pk*)]) "Provider-independent equality and hash"))])))

(deftest _hybrid-kem-copy-strength ; Other copies of a message key: same or higher `:pq-level`, and hybrid for hybrid
  (when (every? jca? ["ML-KEM-768" "ML-KEM-1024" "ML-DSA-65"])
    (let [[hyb k768 k1024 sig] (map tempel/keypair-create [:ml-kem-768-x25519 :ml-kem-768 :ml-kem-1024 :ml-dsa-65])
          cnt  (as-ba "cnt")
          e1   (fn [k c] (tempel/encrypt-with-1-keypair cnt k {:backup-key c}))
          esig (fn [k c] (tempel/encrypt-signed-with-2-keypairs cnt {:from sig, :to k, :sender-read-key c}))
          ;; Envelopes with a well-formed copy that writers would refuse
          e1*   (fn [k c] (with-redefs [keys/get-backup-key-for-encryption (constantly (tempel/encrypt-with-1-keypair (impl/rand-ba 32) c {:scheme :auto}))] (e1 k nil)))
          esig* (fn [k c] (with-redefs [tempel/sender-copy-ckey-pub (constantly (first (keys/get-ckeys c :pub :asym-cipher [:asymmetric? :asym-cipher-algo] nil)))] (esig k nil)))]

      [(doseq [[k c] [[hyb hyb] [k768 hyb]]]
         (is (ba= cnt (tempel/decrypt-with-1-keypair (e1 k c) nil {:backup-key c})))
         (is (ba= cnt (tempel/decrypt-signed-with-2-keypairs (esig k c) {:as-sender sig, :sender-read-key c}))))

       (doseq [[k c] [[hyb k768] [hyb k1024] [k1024 hyb]]]
         [(is (throws? :ex-info "at least as strong"           (e1   k c)))
          (is (throws? :ex-info "Sender-readable output needs" (esig k c)))
          (is (throws? :ex-info "Embedded key copy" (tempel/decrypt-with-1-keypair (e1* k c) k {:require-pq? true})) "Reader")
          (is (throws? :ex-info "sender copy for post-quantum"     (tempel/decrypt-signed-with-2-keypairs (esig* k c) {:as-receiver k, :from sig})) "Reader")])

       (let [bkc (reduce tempel/keychain-add-asymmetric-keypair (tempel/keychain {:empty? true}) [hyb k1024])] ; Last has top priority
         (is (ba= cnt (tempel/decrypt-with-1-keypair (e1 hyb bkc) nil {:backup-key hyb})) "Highest-priority hybrid backup from mixed `KeyChain`"))])))

(deftest _ml-kem-missing-hmac
  (when (jca? "ML-KEM-768")
    (let [kp   (tempel/keypair-create :ml-kem-768)
          opts {:backup-key kp :backup-opts {:ignore-hmac? true}}
          strip (fn [^bytes ba] ; SHA-256 MAC field and final reserved byte
                  (bytes/ba-join (bytes/ba->sublen (- (alength ba) 34) ba)
                    (bytes/with-out [out] 2 (bytes/write-dynamic-ba out nil) (df/write-resv out))))
          msg  (strip (tempel/encrypt-with-1-keypair (as-ba "msg") kp))
          copy (strip (keys/get-backup-key-for-encryption (byte-array 32) opts))
          sym  (strip (tempel/encrypt-with-symmetric-key (as-ba "msg") (byte-array 32) opts))]
      (is (throws? :ex-info "Missing HMAC: always required for data with ML-KEM"
            (tempel/decrypt-with-1-keypair msg kp {:ignore-hmac? true})))
      (is (throws? :ex-info "Missing HMAC: always required for data with ML-KEM"
            (tempel/decrypt-with-symmetric-key sym nil (assoc opts :ignore-hmac? true))))
      (is (throws? :ex-info "Missing HMAC: always required for data with ML-KEM"
            (tempel/decrypt-with-symmetric-key sym (byte-array 32) {:require-pq? true, :ignore-hmac? true})) "Unused copy")
      (is (throws? :ex-info "Missing HMAC in embedded ML-KEM backup key copy"
            (keys/get-backup-key-for-decryption copy opts opts [nil]))))))

(deftest _ml-dsa
  (doseq [[algo other kid sid other-sid] [[:ml-dsa-65 :ml-dsa-87 16 9 10] [:ml-dsa-87 :ml-dsa-65 18 10 9]] ; Ids: key-algo, sig-algo (see df)
          :when (jca? (.toUpperCase (name algo)))]
    (let [[kp kp-ed]    (map tempel/keypair-create [algo :ed25519])
          [cnt aad akm] (map as-ba ["cnt" "aad" "akm"])
          ver  (fn [ba key & [opts]] (tempel/signed ba key (assoc opts :return :ba-content)))
          ba-s (tempel/sign cnt kp {:ba-aad aad, :ba-akm akm, :hash-algo :sha-256})
          ba-d (tempel/sign cnt kp {:embed-content? false})]
      [(testing "Roundtrip, AAD, AKM, detached"
         [(is (ba= cnt (ver ba-s kp {:ba-akm akm})))
          (is (nil? (ver ba-s kp)) "Missing AKM")
          (is (nil? (ver ba-s (tempel/keypair-create algo) {:ba-akm akm})) "Wrong key")
          (is (nil? (ver (relabel ba-s cnt (as-ba "cnx")) kp {:ba-akm akm})) "Tampered content")
          (is (nil? (ver (relabel ba-s aad (as-ba "aax")) kp {:ba-akm akm})) "Tampered AAD")
          (is (ba= cnt (ver ba-d kp {:ba-content cnt})))
          (is (nil? (ver ba-d kp))                   "Detached, missing content")
          (is (nil? (ver ba-d kp {:ba-content aad})) "Detached, other content")])
       (testing "No algorithm mixing" ; [kid -128] = key-algo, nil key-id; [4 sid] = sha-512, sig-algo
         [(is (throws? :ex-info "Unexpected signature algorithm" (ver (relabel ba-s [4 sid] [3 sid]) kp {:ba-akm akm})) "Hash (writer always uses SHA-512)")
          (is (throws? :ex-info "Unexpected signature algorithm" (ver (relabel ba-s [4 sid] [4 8]) kp {:ba-akm akm})) "Sig algo")
          (is (throws? :ex-info "Unexpected signature algorithm" (ver (relabel ba-s [4 sid] [4 other-sid]) kp {:ba-akm akm})) "Other ML-DSA set")
          (is (throws? :ex-info "Unexpected signature algorithm" (ver (relabel ba-s [kid -128] [14 -128]) kp-ed {:ba-akm akm})) "Classical key algo")
          (is (throws? :ex-info "Unexpected signature algorithm" (tempel/sign cnt kp    {:sig-algo :ed25519})))
          (is (throws? :ex-info "Unexpected signature algorithm" (tempel/sign cnt kp    {:sig-algo other})))
          (is (throws? :ex-info "Unexpected signature algorithm" (tempel/sign cnt kp-ed {:sig-algo algo})))
          (is (throws? (ver (tempel/sign cnt kp-ed) kp)) "PQ-only verification")])])))

(deftest _hybrid-sig
  (when (jca? "ML-DSA-65")
    (let [algo :ml-dsa-65-ed25519
          [kp d65 ed] (map tempel/keypair-create [algo :ml-dsa-65 :ed25519])
          cnt  (as-ba "cnt")
          ver  (fn [ba key & [opts]] (tempel/signed ba key (assoc opts :return :ba-content)))
          ba-s (tempel/sign cnt kp {:require-pq? true})
          kc   (tempel/keychain {:only? true, :asymmetric-keypairs [:ml-kem-768-x25519 algo]})
          pub  (tempel/keychain-thaw-public (tempel/keychain-freeze-public kc))]

      [(testing "Roundtrip, both halves required" ; ML-DSA-65 (3309 bytes) || Ed25519 (64 bytes)
         (let [n    (alength ^bytes ba-s) ; Signature, then reserved byte
               flip #(doto (aclone ^bytes ba-s) (aset-byte % (unchecked-byte (bit-not (aget ^bytes ba-s (int %))))))
               sig  (impl/signature-create algo algo kp cnt)
               ok?  #(impl/signature-verify algo algo kp cnt %)]
           [(is (ba= cnt (ver ba-s kp {:require-pq? true})))
            (is (nil? (ver ba-s (tempel/keypair-create algo))) "Wrong key")
            (is (nil? (ver (flip (- n 1 3373)) kp)) "ML-DSA-65 half")
            (is (nil? (ver (flip (- n 2))      kp)) "Ed25519 half")
            (is (ok? sig))
            (is (not (ok? (java.util.Arrays/copyOf      ^bytes sig 3309))))
            (is (not (ok? (java.util.Arrays/copyOfRange ^bytes sig 3309 3373))))]))

       (testing "No mixing with pure ML-DSA-65 or Ed25519" ; [kid -128] = key-algo, nil key-id; [4 sid] = sha-512, sig-algo
         [(is (throws? :ex-info "Unexpected signature algorithm" (ver (relabel ba-s [4 11] [4 9]) kp)))
          (is (throws? :ex-info "Unexpected signature algorithm" (ver (relabel ba-s [4 11] [4 8]) kp)))
          (is (nil? (ver (-> (tempel/sign cnt d65) (relabel [16 -128] [20 -128]) (relabel [4 9] [4 11])) kp)) "Pure ML-DSA-65 signature")
          (is (every? (fn [[ba k]] (throws? (ver ba k))) [[(tempel/sign cnt d65) kp] [(tempel/sign cnt ed) kp] [ba-s d65] [ba-s ed]]))
          (is (every? (fn [[k a]] (throws? :ex-info "Unexpected signature algorithm" (tempel/sign cnt k {:sig-algo a})))
                [[kp :ml-dsa-65] [kp :ed25519] [d65 algo] [ed algo]]))])

       (testing "`KeyChain` and signed encryption"
         (let [ba-key (byte-array (range 32))
               ba-enc (tempel/encrypt-signed-with-2-keypairs cnt {:from kc, :to pub, :require-pq? true})]
           [(let [kc* (tempel/keychain-decrypt (tempel/keychain-encrypt kc {:key-sym ba-key}) {:key-sym ba-key})]
              (is (= [kc (hash kc)] [kc* (hash kc*)]) "Private freeze/thaw"))
            (is (enc/submap? @kc @pub) "Public freeze/thaw")
            (is (= algo (:key-algo (tempel/public-data (tempel/sign cnt kc)))))
            (is (ba= cnt (ver (tempel/sign cnt kc) pub {:require-pq? true})))
            (is (ba= cnt (tempel/decrypt-signed-with-2-keypairs ba-enc {:as-receiver kc, :from pub, :require-pq? true})))
            (is (ba= cnt (tempel/decrypt-signed-with-2-keypairs ba-enc {:as-sender kc, :require-pq? true})))
            (is (throws? :ex-info "Failed to verify"
                  (tempel/decrypt-signed-with-2-keypairs ba-enc {:as-receiver kc, :from (tempel/keypair-create algo)})) "Other sender")]))])))

(deftest _signed-with-2-keypairs
  (when (and (jca? "ML-KEM-768") (jca? "ML-DSA-65"))
    (let [kc   #(tempel/keychain {:only? true, :asymmetric-keypairs %&})
          pub  #(tempel/keychain-thaw-public (tempel/keychain-freeze-public %))
          enc  (fn [from to & [opts]] (tempel/encrypt-signed-with-2-keypairs (as-ba "cnt") (assoc opts :from from, :to to, :ba-aad (as-ba "aad"))))
          dec  (fn [ba opts] (tempel/decrypt-signed-with-2-keypairs ba (assoc opts :return :_test)))
          ok   {:cnt "cnt" :aad "aad"}
          algo #(:key-algo (tempel/public-data %))

          [alice bob carol] (repeatedly 3 #(kc :ml-kem-768 :ml-dsa-65 :rsa-1024)) ; Mixed, classical top priority
          as-bob   (fn [ba bob & [opts]] (dec ba (merge {:as-receiver bob, :from (pub alice)} opts)))
          ba-pq    (enc alice (pub bob) {:require-pq? true})
          ba-cl    (enc alice (pub bob))
          bob-pq   (kc :ml-kem-768)
          ba-mixed (enc alice (pub bob-pq)) ; ML-KEM receiver, RSA sender
          backup   (kc :ml-kem-768)]

      [(is (= [:ml-kem-768 :rsa-1024 :ml-kem-768] (mapv algo [ba-pq ba-cl ba-mixed])) "Default follows priority")
       (is (= ok (as-bob ba-pq bob {:require-pq? true})))
       (is (= ok (as-bob ba-cl bob)))
       (is (= ok (as-bob ba-mixed bob-pq)))
       (is (= ok (dec ba-pq    {:as-sender alice, :to (pub bob), :require-pq? true})) "Sender's copy")
       (is (= ok (dec ba-mixed {:as-sender alice})) "Sender's copy uses highest-priority ML-KEM key")
       (is (throws? :ex-info "Encryption isn't post-quantum" (as-bob ba-cl    bob    {:require-pq? true})) "Classical receiver")
       (is (throws? :ex-info "Signature isn't post-quantum"  (as-bob ba-mixed bob-pq {:require-pq? true})) "Classical sender")
       (is (throws? :ex-info "Failed to verify"  (as-bob ba-pq bob {:from (pub carol)})) "Wrong sender")
       (is (throws? :ex-info "Failed to decrypt" (as-bob ba-pq carol)) "Wrong receiver")
       (is (throws? :ex-info "No post-quantum encryption key" (enc alice (pub (kc :rsa-1024)) {:require-pq? true})) "No PQ receiver key")
       (is (throws? :ex-info "No post-quantum signing key"    (enc (kc :rsa-1024) (pub bob) {:require-pq? true})) "No PQ sender key")
       (let [entry (-> (pub (kc :rsa-1024)) deref first val)]
         [(is (throws? :ex-info "No post-quantum encryption key" (enc alice (:key-pub entry) {:require-pq? true})) "Classical `ChainKey`")
          (is (throws? :ex-info "No post-quantum encryption key" (enc alice entry           {:require-pq? true})) "Classical `KeyChain` entry")])
       (let [bob2 (tempel/keychain-add-asymmetric-keypair bob :ml-kem-768)] ; Rotated, old entry kept
         [(is (= ok (as-bob ba-pq                          bob2 {:require-pq? true})) "Old data after rotation")
          (is (= ok (as-bob (enc alice (pub bob2) {:require-pq? true}) bob2 {:require-pq? true})) "New data after rotation")
          (is (= ok (dec ba-pq {:as-sender alice, :to (pub bob2)})) "Rotated receiver, as sender")])

       (testing "Sender's copy is never weaker than receiver's ML-KEM key"
         (let [[k768 r768 d65 x] (map tempel/keypair-create [:ml-kem-768 :ml-kem-768 :ml-dsa-65 :x25519])
               x-ckey (first (keys/get-ckeys x :pub :asym-cipher [:asymmetric? :asym-cipher-algo] nil))
               pk     #(.getPublic ^java.security.KeyPair %)]
           [(is (= ok (dec (enc d65 (pk k768) {:sender-read-key (pk r768)}) {:as-sender d65, :sender-read-key r768})) "Separate PQ keys")
            (is (= ok (dec (enc d65 (pk x)    {:sender-read-key (pk r768)}) {:as-sender d65, :sender-read-key r768})) "Classical receiver")
            (is (throws? :ex-info "Sender-readable output needs" (enc d65 (pk k768))) "No encryption key")
            (is (throws? :ex-info "Sender-readable output needs" (enc d65 (pk k768) {:sender-read-key (pk x)})) "Classical key")
            (is (= ok (as-bob (enc d65 (pk k768) {:sender-readable? false}) k768 {:from d65})))
            (let [ba (with-redefs [tempel/sender-copy-ckey-pub (constantly x-ckey)] (enc d65 (pk k768)))]
              [(is (throws? :ex-info "sender copy for post-quantum" (as-bob ba k768 {:from d65})) "Reader, without `:require-pq?`")
               (is (throws? :ex-info "sender copy for post-quantum" (dec ba {:as-sender d65, :sender-read-key x})))])
            (when (jca? "ML-KEM-1024")
              (is (throws? :ex-info "Sender-readable output needs" (enc alice (pk (tempel/keypair-create :ml-kem-1024)))) "Weaker ML-KEM key"))]))

       (testing "Recovery copy policy, checked on all reads with `:require-pq?`"
         (let [with-copy ; Envelope with given recovery copy
               (fn [ba-copy] (with-redefs [keys/get-backup-key-for-encryption (constantly ba-copy)]
                               (enc alice (pub bob) {:require-pq? true})))
               ba-cl   (with-copy (tempel/encrypt-with-1-keypair (impl/rand-ba 32) (kc :rsa-1024) {:scheme :auto}))]
           [(is (throws? :ex-info "Embedded key copy" (as-bob ba-cl bob {:require-pq? true})) "Classical copy")
            (is (= ok (as-bob ba-cl bob)) "Unused copy, without `:require-pq?`")]))

       (testing "Backup key"
         (let [ba (enc alice (pub bob) {:require-pq? true, :backup-key (pub backup), :backup-opts {:ba-aad (as-ba "recovery")}})]
           [(is (= ok (as-bob ba bob {:require-pq? true})))
            (is (= ok (dec ba {:require-pq? true, :backup-key backup, :from (pub alice), :to (pub bob)})))
            (is (throws? :ex-info "Failed to verify" (dec ba {:backup-key backup, :from (pub carol), :to (pub bob)})))
            (is (throws? :ex-info "No post-quantum encryption key" (enc alice (pub bob) {:require-pq? true, :backup-key (kc :rsa-1024)})))
            (let [mixed (kc :ml-kem-768 :rsa-1024) ; Classical top priority
                  ba    (enc alice (pub bob) {:require-pq? true, :backup-key (pub mixed)})]
              (is (= ok (dec ba {:require-pq? true, :backup-key mixed, :from (pub alice), :to (pub bob)})) "Mixed backup keychain"))]))

       (when (and (jca? "ML-KEM-1024") (jca? "ML-DSA-87"))
         (testing "`:require-pq?` sender's copy is at least as strong as receiver's key, never classical"
           (let [[k768 k1024 d65 d87 rsa] (map tempel/keypair-create [:ml-kem-768 :ml-kem-1024 :ml-dsa-65 :ml-dsa-87 :rsa-1024])
                 kps #(reduce tempel/keychain-add-asymmetric-keypair (tempel/keychain {:empty? true}) %&) ; Last has top priority
                 ba  (enc (kps k1024 k768 d87 d65 rsa) (pub (kps k768 k1024 rsa)) {:require-pq? true})]
             [(is (= ok (as-bob ba k1024 {:from d65, :require-pq? true})))
              (is (= ok (dec ba {:as-sender d65, :sender-read-key k1024})) "Sender's copy isn't the top-priority k768")
              (is (throws? (as-bob ba k1024 {:from d87})) "Other sender key")])))])))

(deftest _require-pq
  (let [rsa  (tempel/keypair-create :rsa-1024)
        cnt  (as-ba "cnt")
        pq   {:require-pq? true}
        algo #(:key-algo (tempel/public-data %))
        kps  #(reduce tempel/keychain-add-asymmetric-keypair (tempel/keychain {:empty? true}) %&) ; Last has top priority
        e1   (fn [k opts]    (tempel/encrypt-with-1-keypair cnt k opts))
        d1   (fn [ba k opts] (tempel/decrypt-with-1-keypair ba k opts))
        sig  (fn [k opts]    (tempel/sign cnt k opts))
        ver  (fn [ba k opts] (tempel/signed ba k (assoc opts :return :ba-content)))]

    [(testing "Classical keys, including on JVMs without a PQ provider"
       [(doseq [k [rsa (kps rsa)]]
          (is (throws? :ex-info (e1 k pq)))
          (is (throws? :ex-info (sig k pq))))
        (is (throws? :ex-info "Encryption isn't post-quantum" (d1 (e1 rsa nil) rsa pq)))
        (is (throws? :ex-info "Encryption isn't post-quantum" (d1 (e1 rsa {:scheme :auto, :embed-hmac? false}) rsa pq)) "Simple scheme")
        (is (throws? :ex-info "Signature isn't post-quantum"  (ver (sig rsa nil) rsa pq)))
        (let [no-pq {:require-pq? false}
              kc    (tempel/keychain {:only? true, :symmetric-keys [:random]})
              ba-pw (tempel/encrypt-with-password cnt "pwd" {:backup-key rsa, :pbkdf-nwf :ref-10-msecs})]
          (binding [tempel/*config* (assoc tempel/*config* :require-pq? true)]
            [(is (throws? :ex-info "Signature isn't post-quantum" (ver (sig rsa no-pq) rsa nil)) "Config")
             (is (ba= cnt (ver (sig rsa no-pq) rsa no-pq)) "Call option overrides config")
             (is (throws? :ex-info "No post-quantum encryption key" (tempel/encrypt-with-password cnt "pwd" {:backup-key rsa})) "Password, backup")
             (is (throws? :ex-info "No post-quantum encryption key" (tempel/encrypt-with-symmetric-key cnt kc {:backup-key rsa})) "Symmetric key, backup")
             (is (throws? :ex-info "Failed to prepare" (e1 "not a key" nil)) "Other errors kept")
             (let [ba (tempel/encrypt-with-password cnt "pwd" {:embed-hmac? false, :pbkdf-nwf :ref-10-msecs})]
               (is (and (not (:has-hmac? (tempel/public-data ba))) (ba= cnt (tempel/decrypt-with-password ba "pwd"))) "No HMAC needed"))
             (is (throws? :ex-info "Embedded key copy" (tempel/decrypt-with-password ba-pw "pwd")) "Unused backup copy")
             (is (throws? :ex-info "Embedded key copy" (tempel/decrypt-with-password ba-pw nil {:backup-key rsa, :backup-opts no-pq})) "Nested opts can't disable")
             (is (ba= cnt (tempel/decrypt-with-password ba-pw "pwd" no-pq)))
             (is (throws? :ex-info "No post-quantum encryption key" (tempel/keychain-encrypt kc {:key-pub rsa})))
             (is (throws? :ex-info "Embedded key copy" (tempel/keychain-decrypt (tempel/keychain-encrypt kc (assoc no-pq :key-pub rsa)) {:key-prv rsa})))]))])

     (when (every? jca? ["ML-KEM-768" "ML-KEM-1024" "ML-DSA-65" "ML-DSA-87"])
       (let [[k768 k1024 d65 d87] (map tempel/keypair-create [:ml-kem-768 :ml-kem-1024 :ml-dsa-65 :ml-dsa-87])
             mixed (kps k768 k1024 d65 d87 rsa)]
         [(is (= [:rsa-1024 :rsa-1024] (mapv algo [(e1 mixed nil) (sig mixed nil)])) "Default follows priority")
          (doseq [[kc kem dsa] [[mixed :ml-kem-1024 :ml-dsa-87] [(kps k1024 k768 d87 d65 rsa) :ml-kem-768 :ml-dsa-65]]]
            (let [ba-enc (e1 kc pq), ba-sig (sig kc pq)]
              [(is (= [kem dsa] (mapv algo [ba-enc ba-sig])) "Highest-priority eligible keys")
               (is (ba= cnt (d1 ba-enc kc pq)))
               (is (ba= cnt (ver ba-sig kc pq)))
               (is (throws? :ex-info "Signature isn't post-quantum" (ver (sig kc nil) kc pq)) "Mixed verifier")
               (is (= kc (tempel/keychain-decrypt (tempel/keychain-encrypt kc (assoc pq :key-pub kc)) (assoc pq :key-prv kc))) "Encrypted `KeyChain`")]))
          (is (ba= cnt (d1 (e1 k768 (assoc pq :backup-key mixed)) nil (assoc pq :backup-key mixed))))
          (doseq [[opts k] [[(assoc pq :backup-key mixed) mixed]
                            [{:backup-key mixed, :backup-opts pq} mixed]]] ; Nested `:require-pq?` only
            (is (ba= cnt (tempel/decrypt-with-password (tempel/encrypt-with-password cnt "pwd" (assoc opts :pbkdf-nwf :ref-10-msecs)) nil (assoc pq :backup-key k)))))
          (is (throws? :ex-info "Encryption isn't post-quantum" (d1 (e1 rsa {:backup-key k768}) nil (assoc pq :backup-key k768))))
          (let [wrap impl/encrypt-asymmetric
                ba   (with-redefs [impl/encrypt-asymmetric (fn [alg k pub cnt role]
                                                             (if (= role :message) (byte-array 32) (wrap alg k pub cnt role)))]
                       (e1 k768 {:backup-key mixed}))]
            (is (throws? :ex-info "ML-KEM wrapper length" (d1 ba nil (assoc pq :backup-key mixed))) "Malformed primary"))
          (is (nil? (ver (sig d65 pq) (tempel/keypair-create :ml-dsa-65) pq)) "Bad signature")
          (is (throws? :ex-info "encoded key bytes without their key algorithm" (e1 (.getEncoded (.getPublic ^java.security.KeyPair k1024)) pq)) "Bare key bytes")]))]))

(deftest _ml-kem-backup-strength
  (when (every? jca? ["ML-KEM-768" "ML-KEM-1024" "ML-DSA-65"])
    (let [[k768 k1024 b768 b1024 sig rsa] (map tempel/keypair-create [:ml-kem-768 :ml-kem-1024 :ml-kem-768 :ml-kem-1024 :ml-dsa-65 :rsa-1024])
          cnt  (as-ba "cnt")
          kc   (tempel/keychain {:only? true, :symmetric-keys [:random]})
          weak "at least as strong"
          e1   (fn [k b] (tempel/encrypt-with-1-keypair cnt k {:backup-key b}))
          d1   (fn [ba b] (tempel/decrypt-with-1-keypair ba nil {:backup-key b}))
          esig (fn [k opts] (tempel/encrypt-signed-with-2-keypairs cnt (merge {:from sig, :to k, :sender-readable? false} opts)))
          dsig (fn [ba k b] (tempel/decrypt-signed-with-2-keypairs ba {:backup-key b, :from sig, :to k}))]

      [(testing "Writers"
         [(is (ba= cnt (d1 (e1 k768  b1024) b1024)) "768 primary, 1024 backup")
          (is (ba= cnt (d1 (e1 k1024 b1024) b1024)) "1024 primary, 1024 backup")
          (is (throws? :ex-info weak (e1 k1024 b768)))
          (is (throws? :ex-info weak (tempel/keychain-encrypt kc {:key-pub k1024, :backup-key b768})))
          (is (throws? :ex-info weak (esig k1024 {:backup-key b768})))
          (let [bkc (reduce tempel/keychain-add-asymmetric-keypair (tempel/keychain {:empty? true}) [b1024 b768 rsa])] ; Last has top priority
            (testing "Highest-priority sufficient backup from mixed `KeyChain`"
              [(doseq [[k b] [[k1024 b1024] [k768 b768]]]
                 (is (ba= cnt (d1 (e1 k bkc) b)) "Unsigned")
                 (is (= kc (tempel/keychain-decrypt (tempel/keychain-encrypt kc {:key-pub k, :backup-key bkc}) {:backup-key b})) "KeyChain")
                 (is (ba= cnt (dsig (esig k {:backup-key bkc}) k b)) "Signed"))
               (is (ba= cnt (d1 (e1 rsa bkc) rsa)) "Classical primary uses top priority")]))])

       (testing "With `:require-pq?`, readers reject weaker copies, even when unused"
         (let [copy  (tempel/encrypt-with-1-keypair (impl/rand-ba 32) b768 {:scheme :auto}) ; Well-formed ML-KEM-768 copy
               write (fn [f k] (with-redefs [keys/get-backup-key-for-encryption (fn [_ o & _] (when (:backup-key o) copy))] (f k)))
               pq    {:require-pq? true}
               b     {:backup-key b768}]
           (doseq [[f-enc f-dec] [[#(tempel/encrypt-with-1-keypair cnt % b) #(tempel/decrypt-with-1-keypair %1 %2 %3)]
                                  [#(tempel/keychain-encrypt kc (assoc b :key-pub %)) #(tempel/keychain-decrypt %1 (assoc %3 :key-prv %2))]
                                  [#(esig % b) #(tempel/decrypt-signed-with-2-keypairs %1 (assoc %3 :as-receiver %2, :from sig))]]]
             (is (some? (f-dec (write f-enc k768)  k768  pq)) "Control")
             (is (some? (f-dec (write f-enc k1024) k1024 {})) "Without `:require-pq?`")
             (is (throws? :ex-info "Embedded key copy" (f-dec (write f-enc k1024) k1024 pq))))))])))

;;;; Default `KeyChain`s (v1.3+)

(def ^:private classical {:asymmetric-keypairs [:rsa-3072 :dh-3072]}) ; Default before v1.3

(deftest _default-keychain
  (let [cnt  (as-ba "cnt")
        algo #(:key-algo (tempel/public-data %))]
    (is (= #{:symmetric :rsa-3072 :dh-3072}
          (set (map :key-algo (vals @(tempel/keychain classical))))) "Classical recipe")
    (if-not (and (jca? "ML-KEM-768") (jca? "ML-DSA-65"))
      (is (throws? :ex-info "seed-format private keys. Upgrade the JDK" (tempel/keychain)) "Names remedies")
      (let [kc  (tempel/keychain)
            pub (tempel/keychain-thaw-public (tempel/keychain-freeze-public kc))
            ba  (tempel/encrypt-signed-with-2-keypairs cnt {:from kc, :to pub})]
        [(is (= [:ml-kem-768-x25519 :ml-dsa-65-ed25519 :dh-3072]
              (mapv algo [(tempel/encrypt-with-1-keypair cnt pub) (tempel/sign cnt kc)
                          (tempel/encrypt-with-2-keypairs cnt pub kc)])))
         (is (ba= cnt (tempel/decrypt-signed-with-2-keypairs ba {:as-receiver kc, :from pub, :require-pq? true})))
         (is (ba= cnt (tempel/decrypt-signed-with-2-keypairs ba {:as-sender kc, :require-pq? true})))]))))

(deftest _keychain-add-missing-recommended-keys
  (when (every? jca? ["ML-KEM-768" "ML-DSA-65" "ML-KEM-1024" "ML-DSA-87"])
    (let [add    tempel/keychain-add-missing-recommended-keys
          cnt    (as-ba "cnt")
          writes #(mapv (comp :key-algo tempel/public-data)
                    [(tempel/encrypt-with-1-keypair cnt %) (tempel/sign cnt %)])
          strong (tempel/keychain {:asymmetric-keypairs [:ml-kem-1024 :ml-dsa-87]})
          mixed  (add strong {:asymmetric-keypairs [:rsa-3072 :dh-3072 :ml-kem-768-x25519 :ml-dsa-65]})
          staged (tempel/keychain {:asymmetric-keypairs [:ml-kem-768 :rsa-3072 :dh-3072]})
          both   (tempel/keychain {:asymmetric-keypairs [:ml-kem-1024 :ml-kem-768]})]
      [(is (= [:ml-kem-1024 :ml-dsa-87] (writes mixed)) "New compatibility keys do not displace PQ")
       (is (identical? mixed (add mixed)))
       (is (= [:rsa-3072 :ml-dsa-65-ed25519] (writes (add staged))) "Existing staged keys retain priority")
       (is (identical? both (add both {:asymmetric-keypairs [:ml-kem-768 :ml-kem-1024]})))])))
