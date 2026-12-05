(ns taoensso.tempel-tests
  (:require
   [clojure.test          :as test  :refer [deftest testing is]]
   [taoensso.truss        :as truss :refer [have have? throws?]]
   [taoensso.encore       :as enc]
   [taoensso.encore.bytes :as bytes :refer [as-ba ba=]]
   [taoensso.tempel.df    :as df]
   [taoensso.tempel.impl  :as impl]
   [taoensso.tempel.pbkdf :as pbkdf]
   [taoensso.tempel.keys  :as keys]
   [taoensso.tempel       :as tempel])

  (:import [javax.crypto AEADBadTagException]))

(comment
  (remove-ns      'taoensso.tempel-tests)
  (test/run-tests 'taoensso.tempel-tests))

;;;; Utils

(defn keychain->pub-keys [kc] (into #{} (comp (map :key-pub)                        (filter some?)) (vals (enc/force-ref kc))))
(defn keychain->prv-keys [kc] (into #{} (comp (map #(or (:key-sym %) (:key-prv %))) (filter some?)) (vals (enc/force-ref kc))))

(comment (keychain->pub-keys (keys/keychain)))

(def classical
  "`keychain` opts for classical keys (default before v1.3). Tests in this
  ns need only classical JVM support, see `tempel-pq-tests` for defaults."
  {:asymmetric-keypairs [:rsa-3072 :dh-3072]})

;;;; Implementation

(deftest _headers
  [(is (=   (bytes/with-in [in] (bytes/with-out [out] 4 (df/write-head out) (.write out 1)) (df/read-head! in) (.readByte in)) 1))
   (is (->> (bytes/with-in [in] (bytes/with-out [out] 4 (.write out 1))  (df/read-head! in))
         (throws? :ex-info {:read {:expected [84 80 76]}})))])

(deftest _randomness
  (let [k1 (impl/with-srng-insecure-deterministic!!! 10 (:key-prv (impl/keypair-create* :rsa-2048)))
        k2 (impl/with-srng-insecure-deterministic!!! 10 (:key-prv (impl/keypair-create* :rsa-2048)))
        k3 (impl/with-srng-insecure-deterministic!!! 11 (:key-prv (impl/keypair-create* :rsa-2048)))]
    [(is    (= k1 k2))
     (is (not= k1 k3))
     (let [kpc (impl/keypair-creator)
           n_  (atom 0)]
       (impl/with-srng (fn [] (swap! n_ inc) (enc/secure-rng)) (kpc :x25519))
       (Thread/sleep 50) ; Allow time for any async buffering
       (is (= @n_ 1) "Custom srng is used, but never for shared keypair buffer"))]))

(deftest _hash-ba
  [(let [h (partial impl/hash-ba-concat :sha-256)
         ba-ref (h (as-ba 0))]
     (is (enc/revery? #(ba= ba-ref %) [(h) (h nil) (h nil nil) (h nil nil (as-ba 0))]) "Hashing of empty/nil byte[]s"))

   (is (= (vec (impl/hash-ba-concat  :md5 (as-ba "hello"))) [93 65 64 42 -68 75 42 118 -71 113 -99 -111 16 23 -59 -110]))
   (is (= (vec (impl/hash-ba-cascade :md5 (as-ba "hello"))) [98 16 -110 6 -120 13 56 -92 1 10 -104 -31 18 67 -110 74]))

   (is (= (vec (impl/hash-ba-concat  :sha-256 nil)) (vec (impl/hash-ba-concat  :sha-256 (byte-array 0)))))
   (is (= (vec (impl/hash-ba-cascade :sha-256 nil)) (vec (impl/hash-ba-cascade :sha-256 (byte-array 0)))))])

(deftest _hmac
  [(is (= (vec (impl/hmac :md5   (as-ba "secret") (as-ba "cnt"))) [23 67 122 6 109 -56 120 93 -90 43 -73 -68 5 -20 54 -62]))
   (is (= (vec (impl/hmac :sha-1 (as-ba "secret") (as-ba "cnt"))) [-40 11 -111 61 59 63 -44 72 -58 -47 49 16 103 -41 44 -95 -36 -84 -111 -86]))
   (is (=
         (vec (impl/hmac :sha-256 (as-ba "secret")     (as-ba "c1")     (as-ba "c2")))
         (vec (impl/hmac :sha-256 (as-ba "secret") nil (as-ba "c1") nil (as-ba "c2")))))

   (is (throws? (impl/hmac :sha-256 (byte-array 0)   (as-ba "c1"))))
   (is (throws? (impl/hmac :sha-256 (as-ba "secret") (byte-array 0))))
   (is (throws? (impl/hmac :sha-256 (as-ba "secret") (byte-array 0) (byte-array 0))))
   (is (enc/bytes?  (impl/hmac :sha-256 (as-ba "secret") (byte-array 0) (as-ba "c1"))))])

(deftest _pbkdf-pbkdf2
  (is (= (vec (#'pbkdf/pbkdf-pbkdf2 :hmac-sha-256 16 (as-ba "salt") (.toCharArray "pwd") 8000))
         [-29 115 -115 -87 92 119 -80 -118 76 -122 127 70 8 67 -43 114])))

(deftest _pbkdf-nwf-parse
  (doseq [algo [:scrypt-r8p1-v1 :pbkdf2-hmac-sha-256-v1 :sha-512-v1-deprecated]]
    (is (< (pbkdf/pbkdf-nwf-parse algo :ref-2000-msecs)
           (pbkdf/pbkdf-nwf-parse algo :ref-5000-msecs)
           (pbkdf/pbkdf-nwf-parse algo :ref-max))))
  [(is (=  (pbkdf/pbkdf-nwf-parse :scrypt-r8p1-v1 :ref-100-msecs) 14))
   (is (>= (* 1024 (pbkdf/pbkdf-nwf-parse :pbkdf2-hmac-sha-256-v1 (:pbkdf-nwf tempel/default-config))) 600000) "Default meets OWASP's PBKDF2 minimum")
   (is (=  (pbkdf/pbkdf-nwf-parse :scrypt-r8p1-v1 12)             12))
   (is (-> (pbkdf/pbkdf-nwf-parse :scrypt-r8p1-v1 (inc bytes/range-ushort)) throws?))
   (is (throws? :ex-info "work factor >= 1" (pbkdf/pbkdf :sha-512-v1-deprecated 32 (as-ba "salt") "pwd" 0))
     "Zero rounds would ignore password")])

(defn- mbytes ^long [n] (long (Math/floor (* (double n) 1024 1024))))

(let [pass? (fn [result] (if (coll? result) (every? boolean result) (boolean result)))]
  (defn- with-rand-data
    "Calls (f <rand-ba-content> <rand-?ba-aad>)."
    [max-len n-runs f]
    (and
      (pass? (f (byte-array 0)         nil))
      (pass? (f (impl/rand-ba max-len) (byte-array 0)))
      (pass? (f (byte-array 0)         (byte-array 0)))
      (reduce
        (fn [acc _]
          (let [ba-cnt                         (impl/rand-ba (impl/rand-long max-len))
                ?ba-aad (when (impl/rand-bool) (impl/rand-ba (impl/rand-long max-len)))]
            (if (pass? (f ba-cnt ?ba-aad))
              acc
              (reduced false))))
        true
        (range n-runs)))))

(comment (with-rand-data 32 64 (fn [ba-cnt ?ba-aad] [(is true) (is false) (is true)])))

(deftest _symmetric-cipher-kits
  (every? boolean
    (flatten
      (let [ba-key (as-ba 32 "pwd")
            ba-cnt (as-ba    "cnt")]

        (for [sym-cipher-algo
              [:aes-gcm-128-v1
               :aes-gcm-256-v1
               :aes-cbc-128-v1-deprecated
               :aes-cbc-256-v1-deprecated
               :chacha20-poly1305-v1]]

          (let [sck (impl/as-symmetric-cipher-kit sym-cipher-algo)
                can-aad? (impl/sck-can-aad? sck)]

            [(testing "Basic operation + ?AAD"
               [(let [ba-aad  (when can-aad? (impl/rand-ba 128))
                      ba-iv   (impl/rand-ba  (impl/sck-iv-len sck))
                      ba-ecnt (impl/sck-encrypt sck ba-iv ba-key ba-cnt ba-aad)]

                  [(is (->> (impl/sck-decrypt sck ba-iv ba-key            ba-ecnt ba-aad) enc/utf8-ba->str (= "cnt")))
                   (let [dec #(impl/sck-decrypt sck ba-iv (as-ba 32 "!pwd") ba-ecnt ba-aad)]
                     (if can-aad?
                       (is (throws? AEADBadTagException (dec)) "Bad key")
                       (is (not (ba= ba-cnt (truss/catching (dec)))) "Bad key")))]) ; CBC may yield garbage

                (if-not can-aad?
                  :skip-aad-tests
                  (let [ba-cnt  (as-ba "cnt")
                        ba-iv   (impl/rand-ba (impl/sck-iv-len sck))
                        ba-ecnt (impl/sck-encrypt sck ba-iv ba-key ba-cnt nil)]

                    [(is (->> (impl/sck-decrypt sck ba-iv ba-key ba-ecnt nil) enc/utf8-ba->str (= "cnt")) "No AAD")
                     (is (->> (impl/sck-decrypt sck ba-iv ba-key ba-ecnt (impl/rand-ba 128))
                              (throws? AEADBadTagException)) "Bad AAD")
                     (let [ba-bad (aclone ^bytes ba-ecnt)]
                       (aset-byte ba-bad 0 (unchecked-byte (bit-xor 1 (aget ba-bad 0))))
                       (is (throws? AEADBadTagException (impl/sck-decrypt sck ba-iv ba-key ba-bad nil))
                         "Tampered ciphertext"))]))

                (with-rand-data (mbytes 4) 256
                  (fn [ba-cnt ?ba-aad]
                    (let [?ba-aad (when can-aad? ?ba-aad)
                          ba-iv   (impl/rand-ba (impl/sck-iv-len sck))
                          ba-ecnt (impl/sck-encrypt sck ba-iv ba-key ba-cnt  ?ba-aad)
                          ba-dcnt (impl/sck-decrypt sck ba-iv ba-key ba-ecnt ?ba-aad)]
                      (is (bytes/ba= ba-cnt ba-dcnt)))))])

             (testing "Bad ba lengths"
               [(is
                  (->>
                    (impl/sck-encrypt sck (impl/rand-ba 4) (impl/rand-ba 128) (as-ba "cnt") nil)
                    (throws? :ex-info {:length {:target (impl/sck-iv-len sck), :actual 4}}))
                  "ba-iv too short")

                (is
                  (->>
                    (impl/sck-encrypt sck (impl/rand-ba 128) (impl/rand-ba 4) (as-ba "cnt") nil)
                    (throws? :ex-info {:length {:target (impl/sck-key-len sck), :actual 4}}))
                  "ba-key too short")])]))))))

(deftest _keypairs
  [(testing "Keypair equality"
     [(is (true?  (impl/key-algo= :rsa          :rsa-1024)))
      (is (true?  (impl/key-algo= :rsa-1024     :rsa-1024)))
      (is (false? (impl/key-algo= :rsa-2048     :rsa-1024)))

      (is (true?  (impl/key-algo= :dh           :dh-1024)))
      (is (true?  (impl/key-algo= :dh-1024      :dh-1024)))
      (is (false? (impl/key-algo= :dh-2048      :dh-1024)))

      (is (true?  (impl/key-algo= :ec           :ec-secp256r1)))
      (is (true?  (impl/key-algo= :ec-secp256r1 :ec-secp256r1)))
      (is (false? (impl/key-algo= :ec-secp384r1 :ec-secp256r1)))

      (is (false? (impl/key-algo= :rsa-1024     :dh-1024)))
      (is (false? (impl/key-algo= :rsa          :dh-1024)))
      (is (false? (impl/key-algo= :rsa          :ec)))])

   (testing "Keypair creation and verification"
     (let [{:keys [keypair, ba-pub key-pub, ba-prv key-prv]} (impl/keypair-create* :rsa-1024)]
       [(is (=   (impl/as-key-pub :rsa-1024 nil ba-pub)  key-pub))
        (is (=   (impl/as-key-prv :rsa-1024 nil ba-prv)  key-prv))
        (is (=   (impl/as-key-pub :rsa      nil ba-pub)  key-pub) "Loose algo")
        (is (=   (impl/as-key-pub :rsa      nil keypair) key-pub) "Loose algo")
        (is (=   (impl/as-key-prv :rsa      nil keypair) key-prv) "Loose algo")
        (is (=   (impl/as-key-pub nil       nil keypair) key-pub)  "Auto algo")
        (is (=   (impl/as-key-pub nil       nil key-pub) key-pub)  "Auto algo")

        (is (->> (impl/as-key-pub :rsa-2048 nil ba-pub) (throws? :ex-info {:algo {:expected :rsa-2048, :actual :rsa-1024}})) "Mismatched key size")
        (is (->> (impl/as-key-pub :dh-1024  nil ba-pub) (throws? :ex-info {:error :decode-failure}))                         "Mismatched algo")]))

   (testing "Keypair needs"
     [(is (=   (impl/key-algo! :rsa-1024     [:asymmetric? :asym-cipher-algo]) :rsa-1024))
      (is (->> (impl/key-algo! :rsa-1024     [:asymmetric? :ka-algo])          (throws? :ex-info "need key agreement support")))
      (is (=   (impl/key-algo! :dh-1024      [:asymmetric? :ka-algo])          :dh-1024))
      (is (->> (impl/key-algo! :dh-1024      [:asymmetric? :sig-algo])         (throws? :ex-info "need signature support")))
      (is (->> (impl/key-algo! :symmetric    [:asymmetric?])                   (throws? :ex-info "need asymmetric type")))
      (is (=   (impl/key-algo! :ec-secp256r1 [])                               :ec-secp256r1))
      (is (->> (impl/key-algo! :ec-secp256r1 [:nonsense])                      (throws? :ex-info "doesn't meet need")))])

   (testing "Keypair info"
     [(is (= (set (keys (impl/keypair-info           (impl/keypair-create  :rsa-1024))))  #{:key-algo   :key-prv   :key-pub}))
      (is (= (set (keys (impl/keypair-info (:key-pub (impl/keypair-create* :rsa-1024))))) #{:key-algo #_:key-prv   :key-pub}))
      (is (= (set (keys (impl/keypair-info (:key-prv (impl/keypair-create* :rsa-1024))))) #{:key-algo   :key-prv #_:key-pub}))
      (is (=            (impl/keypair-info nil)   nil))
      (is (=            (impl/keypair-info "str") nil))])])

(deftest _asymmetric-cipher
  (doseq [[asym-cipher-algo key-algo] [[:rsa-oaep-sha-256-mgf1 :rsa-1024] [:ecies-x25519-v1 :x25519]]]
    (let [{:keys [ba-pub ba-prv]} (impl/keypair-create* key-algo)
          ba-prv2 (:ba-prv (impl/keypair-create* key-algo))]

      [(let [ba-cnt (as-ba "cnt")
             ecnt   (impl/encrypt-asymmetric asym-cipher-algo key-algo ba-pub ba-cnt)]
         (is (= (enc/utf8-ba->str (impl/decrypt-asymmetric asym-cipher-algo key-algo ba-prv ecnt)) "cnt"))
         (is (throws? (impl/decrypt-asymmetric asym-cipher-algo key-algo ba-prv2 ecnt)) "Wrong key"))

       (with-rand-data 62 1024
         (fn [ba-cnt _?ba-aad]
           (let [ba-ecnt (impl/encrypt-asymmetric asym-cipher-algo key-algo ba-pub ba-cnt)
                 ba-dcnt (impl/decrypt-asymmetric asym-cipher-algo key-algo ba-prv ba-ecnt)]
             (is (bytes/ba= ba-cnt ba-dcnt)))))])))

(deftest _rsa-oaep-params
  (let [kp     (impl/keypair-create :rsa-1024)
        ba-cnt (as-ba "cnt")
        cipher (fn [mode mgf1-spec]
                 (doto (javax.crypto.Cipher/getInstance "RSA/ECB/OAEPPadding")
                   (.init (int mode) (impl/as-key (= mode javax.crypto.Cipher/DECRYPT_MODE) nil nil kp)
                     (javax.crypto.spec.OAEPParameterSpec. "SHA-256" "MGF1" mgf1-spec
                       javax.crypto.spec.PSource$PSpecified/DEFAULT))))

        sha-1   java.security.spec.MGF1ParameterSpec/SHA1   ; As SunJCE default
        sha-256 java.security.spec.MGF1ParameterSpec/SHA256 ; As Bouncy Castle default
        encrypt #(.doFinal ^javax.crypto.Cipher (cipher javax.crypto.Cipher/ENCRYPT_MODE %) ba-cnt)
        decrypt #(impl/decrypt-asymmetric :rsa-oaep-sha-256-mgf1 :rsa-1024 kp %)]

    [(is (ba= ba-cnt (decrypt (encrypt sha-1))))
     (is (ba= ba-cnt (decrypt (encrypt sha-256))) "Legacy data")
     (is (ba= ba-cnt
           (.doFinal ^javax.crypto.Cipher (cipher javax.crypto.Cipher/DECRYPT_MODE sha-1)
             (impl/encrypt-asymmetric :rsa-oaep-sha-256-mgf1 :rsa-1024 kp ba-cnt)))
       "Always written with SHA-1")]))

(deftest _key-shared-create
  (doseq [[ka-algo key-algo] [[:dh :dh-1024] [:ecdh :ec-secp256r1] [:xdh :x25519]]]
    (let [kp1 (impl/keypair-create key-algo)
          kp2 (impl/keypair-create key-algo)]
      (is (ba=
            (impl/key-shared-create ka-algo key-algo kp1 kp2)
            (impl/key-shared-create ka-algo key-algo kp2 kp1))))))

(deftest _signatures
  (let [key-algo :rsa-1024
        {ba-pub1 :ba-pub, ba-prv1 :ba-prv} (impl/keypair-create* key-algo)
        {ba-pub2 :ba-pub, ba-prv2 :ba-prv} (impl/keypair-create* key-algo)]

    [(let [ba-cnt1  (as-ba "cnt1")
           ba-cnt2  (as-ba "cnt2")
           ba-sig1  (impl/signature-create :sha-256-rsa key-algo ba-prv1 ba-cnt1)]
       [(is (true?  (impl/signature-verify :sha-256-rsa key-algo ba-pub1 ba-cnt1 ba-sig1)))
        (is (false? (impl/signature-verify :sha-256-rsa key-algo ba-pub1 ba-cnt2 ba-sig1)) "Mismatch: content")
        (is (false? (impl/signature-verify :sha-256-rsa key-algo ba-pub2 ba-cnt1 ba-sig1)) "Mismatch: keypair")])

     (with-rand-data (mbytes 4) 256
       (fn [ba-cnt _?ba-aad]
         (let [ba-sig (impl/signature-create :sha-256-rsa key-algo ba-prv1 ba-cnt)]
           (is (true? (impl/signature-verify :sha-256-rsa key-algo ba-pub1 ba-cnt ba-sig))))))]))

(deftest _embedded-hmacs
  (let [ba-iv   (impl/rand-ba 32)
        ba-key1 (impl/rand-ba 32)
        ba-key2 (impl/rand-ba 32)

        get-ba-data
        (fn [ba-cnt ba-key]
          (bytes/with-out [out baos] 1024
            (bytes/write-dynamic-ba out ba-cnt)
            (impl/write-ehmac out baos true :sha-256 ba-key ba-iv)))

        ba-data1 (get-ba-data (as-ba "cnt1") ba-key1)
        ba-data2 (get-ba-data (as-ba "cnt2") ba-key2)]

    (bytes/with-in [in bais] ba-data1
      (bytes/skip-dynamic-ba in)
      (let [ehmac* (impl/read-ehmac* in bais ba-data1)]
        [(is (true?  (impl/ehmac-pass? ehmac* ba-data1 :sha-256 ba-key1 ba-iv)))
         (is (false? (impl/ehmac-pass? ehmac* ba-data1 :sha-256 ba-key2 ba-iv)) "Bad key")
         (is (false? (impl/ehmac-pass? ehmac* ba-data2 :sha-256 ba-key2 ba-iv)) "Bad content")]))))

;;;; Key management

(def kci keys/keychain-info)
(def pd  @#'tempel/public-data-test)

(defn ckid  [x]  (get (enc/force-ref x) :key-id))
(defn ckids [xs] (mapv ckid xs))

(defn ckid-pair [[x y]] [(get (enc/force-ref x) :key-id), (get (enc/force-ref y) :key-id)])
(defn ckid-pairs [xys]  (mapv ckid-pair xys))

(deftest _keychains
  [(doseq [[add-key key] [[keys/keychain-add-symmetric-key :random]
                          [keys/keychain-add-asymmetric-keypair (impl/keypair-create :ec-secp256r1)]]]

     (let [kc (keys/keychain {:empty? true})
           {:keys [keychain changed? key-id]} (add-key kc key {:return :map})]
       [(is changed?)
        (is (contains? @keychain key-id))
        (is (not= kc    keychain))
        (is (= "x" (:key-id (add-key kc key {:key-id "x", :return :map}))) "Given key id")]))

   (is (throws? :ex-info "didn't return a complete"
         (keys/keychain {:only? true, :asymmetric-keypairs [:dh-1024], :keypair-creator (constantly (impl/keypair-create :rsa-1024))}))
     "Creator must return the requested key algo")

   (is (keys/keychain? (keys/keychain classical)))
   (is (= (kci (keys/keychain {:empty? true}))                                             {:secret? false}))
   (is (= (kci (keys/keychain {:symmetric-keys nil, :asymmetric-keypairs nil}))            {:secret? false}))
   (is (= (kci (keys/keychain {:only? true, :symmetric-keys [:random]}))                   {:secret? true, :n-sym 1}))
   (is (= (kci (keys/keychain {:only? true, :symmetric-keys [(impl/rand-ba 32) :random]})) {:secret? true, :n-sym 2}))
   (is (->>    (keys/keychain {:only? true, :symmetric-keys [(impl/rand-ba 5)  :random]})
         (throws? :ex-info {:length {:expected 32}})) "Symmetric key too short")

   (let [kc (keys/keychain {:only? true, :symmetric-keys [:random :random :random]})]
     (is (= (ckids (keys/keychain-ckeys kc [:symmetric :key-sym])) ["3" "2" "1"])
       "Key priority defaults to order of last-added"))

   (let [kc (->
              (keys/keychain {:empty? true})
              (keys/keychain-add-symmetric-key :random {:key-id "z"})
              (keys/keychain-add-symmetric-key :random {:key-id "a"})
              (keys/keychain-add-symmetric-key :random {:key-id "a"}) ; Replace
              (keys/keychain-add-symmetric-key :random {:key-id "y"})
              (keys/keychain-add-symmetric-key :random {:key-id "b"}))]
     (is (= (ckids (keys/keychain-ckeys kc [:symmetric :key-sym])) ["b" "y" "a" "z"])
       "Key priority defaults to order of last-added, regardless of key-id"))

   (let [kc (->
              (keys/keychain {:empty? true})
              (keys/keychain-add-symmetric-key :random {:key-id "z", :priority 3})
              (keys/keychain-add-symmetric-key :random {:key-id "a", :priority 100})
              (keys/keychain-add-symmetric-key :random {:key-id "a", :priority 1}) ; Replace
              (keys/keychain-add-symmetric-key :random {:key-id "y", :priority 2})
              (keys/keychain-add-symmetric-key :random {:key-id "b", :priority 0}))]
     (is (= (ckids (keys/keychain-ckeys kc [:symmetric :key-sym])) ["z" "y" "a" "b"])
       "Key priority can be customized"))

   (let [kc (->
              (keys/keychain {:empty? true})
              (keys/keychain-add-symmetric-key :random            {:key-id "first"})
              (keys/keychain-add-symmetric-key (as-ba (range 32)) {:key-id "first"}) ; Replace
              (keys/keychain-add-symmetric-key :random))]
     [(is (= (ckids (keys/keychain-ckeys kc [:symmetric :key-sym])) ["2" "first"]))
      (is (ba= (-> (get @kc "first") :key-sym deref :key-sym) (as-ba (range 32))))])

   (let [kc (->
              (keys/keychain {:empty? true})
              (keys/keychain-add-symmetric-key :random {:key-id "2"})
              (keys/keychain-add-symmetric-key :random))]
     (is (= (set (keys @kc)) #{"2" "3"}) "Auto key ids never replace existing keys"))

   (is (throws? (tempel/encrypt-with-symmetric-key (as-ba "cnt") :random))
     "Can't encrypt with a random key that'd be lost")

   (let [ba (impl/rand-ba 32)
         kc (keys/keychain-add-symmetric-key (keys/keychain {:empty? true}) ba)
         kc-ba #(-> (get @kc "1") :key-sym deref :key-sym)]
     (java.util.Arrays/fill ba (byte 0))
     (is (not (ba= ba (kc-ba))) "Keychain keeps own copy of given key")
     (java.util.Arrays/fill ^bytes (kc-ba) (byte 0))
     (is (not (ba= ba (kc-ba))) "Keychain gives out copies of its key"))

   (testing "Key priority by index path"
     (let [kc (keys/keychain {:symmetric-keys      [#_1 :random #_2 :random]
                              :asymmetric-keypairs [#_3 :rsa-1024 #_4 :rsa-2048 #_5 :ec-secp256r1 #_6 :dh-2048 #_7 :dh-2048]})]

       [(is (= (@#'keys/mkc-index @#'keys/reference-mkc) @#'keys/reference-midx))
        (is (= (kci kc) {:n-sym 2, :n-prv 5, :n-pub 5, :secret? true}))
        (is (= (ckids (keys/keychain-ckeys kc [:symmetric   :key-sym])) ["2" "1"]))
        (is (= (ckids (keys/keychain-ckeys kc [:asym-cipher :key-pub])) ["4" "3"]))
        (is (= (ckids (keys/keychain-ckeys kc [:ka          :key-prv])) ["7" "6" "5"]))
        (is (= (ckids (keys/keychain-ckeys kc [:sig         :key-prv])) ["5" "4" "3"]))
        (is (= (ckids (keys/keychain-ckeys kc [:dh-2048     :key-prv])) ["7" "6"]))
        (is (= (ckids (keys/keychain-ckeys kc [:dh-1024     :key-prv])) []))]))

   (testing "ChainKey extraction (based on key priority by index path)"
     (let [kc (keys/keychain {:symmetric-keys      [#_1 :random #_2 :random]
                              :asymmetric-keypairs [#_3 :rsa-1024 #_4 :rsa-2048 #_5 :ec-secp256r1 #_6 :dh-2048 #_7 :dh-2048]})]

       [(is (=   (ckid  (keys/get-ckeys-sym-cipher kc))      "2"))
        (is (=   (ckids (keys/get-ckeys-sym-cipher kc nil)) ["2" "1"]))
        (is (->>        (keys/get-ckeys-sym-cipher kc "nx") (throws? :ex-info {:key-id "nx"})))

        (is (= (ckid  (keys/get-ckeys-asym-cipher kc)) "4"))
        (is (= (ckids (keys/get-ckeys-asym-cipher kc :rsa-2048 nil)) ["4"]))
        (is (->>      (keys/get-ckeys-asym-cipher kc :rsa-2048 "nx") (throws? :ex-info {:key-id   "nx"})))
        (is (->>      (keys/get-ckeys-asym-cipher kc :rsa-3072 nil)  (throws? :ex-info {:key-algo :rsa-3072})))

        (is (= (ckid  (keys/get-ckeys-sig kc)) "5"))
        (is (= (ckids (keys/get-ckeys-sig kc :rsa-1024 nil)) ["3"]))
        (is (->>      (keys/get-ckeys-sig kc :rsa-1024 "nx") (throws? :ex-info {:key-id "nx"})))
        (is (->>      (keys/get-ckeys-sig kc :rsa-3072 nil)  (throws? :ex-info {:key-algo :rsa-3072})))

        (is (= (ckid-pair  (keys/get-ckeys-ka kc kc)) ["7" "7"]))
        (is (= (ckid-pairs (keys/get-ckeys-ka :dh-2048      [kc nil] [kc nil])) [["7" "7"] ["7" "6"] ["6" "7"] ["6" "6"]]))
        (is (= (ckid-pairs (keys/get-ckeys-ka :ec-secp256r1 [kc nil] [kc nil])) [["5" "5"]]))
        (is (->>           (keys/get-ckeys-ka :dh-2048      [kc nil] [kc "nx"]) (throws? :ex-info {:key-ids {:sender "nx"}})))
        (is (->>           (keys/get-ckeys-ka :ec-secp384r1 [kc nil] [kc nil])  (throws? :ex-info {:key-algos {:requested :ec-secp384r1}})))]))

   (let [kc1 (keys/keychain {:only? true, :symmetric-keys [#_1 :random #_2 :random #_3 :random #_4 :random]})
         kc2 (-> kc1
               (keys/keychain-update-priority   "2" #(- (long %) 100))
               (keys/keychain-remove            "4")
               (keys/keychain-remove            "4")
               (keys/keychain-remove            "nx")
               (keys/keychain-update-priority   "nx" inc))]

     [(is (= (ckids (keys/keychain-ckeys kc1 [:symmetric :key-sym])) ["4" "3" "2" "1"]))
      (is (= (ckids (keys/keychain-ckeys kc2 [:symmetric :key-sym])) ["3" "1" "2"]))
      (is (= (get @kc2 "4") {}) "Key removal keeps key-id entry")
      (is (throws? :ex-info "must return an integer" (keys/keychain-update-priority kc1 "1" (constantly nil))))

      (is (= (enc/map-vals :priority @(do                                 kc2)) {"1" 0, "2" -99, "3" 2, "4" nil}))
      (is (= (enc/map-vals :priority @(keys/keychain-normalize-priorities kc2)) {"1" 1, "2"   0, "3" 2, "4" nil}))

      (let [kc-enc #(tempel/keychain-encrypt % {:password "pwd", :pbkdf-nwf :ref-10-msecs})]
        [(is (throws? :ex-info "Key priorities must be ∈ℕ[0, 65535]" (kc-enc kc2)))
         (is (bytes? (kc-enc (keys/keychain-normalize-priorities kc2))))])])

   (let [kc1 (keys/keychain {:symmetric-keys      [#_1 :random]
                             :asymmetric-keypairs [#_2 :rsa-1024 #_3 :dh-1024]})
         kc2 (keys/keychain
               {:symmetric-keys      [(get @kc1 "1")]
                :asymmetric-keypairs [(get @kc1 "2") (get @kc1 "3")]})

         kc3 (keys/keychain
               {:symmetric-keys      [(get @kc1 "1")]
                :asymmetric-keypairs [(get @kc1 "2") (dissoc (get @kc1 "3") :key-prv)]})]

     [(is (=  kc1 kc2) "KeyChain & ChainKey equality, can add/copy KeyChain entry maps")
      (is (= (kci kc1) {:n-sym 1, :n-prv 2, :n-pub 2, :secret? true}))
      (is (= (kci kc3) {:n-sym 1, :n-prv 1, :n-pub 2, :secret? true}))])

   (testing "Serialization of public keys in KeyChains"
     (let [kc1 (keys/keychain {:empty? true})
           kc2 (keys/keychain {:symmetric-keys      [#_1 :random]
                               :asymmetric-keypairs [#_2 :rsa-1024 #_3 :dh-1024 #_4 :ec-secp256r1]})]
       (every? boolean
         (flatten
           (for [kc [kc1 kc2]]
             (let [kc-thawed (tempel/keychain-thaw-public (tempel/keychain-freeze-public kc))]
               [(is (empty? (keychain->prv-keys kc-thawed))                         "No private keys in public KeyChain")
                (is (=      (keychain->pub-keys kc-thawed) (keychain->pub-keys kc)) "All public keys in public KeyChain")]))))))

   (testing "Public serialization never encodes secret keys"
     (let [^java.security.KeyPair kp (tempel/keypair-create :rsa-1024)
           prv (.getPrivate kp)
           nonexportable
           (reify java.security.interfaces.RSAPrivateKey
             (getModulus         [_] (.getModulus ^java.security.interfaces.RSAKey prv))
             (getPrivateExponent [_] (throw (UnsupportedOperationException. "Non-exportable key")))
             (getAlgorithm       [_] "RSA")
             (getFormat          [_] nil)
             (getEncoded         [_] (throw (UnsupportedOperationException. "Non-exportable key"))))

           kc #(-> (keys/keychain {:empty? true})
                 (keys/keychain-add-symmetric-key      :random {:key-id "a"})
                 (keys/keychain-add-asymmetric-keypair (java.security.KeyPair. (.getPublic kp) %) {:key-id "b", :priority 7}))]
       (is (ba= (tempel/keychain-freeze-public (kc prv)) (tempel/keychain-freeze-public (kc nonexportable))))))

   (testing "Serialization of encrypted KeyChains"
     (let [kc (->
                (keys/keychain {:symmetric-keys      [#_1 :random]
                                :asymmetric-keypairs [#_2 :rsa-1024 #_3 :dh-1024 #_4 :ec-secp256r1]})
                (keys/keychain-add-symmetric-key      :random       {:key-id "a"})
                (keys/keychain-add-asymmetric-keypair :ec-secp384r1 {:key-id "b"})
                (keys/keychain-add-asymmetric-keypair :dh-2048      {:key-id "c", :priority 100})
                (keys/keychain-add-asymmetric-keypair :dh-2048      {:key-id "d"})
                (keys/keychain-remove "c"                           {:keep-private? true})
                (keys/keychain-remove "d"                           {:keep-private? false}))

           ba-key   (impl/rand-ba 32)
           ba-!key  (impl/rand-ba 32)

           key-sym  (keys/keychain {:only? true :symmetric-keys [:random]})
           !key-sym (keys/keychain {:only? true :symmetric-keys [:random]})]

       ;; More tests (incl. AAD, AKM, etc.) are in later section for core API

       (every? boolean
         (flatten
           (for [[key-opts !key-opts]
                 [[{:password  "pwd"} {:password  "!pwd"}]
                  [{:key-sym  ba-key} {:key-sym  ba-!key}]
                  [{:key-sym key-sym} {:key-sym !key-sym}]]]

             (let [ba-enc (keys/keychain-encrypt kc     key-opts)
                   kc-dec (keys/keychain-decrypt ba-enc key-opts)]

               [(is (= (kci kc)     {:n-sym 2, :n-prv 5, :n-pub 4, :secret? true}))
                (is (= (kci kc-dec) {:n-sym 2, :n-prv 5, :n-pub 4, :secret? true}))
                (is (=  kc  kc-dec))

                (is (=            (get @kc-dec "d")   {}) "Keep key-ids for empty entries")
                (is (= (set (keys (get @kc-dec "c"))) #{:key-prv :key-algo :priority}))

                (is (= (keys/keychain-decrypt ba-enc !key-opts) nil)             "Bad key")
                (is (= (kci (:keychain (pd ba-enc))) {:n-pub 4, :secret? false}) "Public KeyChain is in public data")

                (is (empty? (keychain->prv-keys (:keychain (pd ba-enc)))) "No private keys in public KeyChain")]))))))])

(deftest _keychain-add-missing-recommended-keys
  (let [opts {:symmetric-keys [:random], :asymmetric-keypairs [:dh-2048]}
        add  #(tempel/keychain-add-missing-recommended-keys % opts)
        kc   (tempel/keychain opts)
        ex   (tempel/keychain-add-asymmetric-keypair (tempel/keychain {:empty? true})
               :dh-3072 {:key-id "old", :priority 65535})
        kc2  (add ex)
        msg  (as-ba "cnt")]
    [(is (identical? kc (add kc)) "Retry preserves the original chain")
     (is (identical? kc2 (add kc2)))
     (is (= {:keychain kc, :changed? false, :key-ids []}
           (tempel/keychain-add-missing-recommended-keys kc (assoc opts :return :map))))
     (is (throws? :ex-info "without secret keys"
           (add (tempel/keychain-thaw-public (tempel/keychain-freeze-public kc)))))
     (is (throws? :ex-info "without secret keys"
           (add (tempel/keychain-thaw-public (tempel/keychain-freeze-public (tempel/keychain {:only? true, :symmetric-keys [:random]})))))
       "Empty public export of a symmetric-only owner")
     (is (ba= msg (tempel/decrypt-with-2-keypairs
                    (tempel/encrypt-with-2-keypairs msg kc kc2) kc kc2))
       "Different DH groups are not interchangeable")
     (is (contains? @(tempel/keychain-thaw-public (tempel/keychain-freeze-public kc2)) "old")
       "Upgraded chain remains serializable at the priority limit")
     (let [id (some (fn [[id entry]] (when (= (:key-algo entry) :dh-2048) id)) @kc)
           retired (tempel/keychain-remove kc id)
           kc3     (add retired)]
       [(is (= (get-in @kc [id :key-prv]) (get-in @kc3 [id :key-prv])) "Historical private key retained")
        (is (some #(and (:key-pub %) (= (:key-algo %) :dh-2048)) (vals @kc3)) "Fresh complete pair")])]))

;;;; Core API

(do
  (def ba-cnt    (as-ba  "cnt"))
  (def ba-!cnt   (as-ba "!cnt"))
  (def ba-aad    (as-ba  "aad"))
  (def ba-!aad   (as-ba "!aad"))
  (def ba-akm    (as-ba  "akm"))
  (def ba-!akm   (as-ba "!akm"))
  (def master-kc (keys/keychain classical)))

(defmacro is= [form expect & [msg]]
  (if-let [expect-err (:err expect)]
    `(let [result-err# (try ~form nil (catch Throwable t# t#))]
       (is (boolean (truss/matching-error :any ~expect-err result-err#)) ~msg))

    (if (map? expect)
      `(is (enc/submap? ~form ~expect) ~msg)
      `(is (=           ~form ~expect) ~msg))))

(comment
  [(is= (/ 1 0)        {:err "Divide"})
   (is= {:a :A, :b :B} {:a :A})
   (is= true           true)
   (is= true           false)])

(defn- combinatorial-roundtrip-tests!
  "Runs roundtrip tests with a wide variety of input options
  and returns {:passed <num>}, or throws on first failure."
  [test-name input enc-fn dec-fn enc-key dec-key dec-!key]
  (let [t0       (System/currentTimeMillis)
        n-passed (enc/counter 0)
        failed_  (atom nil)
        sizes    [0 16 64 #_1024 #_4096 8192 #_16384]
        kind     (if (= input :rand-bytes) :ba :kc)]

    (println)
    (print (str "Starting combinatorial tests (" test-name "), this may take some time!"))
    (doall
      (for [input           (case kind :kc [input] :ba sizes)
            aad-size        sizes
            akm-size        sizes
            dec-key*        [:good :bad]
            ba-dec-akm*     [nil :good :bad]
            enc-backup-key  [nil master-kc]
            dec-backup-key  [nil master-kc]
            enc-backup-akm? [false true]
            dec-backup-akm* [:good :bad]
            embed-hmac?     [true false]
            :when           (not (and dec-backup-key (= dec-key* :bad))) ; Backup key needs nil primary key
            :while          (not @failed_)]

        (let [_
              (let [n-passed @n-passed]
                (if (zero? ^long (mod n-passed 100))
                  (print (format "\n%5s:" n-passed))
                  (print "."))
                (flush))

              input      (case kind :kc input     :ba (impl/rand-ba input))
              ba-enc-aad (when (pos? ^long aad-size)  (impl/rand-ba aad-size))
              ba-enc-akm (when (pos? ^long akm-size)  (impl/rand-ba akm-size))
              ba-dec-akm (case ba-dec-akm* :good ba-enc-akm, :bad (impl/rand-ba 32) nil nil)
              dec-key    (when-not dec-backup-key (case dec-key* :good dec-key :bad dec-!key))

              ba-enc-backup-akm (when enc-backup-akm? (impl/rand-ba (rand-int 128)))
              enc-backup-opts   (when enc-backup-akm? {:ba-akm                             ba-enc-backup-akm})
              dec-backup-opts   (when enc-backup-akm? {:ba-akm (case dec-backup-akm* :good ba-enc-backup-akm :bad (impl/rand-ba 32) nil nil)})
              enc-opts {:ba-akm ba-enc-akm :backup-key enc-backup-key :backup-opts enc-backup-opts :ba-aad ba-enc-aad :embed-hmac? embed-hmac?}
              dec-opts {:ba-akm ba-dec-akm :backup-key dec-backup-key :backup-opts dec-backup-opts :return :map}

              enc-result (try (enc-fn input      enc-key enc-opts) (catch Throwable t {:error t}))
              dec-result (try (dec-fn enc-result dec-key dec-opts) (catch Throwable t {:error t}))
              error
              (or
                (when-let [e (:error enc-result)]          [:enc-error e])
                (when-let [e (:error dec-result)]          [:dec-error e])
                (when (and (= kind :kc) (nil? enc-result)) [:dec-error :nil-result]))

              expect-success?
              (if dec-backup-key
                (and
                  (= enc-backup-key dec-backup-key)
                  (bytes/?ba=
                    (:ba-akm enc-backup-opts)
                    (:ba-akm dec-backup-opts))
                  :with-backup-key)

                (or
                  (and (= dec-key* :good) (bytes/?ba= ba-enc-akm ba-dec-akm) :with-primary-key)
                  false))

              success?
              (and
                (nil? error)
                (case kind
                  :ba
                  (and
                    (bytes/?ba= (:ba-content dec-result) input)
                    (bytes/?ba= (:ba-aad     dec-result) ba-enc-aad))

                  :kc
                  (and
                    (=          (:keychain dec-result) input)
                    (bytes/?ba= (:ba-aad   dec-result) ba-enc-aad))))]

          (if-let [pass? (is (= (boolean expect-success?) success?) (str "Combinatorial test (" test-name ")"))]
            (n-passed)
            (let [vec*     #(when-let [v (not-empty (vec (take 5 %)))] (conj v '...))
                  enc-opts (-> enc-opts (update :ba-aad vec*) (update :ba-akm vec*))
                  dec-opts (-> dec-opts (update :ba-aad vec*) (update :ba-akm vec*))]

              (reset! failed_
                {:success?   {:expected expect-success? :actual success?}
                 :opts       {:enc enc-opts :dec dec-opts}
                 :ba-content {:in (vec* ba-cnt)     :out (vec* (:ba-content dec-result))}
                 :ba-aad     {:in (vec* ba-enc-aad) :out (vec* (:ba-aad     dec-result))}
                 :error      error}))))))

    (let [msecs-elapsed (- (System/currentTimeMillis) t0)]
      (println)
      (println (str "Done! (Took " msecs-elapsed " msecs)"))
      (if-let [failed @failed_]
        (throw
          (ex-info (str "Combinatorial test (" test-name ") failed")
            {:msecs-elapsed msecs-elapsed :passed @n-passed :failed (dissoc failed :error)}
            (second (:error failed))))

        {:msecs-elapsed msecs-elapsed :passed @n-passed :passed? true}))))

(comment
  (let [kc1 (-> (keys/keychain classical) (keys/keychain-add-symmetric-key :random {:key-id "a"}))
        kc2 (-> (keys/keychain classical) (keys/keychain-add-symmetric-key :random {:key-id "a"}))]

    (combinatorial-roundtrip-tests! "roundtrip with symmetric key" :rand-bytes
      (fn enc-fn [ba-cnt key-sym opts] (tempel/encrypt-with-symmetric-key ba-cnt key-sym opts))
      (fn dec-fn [ba-enc key-sym opts] (tempel/decrypt-with-symmetric-key ba-enc key-sym opts))
      kc1 kc1 kc2))

  (let [kc (keys/keychain {:symmetric-keys      [:random :random]
                           :asymmetric-keypairs [:rsa-1024 :dh-1024 :ec-secp256r1]})

        ba-key  (impl/rand-ba 32)
        ba-!key (impl/rand-ba 32)]

    (combinatorial-roundtrip-tests! "keychain roundtrip"     kc
      (fn enc-fn [kc  key-opts opts] (keys/keychain-encrypt  kc (merge key-opts opts)))
      (fn dec-fn [ekc key-opts opts] (keys/keychain-decrypt ekc (merge key-opts opts)))
      {:key-sym  ba-key}
      {:key-sym  ba-key}
      {:key-sym  ba-!key})))

(deftest _core-roundtrips
  [(testing "Encryption with password"
     (let [enc (fn [ba-cnt pwd opts] (tempel/encrypt-with-password ba-cnt pwd (merge {:pbkdf-nwf 1}    opts))) ; Fast PBKDF
           dec (fn [ba-enc pwd opts] (tempel/decrypt-with-password ba-enc pwd (merge {:return :_test} opts)))]

       [(is= (dec (tempel/encrypt-with-password ba-cnt "pwd" {}) "pwd" {}) {:cnt "cnt"} "Default work factor")
        (is= (dec (enc ba-cnt "pwd" {              })  "pwd" {               }) {:cnt "cnt"            } "-AKM, -AAD")
        (is= (dec (enc ba-cnt "pwd" {:ba-akm ba-akm})  "pwd" {:ba-akm ba-akm }) {:cnt "cnt"            } "+AKM, -AAD")
        (is= (dec (enc ba-cnt "pwd" {:ba-aad ba-aad})  "pwd" {               }) {:cnt "cnt", :aad "aad"} "-AKM, +AAD")
        (is= (dec (enc ba-cnt "pwd" {:ba-aad ba-aad
                                     :ba-akm ba-akm})  "pwd" {:ba-akm ba-akm }) {:cnt "cnt", :aad "aad"} "+AKM, +AAD")

        (is= (dec (enc ba-cnt "pwd" {              }) "!pwd" {               }) {:err "Unexpected HMAC" #_"Tag mismatch"} "Bad pwd")
        (is= (dec (enc ba-cnt "pwd" {:ba-akm ba-akm})  "pwd" {:ba-akm ba-!akm}) {:err "Unexpected HMAC" #_"Tag mismatch"} "Bad AKM")

        (is= (pd  (enc ba-cnt "pwd" {              })) {:kind :encrypted-with-password            } "Public data")
        (is= (pd  (enc ba-cnt "pwd" {:ba-aad ba-aad})) {:kind :encrypted-with-password, :aad "aad"} "Public data +AAD")

        (is= (dec (enc ba-cnt "pwd" {:backup-key master-kc               }) "pwd" {                     }) {:cnt "cnt"} "+Backup, use primary, -AKM, -AAD")
        (is= (dec (enc ba-cnt "pwd" {:backup-key master-kc :ba-akm ba-akm}) "pwd" {:ba-akm ba-akm       }) {:cnt "cnt"} "+Backup, use primary, +AKM, -AAD")
        (is= (dec (enc ba-cnt "pwd" {:backup-key master-kc               })  nil  {:backup-key master-kc}) {:cnt "cnt"} "+Backup, use backup,  -AKM, -AAD")
        (is= (dec (enc ba-cnt "pwd" {:backup-key master-kc :ba-akm ba-akm})  nil  {:backup-key master-kc}) {:cnt "cnt"} "+Backup, use backup,  +AKM, -AAD")

        (is (:passed? (combinatorial-roundtrip-tests! "roundtrip with password" :rand-bytes enc dec "pwd" "pwd" "!pwd")))]))

   (testing "Encryption with symmetric key"
     (let [enc (fn [ba-cnt key-sym opts] (tempel/encrypt-with-symmetric-key ba-cnt key-sym (merge {}               opts)))
           dec (fn [ba-enc key-sym opts] (tempel/decrypt-with-symmetric-key ba-enc key-sym (merge {:return :_test} opts)))
           kc1 (-> (keys/keychain classical) (keys/keychain-add-symmetric-key :random {:key-id "a"}))
           kc2 (-> (keys/keychain classical) (keys/keychain-add-symmetric-key :random {:key-id "a"}))]

       [(is (throws? :ex-info "must be a byte[]" (enc ba-cnt kc1 {:ba-akm "akm"})) "Non-byte[] AKM isn't silently ignored")
        (is (throws? :ex-info "must be a byte[]" (tempel/keychain-decrypt (tempel/keychain-encrypt kc1 {:key-sym (as-ba 32 "k")}) {:key-sym (as-ba 32 "k") :ba-akm "akm"})) "Nor mistaken for a bad key")
        (is= (dec (enc ba-cnt kc1 {              }) kc1 {               }) {:cnt "cnt"            } "-AKM, -AAD")
        (is= (dec (enc ba-cnt kc1 {:ba-akm ba-akm}) kc1 {:ba-akm ba-akm }) {:cnt "cnt"            } "+AKM, -AAD")
        (is= (dec (enc ba-cnt kc1 {:ba-aad ba-aad}) kc1 {               }) {:cnt "cnt", :aad "aad"} "-AKM, +AAD")
        (is= (dec (enc ba-cnt kc1 {:ba-aad ba-aad
                                   :ba-akm ba-akm}) kc1 {:ba-akm ba-akm }) {:cnt "cnt", :aad "aad"} "+AKM, +AAD")

        (is= (dec (enc ba-cnt kc1 {              }) kc2 {               }) {:err "Unexpected HMAC" #_"Tag mismatch"} "Bad key")
        (is= (dec (enc ba-cnt kc1 {:ba-akm ba-akm}) kc1 {:ba-akm ba-!akm}) {:err "Unexpected HMAC" #_"Tag mismatch"} "Bad AKM")

        (is= (pd  (enc ba-cnt kc1 {              })) {:kind :encrypted-with-symmetric-key, :key-id "a"            } "Public data")
        (is= (pd  (enc ba-cnt kc1 {:ba-aad ba-aad})) {:kind :encrypted-with-symmetric-key, :key-id "a", :aad "aad"} "Public data +AAD")

        (is= (dec (enc ba-cnt kc1 {:backup-key master-kc               }) kc1 {                     }) {:cnt "cnt"} "+Backup, use primary, -AKM, -AAD")
        (is= (dec (enc ba-cnt kc1 {:backup-key master-kc :ba-akm ba-akm}) kc1 {:ba-akm ba-akm       }) {:cnt "cnt"} "+Backup, use primary, +AKM, -AAD")
        (is= (dec (enc ba-cnt kc1 {:backup-key master-kc               }) nil {:backup-key master-kc}) {:cnt "cnt"} "+Backup, use backup,  -AKM, -AAD")
        (is= (dec (enc ba-cnt kc1 {:backup-key master-kc :ba-akm ba-akm}) nil {:backup-key master-kc}) {:cnt "cnt"} "+Backup, use backup,  +AKM, -AAD")

        (is (:passed? (combinatorial-roundtrip-tests! "roundtrip with symmetric key" :rand-bytes enc dec kc1 kc1 kc2)))]))

   (testing "Encryption with 1 keypair"
     (let [enc (fn [ba-cnt key-pub opts] (tempel/encrypt-with-1-keypair ba-cnt key-pub (merge {}               opts)))
           dec (fn [ba-enc key-prv opts] (tempel/decrypt-with-1-keypair ba-enc key-prv (merge {:return :_test} opts)))
           kc1 (-> (keys/keychain classical) (keys/keychain-add-asymmetric-keypair :rsa-1024 {:key-id "a"}))
           kc2 (-> (keys/keychain classical) (keys/keychain-add-asymmetric-keypair :rsa-1024 {:key-id "a"}))]

       [(every? boolean
          (flatten
            (for [cnt ["short" (apply str (repeat 128 "x"))]]
              (let [ba-cnt (as-ba cnt)]
                [(is= (dec (enc ba-cnt kc1 {              }) kc1 {               }) {:cnt cnt            } "-AKM, -AAD")
                 (is= (dec (enc ba-cnt kc1 {:ba-akm ba-akm}) kc1 {:ba-akm ba-akm }) {:cnt cnt            } "+AKM, -AAD")
                 (is= (dec (enc ba-cnt kc1 {:ba-aad ba-aad}) kc1 {               }) {:cnt cnt, :aad "aad"} "-AKM, +AAD")
                 (is= (dec (enc ba-cnt kc1 {:ba-aad ba-aad
                                            :ba-akm ba-akm}) kc1 {:ba-akm ba-akm }) {:cnt cnt, :aad "aad"} "+AKM, +AAD")

                 (is= (dec (enc ba-cnt kc1 {              }) kc2 {               }) {:err #{"Decryption error" "Message is larger than modulus" "Padding error in decryption"}} "Bad key")
                 (is= (dec (enc ba-cnt kc1 {:ba-akm ba-akm}) kc1 {:ba-akm ba-!akm}) {:err "Unexpected HMAC" #_"Tag mismatch"}                                                   "Bad AKM")

                 (is= (pd  (enc ba-cnt kc1 {              })) {:kind :encrypted-with-1-keypair, :key-algo :rsa-1024, :key-id "a"            } "Public data")
                 (is= (pd  (enc ba-cnt kc1 {:ba-aad ba-aad})) {:kind :encrypted-with-1-keypair, :key-algo :rsa-1024, :key-id "a", :aad "aad"} "Public data +AAD")

                 (is= (dec (enc ba-cnt kc1 {:backup-key master-kc               }) kc1 {                     }) {:cnt cnt} "+Backup, use primary, -AKM, -AAD")
                 (is= (dec (enc ba-cnt kc1 {:backup-key master-kc :ba-akm ba-akm}) kc1 {:ba-akm ba-akm       }) {:cnt cnt} "+Backup, use primary, +AKM, -AAD")
                 (is= (dec (enc ba-cnt kc1 {:backup-key master-kc               }) nil {:backup-key master-kc}) {:cnt cnt} "+Backup, use backup,  -AKM, -AAD")
                 (is= (dec (enc ba-cnt kc1 {:backup-key master-kc :ba-akm ba-akm}) nil {:backup-key master-kc}) {:cnt cnt} "+Backup, use backup,  +AKM, -AAD")]))))

        (is (:passed? (combinatorial-roundtrip-tests! "roundtrip with 1 keypair" :rand-bytes enc dec kc1 kc1 kc2)))]))

   (testing "Encryption with 2 keypairs"
     (let [enc (fn [ba-cnt [key-pub key-prv] opts] (tempel/encrypt-with-2-keypairs ba-cnt key-pub key-prv (merge {}               opts)))
           dec (fn [ba-enc [key-prv key-pub] opts] (tempel/decrypt-with-2-keypairs ba-enc key-prv key-pub (merge {:return :_test} opts)))
           kc1 (-> (keys/keychain classical) (keys/keychain-add-asymmetric-keypair :dh-3072 {:key-id "r"}))
           kc2 (-> (keys/keychain classical) (keys/keychain-add-asymmetric-keypair :dh-3072 {:key-id "s"}))
           kc3 (-> (keys/keychain classical) (keys/keychain-add-asymmetric-keypair :dh-3072 {:key-id "s"}))]

       [(is= (dec (enc ba-cnt [kc1 kc2] {              }) [kc1 kc2] {               }) {:cnt "cnt"}             "-AKM, -AAD")
        (is= (dec (enc ba-cnt [kc1 kc2] {:ba-akm ba-akm}) [kc1 kc2] {:ba-akm ba-akm }) {:cnt "cnt"}             "+AKM, -AAD")
        (is= (dec (enc ba-cnt [kc1 kc2] {:ba-aad ba-aad}) [kc1 kc2] {               }) {:cnt "cnt", :aad "aad"} "-AKM, +AAD")
        (is= (dec (enc ba-cnt [kc1 kc2] {:ba-aad ba-aad
                                         :ba-akm ba-akm}) [kc1 kc2] {:ba-akm ba-akm }) {:cnt "cnt", :aad "aad"} "+AKM, +AAD")

        (is= (dec (enc ba-cnt [kc1 kc2] {              }) [kc1 kc3] {               }) {:err "Unexpected HMAC" #_"Tag mismatch"} "Bad key")
        (is= (dec (enc ba-cnt [kc1 kc2] {:ba-akm ba-akm}) [kc1 kc2] {:ba-akm ba-!akm}) {:err "Unexpected HMAC" #_"Tag mismatch"} "Bad AKM")

        (is= (pd  (enc ba-cnt [kc1 kc2] {              })) {:kind :encrypted-with-2-keypairs, :key-algo :dh-3072, :receiver-key-id "r", :sender-key-id "s"            } "Public data")
        (is= (pd  (enc ba-cnt [kc1 kc2] {:ba-aad ba-aad})) {:kind :encrypted-with-2-keypairs, :key-algo :dh-3072, :receiver-key-id "r", :sender-key-id "s", :aad "aad"} "Public data +AAD")

        (is= (dec (enc ba-cnt [kc1 kc2] {:backup-key master-kc               }) [kc1 kc2] {                     }) {:cnt "cnt"} "+Backup, use primary, -AKM, -AAD")
        (is= (dec (enc ba-cnt [kc1 kc2] {:backup-key master-kc :ba-akm ba-akm}) [kc1 kc2] {:ba-akm ba-akm       }) {:cnt "cnt"} "+Backup, use primary, +AKM, -AAD")
        (is= (dec (enc ba-cnt [kc1 kc2] {:backup-key master-kc               }) nil       {:backup-key master-kc}) {:cnt "cnt"} "+Backup, use backup,  -AKM, -AAD")
        (is= (dec (enc ba-cnt [kc1 kc2] {:backup-key master-kc :ba-akm ba-akm}) nil       {:backup-key master-kc}) {:cnt "cnt"} "+Backup, use backup,  +AKM, -AAD")

        (let [ba-enc (enc ba-cnt [kc1 kc2] {:backup-key master-kc})]
          [(is= (enc ba-cnt [kc1 kc2] {:require-pq? true})                      {:err "`:require-pq?`"} "Classical only, encrypt")
           (is= (dec ba-enc [kc1 kc2] {:require-pq? true})                      {:err "`:require-pq?`"} "Classical only, decrypt")
           (is= (dec ba-enc nil       {:require-pq? true, :backup-key master-kc}) {:err "`:require-pq?`"} "Classical only, decrypt with backup")
           (is= (dec (enc ba-cnt [kc1 kc2] {:require-pq? false}) [kc1 kc2] {:require-pq? false}) {:cnt "cnt"})])

        (is (:passed? (combinatorial-roundtrip-tests! "roundtrip with 2 keypairs" :rand-bytes enc dec [kc1 kc2] [kc1 kc2] [kc1 kc3])))]))

   (testing "Encrypted keychains"
     (let [enc (fn [kc  key-opts opts] (keys/keychain-encrypt kc  (merge {:pbkdf-nwf 1}    key-opts opts))) ; Fast PBKDF
           dec (fn [ekc key-opts opts] (keys/keychain-decrypt ekc (merge {:return :_test} key-opts opts)))
           kc  (keys/keychain {:symmetric-keys      [:random :random]
                               :asymmetric-keypairs [:rsa-1024 :dh-1024 :ec-secp256r1]})]

       [(is= (dec (enc kc {:password "pwd"} {              }) {:password "pwd"} {              }) {:kc kc}             "-AKM, -AAD")
        (is= (dec (enc kc {:password "pwd"} {:ba-akm ba-akm}) {:password "pwd"} {:ba-akm ba-akm}) {:kc kc}             "+AKM, -AAD")
        (is= (dec (enc kc {:password "pwd"} {:ba-aad ba-aad}) {:password "pwd"} {              }) {:kc kc, :aad "aad"} "-AKM, +AAD")
        (is= (dec (enc kc {:password "pwd"} {:ba-aad ba-aad
                                             :ba-akm ba-akm}) {:password "pwd"} {:ba-akm ba-akm}) {:kc kc, :aad "aad"} "+AKM, +AAD")

        (is= (dec (enc kc {:password "pwd"} {              }) {:password "!pwd"} {               }) nil "Bad pwd")
        (is= (dec (enc kc {:password "pwd"} {:ba-akm ba-akm}) {:password  "pwd"} {:ba-akm ba-!akm}) nil "Bad AKM")

        (is= (pd  (enc kc {:password "pwd"} {              })) {:kind :encrypted-keychain            } "Public data")
        (is= (pd  (enc kc {:password "pwd"} {:ba-aad ba-aad})) {:kind :encrypted-keychain, :aad "aad"} "Public data +AAD")

        ;; Embedded (private user) content
        (is=      (dec (enc kc {:password "pwd"} {:ba-content (as-ba "cnt")}) {:password "pwd"} {}) {:kc kc, :cnt "cnt"} "Private content")
        (let [pd1 (pd  (enc kc {:password "pwd"} {:ba-content (as-ba "cnt")}))
              pd2 (pd  (enc kc {:password "pwd"} {}))]
          (is (= pd1 pd2) "Private content not in public data"))

        (is= (dec (enc kc {:password "pwd"} {:backup-key master-kc               }) {:password "pwd"} {                     }) {:kc kc} "+Backup, use primary, -AKM, -AAD")
        (is= (dec (enc kc {:password "pwd"} {:backup-key master-kc :ba-akm ba-akm}) {:password "pwd"} {:ba-akm ba-akm       }) {:kc kc} "+Backup, use primary, +AKM, -AAD")
        (is= (dec (enc kc {:password "pwd"} {:backup-key master-kc               }) {               } {:backup-key master-kc}) {:kc kc} "+Backup, use backup,  -AKM, -AAD")
        (is= (dec (enc kc {:password "pwd"} {:backup-key master-kc :ba-akm ba-akm}) {               } {:backup-key master-kc}) {:kc kc} "+Backup, use backup,  +AKM, -AAD")

        (let [ba-key   (impl/rand-ba 32)
              ba-!key  (impl/rand-ba 32)

              key-sym  (keys/keychain {:only? true :symmetric-keys [:random]})
              !key-sym (keys/keychain {:only? true :symmetric-keys [:random]})]

          (every? :passed?
            (for [[key-opts !key-opts]
                  [[{:password  "pwd"} {:password  "!pwd"}]
                   [{:key-sym  ba-key} {:key-sym  ba-!key}]
                   [{:key-sym key-sym} {:key-sym !key-sym}]]]

              (combinatorial-roundtrip-tests! "keychain roundtrip" kc enc dec key-opts key-opts !key-opts))))]))

   (testing "Signing"
     (let [sig (fn [ba-cnt    key-prv opts] (tempel/sign   ba-cnt    key-prv (merge {}               opts)))
           ver (fn [ba-signed key-pub opts] (tempel/signed ba-signed key-pub (merge {:return :_test} opts)))
           kc1 (-> (keys/keychain classical) (keys/keychain-add-asymmetric-keypair :rsa-3072 {:key-id "a"}))
           kc2 (-> (keys/keychain classical) (keys/keychain-add-asymmetric-keypair :rsa-3072 {:key-id "a"}))]

       [(is= (ver (sig ba-cnt kc1 {              })  kc1 {               }) {}           "-AKM, -AAD")
        (is= (ver (sig ba-cnt kc1 {:ba-akm ba-akm})  kc1 {:ba-akm ba-akm }) {}           "+AKM, -AAD")
        (is= (ver (sig ba-cnt kc1 {:ba-aad ba-aad})  kc1 {               }) {:aad "aad"} "-AKM, +AAD")
        (is= (ver (sig ba-cnt kc1 {:ba-aad ba-aad
                                   :ba-akm ba-akm})  kc1 {:ba-akm ba-akm }) {:aad "aad"} "+AKM, +AAD")

        (is= (ver (sig ba-cnt kc1 {              })  kc2 {               }) nil "Bad key")
        (is= (ver (sig ba-cnt kc1 {:ba-akm ba-akm})  kc1 {:ba-akm ba-!akm}) nil "Bad AKM")

        (is= (pd  (sig ba-cnt kc1 {              })) {:kind :signed, :key-algo :rsa-3072, :key-id "a"            } "Public data")
        (is= (pd  (sig ba-cnt kc1 {:ba-aad ba-aad})) {:kind :signed, :key-algo :rsa-3072, :key-id "a", :aad "aad"} "Public data +AAD")

        ;; Embedded (signed) content
        (is= (ver (sig ba-cnt kc1 {:embed-content? true }) kc1 {                   }) {:cnt "cnt"} "Embedded content")
        (is= (ver (sig ba-cnt kc1 {:embed-content? false}) kc1 {:ba-content ba-cnt }) {:cnt "cnt"} "Provided content")
        (is= (pd  (sig ba-cnt kc1 {:embed-content? true }))                           {:cnt "cnt"} "Embedded content in public data")
        (is= (ver (sig ba-cnt kc1 {:embed-content? false}) kc1 {:ba-content ba-!cnt}) nil          "Provided content bad")
        (is= (ver (sig ba-cnt kc1 {:embed-content? false}) kc1 {:ba-content nil})     nil          "Provided content missing")

        (with-rand-data (mbytes 4) 256
          (fn [ba-cnt ?ba-aad]
            (let [ba-signed (sig ba-cnt    kc1 {:ba-aad ?ba-aad})
                  verified  (ver ba-signed kc1 {:return :map})]

              [(is (bytes/?ba=  ba-cnt (:ba-content verified)))
               (is (bytes/?ba= ?ba-aad (:ba-aad     verified)))])))]))])

(defn- tamper-embedded-ba [ba-envelope ba-embedded]
  (let [ba (aclone ^bytes ba-envelope)
        idx (java.util.Collections/indexOfSubList (vec ba) (vec ba-embedded))]
    (assert (<= 0 idx) "Embedded bytes must be present")
    (aset-byte ba idx (unchecked-byte (bit-xor 1 (aget ba idx))))
    ba))

(deftest _short-hash-key-len
  (let [ba-key (impl/rand-ba 32)]
    (doseq [hash-algo [:md5 :sha-1]]
      [(is (throws? :ex-info "use `:sha-256`" (tempel/encrypt-with-symmetric-key ba-cnt ba-key {:hash-algo hash-algo})) "Default 256-bit cipher")
       (is (ba= ba-cnt (tempel/decrypt-with-symmetric-key
                         (tempel/encrypt-with-symmetric-key ba-cnt ba-key {:hash-algo hash-algo, :sym-cipher-algo :aes-gcm-128-v1})
                         ba-key))
         "Explicit 128-bit cipher")])))

(deftest _core-tampering
  (let [ba-aad (as-ba "authenticated public metadata")
        ba-key (impl/rand-ba 32)]
    (doseq [algo [:aes-gcm-128-v1 :aes-gcm-256-v1 :chacha20-poly1305-v1]
            embed-hmac? [true false]]
      (let [ba-enc (tempel/encrypt-with-symmetric-key ba-cnt ba-key
                     {:sym-cipher-algo algo, :embed-hmac? embed-hmac?, :ba-aad ba-aad})
            ba-bad (tamper-embedded-ba ba-enc ba-aad)]
        [(is (ba= ba-cnt (tempel/decrypt-with-symmetric-key ba-enc ba-key)))
         (is (throws?    (tempel/decrypt-with-symmetric-key ba-bad ba-key))
           "Tampered AAD rejected with and without an embedded HMAC")]))

    (doseq [[algo sig-algo] [[:rsa-1024     :sha-256-rsa]
                             [:rsa-1024     :sha-512-rsa]
                             [:rsa-2048     :sha-256-rsa-pss]
                             [:rsa-2048     :sha-512-rsa-pss]
                             [:ec-secp256r1 :sha-256-ecdsa]
                             [:ec-secp256r1 :sha-512-ecdsa]
                             [:ed25519      :ed25519]]]
      (let [kp        (impl/keypair-create algo)
            kc-pub    (-> (keys/keychain {:empty? true}) (keys/keychain-add-asymmetric-keypair kp)
                        tempel/keychain-freeze-public tempel/keychain-thaw-public)
            ba-cnt    (as-ba "authenticated signed content")
            ba-signed (tempel/sign ba-cnt kp {:ba-aad ba-aad, :sig-algo sig-algo})]
        [(is (ba= ba-cnt (tempel/signed ba-signed kp {:return :ba-content})))
         (is (ba= ba-cnt (tempel/signed ba-signed kc-pub {:return :ba-content})) "Serialized public key")
         (is (nil?       (tempel/signed (tamper-embedded-ba ba-signed ba-cnt) kp)) "Tampered content")
         (is (nil?       (tempel/signed (tamper-embedded-ba ba-signed ba-aad) kp)) "Tampered AAD")]))))

(deftest _core-ecdh
  (doseq [key-algo [:ec-secp256r1 :x25519]]
    (let [kc       #(keys/keychain {:only? true, :asymmetric-keypairs [key-algo]})
          pub      #(tempel/keychain-thaw-public (tempel/keychain-freeze-public %)) ; Serialization roundtrip
          receiver (kc)
          sender   (kc)
          other    (kc)
          ba-enc   (tempel/encrypt-with-2-keypairs ba-cnt (pub receiver) sender)]
      [(is (ba= ba-cnt (tempel/decrypt-with-2-keypairs ba-enc receiver (pub sender))))
       (is (throws?    (tempel/decrypt-with-2-keypairs ba-enc receiver (pub other)))  "Wrong sender")
       (is (throws?    (tempel/decrypt-with-2-keypairs ba-enc other    (pub sender))) "Wrong receiver")

       (let [;; Both have key ids #{"1" "2"}, but receiver uses "1" and sender "2"
             receiver (-> receiver (keys/keychain-add-asymmetric-keypair key-algo) (keys/keychain-update-priority "1" (constantly 9)))
             sender   (-> sender   (keys/keychain-add-asymmetric-keypair key-algo))
             ba-enc   (tempel/encrypt-with-2-keypairs ba-cnt (pub receiver) sender)]
         [(is (ba= ba-cnt (tempel/decrypt-with-2-keypairs ba-enc receiver (pub sender))) "As receiver")
          (is (ba= ba-cnt (tempel/decrypt-with-2-keypairs ba-enc sender (pub receiver))) "As sender")])

       (let [kp     (impl/keypair-create key-algo)
             ba-enc (tempel/encrypt-with-2-keypairs ba-cnt (pub receiver) kp)]
         (is (ba= ba-cnt (tempel/decrypt-with-2-keypairs ba-enc receiver
                           (pub (keys/keychain-add-asymmetric-keypair sender kp))))
           "Only receiver key id embedded, >1 sender keys"))])))

(deftest _core-keychains
  [(testing "Encryption with symmetric key, no embedded key ids"
     (let [kc1-prv (keys/keychain {:only? true, :symmetric-keys [:random :random :random :random]})
           kc1-pub (:keychain (pd (keys/keychain-encrypt kc1-prv {:password "pwd"})))
           kc2-prv (keys/keychain-remove kc1-prv "1")
           ck1-sym (get-in @kc1-prv ["1" :key-sym]) ; Manually select lowest-priority key

           ba-enc-named   (tempel/encrypt-with-symmetric-key (as-ba "cnt") ck1-sym {:embed-key-ids? true})
           ba-enc-unnamed (tempel/encrypt-with-symmetric-key (as-ba "cnt") ck1-sym {:embed-key-ids? false})]

       [(is  (= (kci kc1-prv) {:secret? true, :n-sym 4}))
        (is  (= (kci kc1-pub) {:secret? false}))
        (is  (= (get (pd ba-enc-named)   :key-id) "1"))
        (is  (= (get (pd ba-enc-unnamed) :key-id) nil))

        (is= (tempel/decrypt-with-symmetric-key ba-enc-unnamed ck1-sym {:return :_test}) {:cnt "cnt"}               "Try 1 -> succeed: exact key given")
        (is= (tempel/decrypt-with-symmetric-key ba-enc-unnamed kc1-prv {:return :_test}) {:cnt "cnt"}               "Try 4 -> succeed: must try all")
        (is= (tempel/decrypt-with-symmetric-key ba-enc-unnamed kc1-pub {:return :_test}) {:err {:key-type :sym}}    "Try 0 -> fail: no sym keys")
        (is= (tempel/decrypt-with-symmetric-key ba-enc-unnamed kc2-prv {:return :_test}) {:err {:num-keys-tried 3}} "Try 3 -> fail: relevant key removed")

        (is= (tempel/decrypt-with-symmetric-key ba-enc-named   ck1-sym {:return :_test}) {:cnt "cnt"}         "Try 1 -> succeed: exact key given")
        (is= (tempel/decrypt-with-symmetric-key ba-enc-named   kc1-prv {:return :_test}) {:cnt "cnt"}         "Try 1 -> succeed: exact key identified")
        (is= (tempel/decrypt-with-symmetric-key ba-enc-named   kc1-pub {:return :_test}) {:err {:key-id "1"}} "Try 0 -> fail: no sym keys")
        (is= (tempel/decrypt-with-symmetric-key ba-enc-named   kc2-prv {:return :_test}) {:err {:key-id "1"}} "Try 0 -> fail: exact key missing")]))

   (testing "Encryption with 1 keypair, no embedded key ids"
     (let [kc1-prv (keys/keychain {:only? true, :asymmetric-keypairs [:rsa-1024 :rsa-1024 :rsa-1024 :rsa-1024]})
           kc1-pub (:keychain (pd (keys/keychain-encrypt kc1-prv {:password "pwd"})))
           kc2-prv (keys/keychain-remove kc1-prv "1" {:keep-private? false})

           ck1-pub (get-in @kc1-pub ["1" :key-pub]) ; Manually select lowest-priority key
           ck1-prv (get-in @kc1-prv ["1" :key-prv])

           ba-enc-named   (tempel/encrypt-with-1-keypair (as-ba "cnt") ck1-pub {:embed-key-ids? true})
           ba-enc-unnamed (tempel/encrypt-with-1-keypair (as-ba "cnt") ck1-pub {:embed-key-ids? false})]

       [(is  (= (kci kc1-prv) {:secret? true, :n-prv 4, :n-pub 4}))
        (is  (= (kci kc1-pub) {:secret? false,          :n-pub 4}))
        (is  (= (get (pd ba-enc-named)   :key-id) "1"))
        (is  (= (get (pd ba-enc-unnamed) :key-id) nil))

        (is= (tempel/decrypt-with-1-keypair ba-enc-unnamed ck1-prv {:return :_test}) {:cnt "cnt"}               "Try 1 -> succeed: exact key given")
        (is= (tempel/decrypt-with-1-keypair ba-enc-unnamed kc1-prv {:return :_test}) {:cnt "cnt"}               "Try 4 -> succeed: must try all")
        (is= (tempel/decrypt-with-1-keypair ba-enc-unnamed kc1-pub {:return :_test}) {:err {:key-type :prv}}    "Try 0 -> fail: no private keys")
        (is= (tempel/decrypt-with-1-keypair ba-enc-unnamed kc2-prv {:return :_test}) {:err {:num-keys-tried 3}} "Try 3 -> fail: relevant key removed")

        (is= (tempel/decrypt-with-1-keypair ba-enc-named   ck1-prv {:return :_test}) {:cnt "cnt"}         "Try 1 -> succeed: exact key given")
        (is= (tempel/decrypt-with-1-keypair ba-enc-named   kc1-prv {:return :_test}) {:cnt "cnt"}         "Try 1 -> succeed: exact key identified")
        (is= (tempel/decrypt-with-1-keypair ba-enc-named   kc1-pub {:return :_test}) {:err {:key-id "1"}} "Try 0 -> fail: no private keys")
        (is= (tempel/decrypt-with-1-keypair ba-enc-named   kc2-prv {:return :_test}) {:err {:key-id "1"}} "Try 0 -> fail: exact key missing")]))])

(defn- strip-ehmac [^bytes ba]
  (let [n (- (alength ba) 34)] ; SHA-256 field (1 + 32 bytes), final reserved byte
    (bytes/ba-join
      (bytes/ba->sublen n ba)
      (bytes/with-out [out] 2
        (bytes/write-dynamic-ba out nil)
        (df/write-resv out)))))

(deftest _required-hmacs
  (let [key-sym (impl/rand-ba 32)
        kp-rsa  (impl/keypair-create :rsa-1024)
        kp-ec   (impl/keypair-create :ec-secp256r1)
        ba-cnt  (as-ba "Authenticated content")]

    [(testing "CBC cannot fall back to unauthenticated decryption"
       (doseq [[encrypt decrypt recover]
               [[#(tempel/encrypt-with-password      % "pwd"       %2) #(tempel/decrypt-with-password      % "pwd"       %2) #(tempel/decrypt-with-password      % nil     %2)]
                [#(tempel/encrypt-with-symmetric-key % key-sym     %2) #(tempel/decrypt-with-symmetric-key % key-sym     %2) #(tempel/decrypt-with-symmetric-key % nil     %2)]
                [#(tempel/encrypt-with-1-keypair     % kp-rsa      %2) #(tempel/decrypt-with-1-keypair     % kp-rsa      %2) #(tempel/decrypt-with-1-keypair     % nil     %2)]
                [#(tempel/encrypt-with-2-keypairs    % kp-ec kp-ec %2) #(tempel/decrypt-with-2-keypairs    % kp-ec kp-ec %2) #(tempel/decrypt-with-2-keypairs    % nil nil %2)]]]

         (let [ba (encrypt ba-cnt {:sym-cipher-algo :aes-cbc-128-v1-deprecated
                                   :pbkdf-nwf :ref-10-msecs :embed-hmac? false :backup-key kp-rsa})
               stripped (strip-ehmac ba)]

           [(is (ba= ba-cnt (decrypt ba {})))
            (is (throws? :ex-info "Missing HMAC" (decrypt stripped {})))
            (is (ba= ba-cnt (recover ba {:backup-key kp-rsa})))
            (is (throws? :ex-info "Missing HMAC" (recover stripped {:backup-key kp-rsa})))
            (is (throws? :ex-info "not both"     (decrypt ba       {:backup-key kp-rsa})))
            (is (ba= ba-cnt (decrypt stripped {:ignore-hmac? true})))])))

     (testing "Legacy CBC backup copy without an HMAC"
       (let [ba  (with-redefs [impl/ehmac-required? (constantly false)] ; Simulate legacy write
                   (tempel/encrypt-with-symmetric-key ba-cnt key-sym
                     {:sym-cipher-algo :aes-cbc-128-v1-deprecated, :backup-key kp-rsa
                      :hash-algo :sha-512})) ; 64-byte key forces hybrid (CBC) backup copy
             bad (aclone ^bytes ba)
             idx (- (alength bad) 2)
             recover #(tempel/decrypt-with-symmetric-key % nil {:backup-key kp-rsa, :backup-opts {:ignore-hmac? true}})]

         [(aset-byte bad idx (unchecked-byte (bit-xor 1 (aget bad idx)))) ; Tamper outer HMAC
          (is (throws? :ex-info "Missing HMAC in embedded" (tempel/decrypt-with-symmetric-key ba nil {:backup-key kp-rsa})))
          (is (ba= ba-cnt (recover ba)))
          (is (throws? :ex-info "Unexpected HMAC" (recover bad)) "Outer HMAC still checked")]))

     (testing "Public keychain tampering and HMAC removal"
       (let [kc (keys/keychain {:only? true :asymmetric-keypairs [kp-rsa]})
             ba (tempel/keychain-encrypt kc {:key-sym key-sym :embed-hmac? false})
             ba-pub (.getEncoded (.getPublic kp-rsa))
             stripped (strip-ehmac ba)
             bad (tamper-embedded-ba stripped ba-pub)]

         [(is (= kc (tempel/keychain-decrypt ba {:key-sym key-sym})))
          (is (nil? (tempel/keychain-decrypt (tamper-embedded-ba ba ba-pub) {:key-sym key-sym}))
            "Kept HMAC catches a modified public key")
          (is (throws? :ex-info "Missing HMAC" (tempel/keychain-decrypt stripped {:key-sym key-sym})))
          (is (throws? :ex-info "Missing HMAC" (tempel/keychain-decrypt bad      {:key-sym key-sym})))
          (is (= kc (tempel/keychain-decrypt stripped {:key-sym key-sym :ignore-hmac? true})))]))

     (testing "AEAD data without an HMAC is accepted unless `:require-hmac?`"
       (let [ba (tempel/encrypt-with-symmetric-key ba-cnt key-sym {:embed-hmac? false})]
         [(is (ba= ba-cnt (tempel/decrypt-with-symmetric-key ba key-sym)))
          (is (throws? :ex-info "Missing HMAC" (tempel/decrypt-with-symmetric-key ba key-sym {:require-hmac? true})))]))

     (testing "Global `:require-hmac?` allows HMAC-less inner (backup, keychain) envelopes"
       (binding [tempel/*config* (assoc tempel/*config* :require-hmac? true)]
         (let [kc (keys/keychain {:only? true :symmetric-keys [:random]})
               ba (tempel/encrypt-with-symmetric-key ba-cnt key-sym {:backup-key kp-rsa})]
           [(is (ba= ba-cnt (tempel/decrypt-with-symmetric-key ba nil {:backup-key kp-rsa})))
            (is (= kc (tempel/keychain-decrypt (tempel/keychain-encrypt kc {:key-pub kp-rsa}) {:key-prv kp-rsa})))
            (is (throws? :ex-info "Missing HMAC" (tempel/decrypt-with-symmetric-key (strip-ehmac ba) nil {:backup-key kp-rsa})))
            (is (throws? :ex-info "Missing HMAC"
                  (tempel/decrypt-with-1-keypair
                    (tempel/encrypt-with-1-keypair key-sym kp-rsa {:scheme :simple :embed-hmac? false}) kp-rsa))
              "Simple scheme has no HMAC")])))]))

(deftest _signature-hash-algos
  [(let [kp (impl/keypair-create :rsa-1024)]
     (doseq [hash-algo [:md5 :sha-1]]
       [(is (ba= (as-ba "cnt") (tempel/signed (tempel/sign (as-ba "cnt") kp {:hash-algo hash-algo}) kp {:return :ba-content}))
          "Weak hash algos are upgraded when signing")
        (let [ba-legacy (with-redefs [tempel/signature-hash-algo  identity ; Simulate old envelope
                                      tempel/signature-hash-algo! (fn [_])]
                          (tempel/sign (as-ba "cnt") kp {:hash-algo hash-algo}))]
          (is (throws? :ex-info "Signatures require" (tempel/signed ba-legacy kp))))]))])

(deftest _untrusted-envelopes
  (testing "Oversized field lengths fail before allocation"
    (let [ba (bytes/with-out [out] 10
               (df/write-head out)
               (df/write-kid out :envelope :encrypted-with-password-v1)
               (df/write-flags out nil nil)
               (bytes/write-dynamic-uint out Integer/MAX_VALUE))]
      [(is (throws? java.io.EOFException (tempel/public-data ba)))
       (is (throws? java.io.EOFException (tempel/decrypt-with-password ba "pwd")))]))
  (testing "Public keychains cannot contain secret keys"
    (let [kc (keys/keychain {:only? true :symmetric-keys [:random]})
          ba (aclone ^bytes (:ba-kc-prv (keys/keychain-freeze kc)))]
      (aset-byte ba 3 (aget ^bytes (tempel/keychain-freeze-public kc) 3))
      (is (throws? :ex-info "Non-public key" (tempel/keychain-thaw-public ba))))))

(deftest _pbkdf-cost-limit
  (let [opts {:pbkdf-algo :pbkdf2-hmac-sha-256-v1 :pbkdf-nwf :ref-50-msecs}
        ba  (tempel/encrypt-with-password (as-ba "cnt") "pwd" opts)
        kc  (keys/keychain {:empty? true})
        ekc (tempel/keychain-encrypt kc (assoc opts :password "pwd"))]
    [(is (throws? :ex-info "exceeds configured limit" (tempel/decrypt-with-password ba "pwd"       {:pbkdf-nwf-max :ref-10-msecs})))
     (is (throws? :ex-info "exceeds configured limit" (tempel/keychain-decrypt ekc {:password "pwd" :pbkdf-nwf-max :ref-10-msecs})))
     (is (throws? :ex-info "must be a keyword"       (tempel/decrypt-with-password ba "pwd" {:pbkdf-nwf-max 1000})))
     (is (= {:cnt "cnt"} (tempel/decrypt-with-password ba "pwd" {:pbkdf-nwf-max :ref-50-msecs :return :_test})))
     (is (= kc (tempel/keychain-decrypt ekc    {:password "pwd"  :pbkdf-nwf-max :ref-50-msecs})))
     (let [kp (impl/keypair-create :rsa-1024)
           ba (tempel/encrypt-with-password (as-ba "cnt") "pwd" (assoc opts :backup-key kp))]
       (is (= {:cnt "cnt"} (tempel/decrypt-with-password ba nil {:backup-key kp :pbkdf-nwf-max :ref-10-msecs :return :_test}))
         "Limit doesn't apply to backup recovery (no stretching)"))]))

(deftest _backup-key-opts
  (testing "Global `:backup-key` doesn't recurse into the backup copy"
    (let [key-sym (impl/rand-ba 32)
          kp-rsa  (impl/keypair-create :rsa-1024)
          ba-cnt  (as-ba "cnt")
          config  (assoc tempel/*config* :backup-key kp-rsa :backup-opts {:backup-key kp-rsa} :ba-akm (as-ba "global akm"))
          ba      (binding [tempel/*config* config] (tempel/encrypt-with-symmetric-key ba-cnt key-sym))]
      [(is (ba= ba-cnt (binding [tempel/*config* config] (tempel/decrypt-with-symmetric-key ba nil {:backup-key kp-rsa}))))
       (is (throws? :ex-info "Failed to decrypt embedded backup key"
             (tempel/decrypt-with-symmetric-key ba nil {:backup-key kp-rsa}))
         "Backup copy inherits global AKM")]))

  (testing "Backup key used only when in call opts, without primary key"
    (let [kp-rsa (impl/keypair-create :rsa-1024)
          kc     (keys/keychain {:only? true :symmetric-keys [:random]})]
      (binding [tempel/*config* (assoc tempel/*config* :backup-key kp-rsa :pbkdf-nwf :ref-10-msecs)]
        (let [ekc (tempel/keychain-encrypt kc {:password "pwd"})]
          [(is (= kc (tempel/keychain-decrypt ekc {:password "pwd"})))
           (is (= kc (tempel/keychain-decrypt ekc {:backup-key kp-rsa})))
           (is (nil?  (tempel/keychain-decrypt ekc {:password "!pwd"})) "Global backup key can't bypass password")
           (is (throws? :ex-info "Must provide" (tempel/keychain-decrypt ekc {})) "Global backup key can't recover")
           (is (throws? :ex-info "not both"     (tempel/keychain-decrypt ekc {:password "pwd" :backup-key kp-rsa})))
           (is (throws? :ex-info "backup key support"
                 (tempel/decrypt-with-password
                   (tempel/encrypt-with-password ba-cnt "pwd" {:backup-key nil}) nil {:backup-key kp-rsa})))])))))

(deftest _keychain-encrypt-key-pub
  (let [kc     (keys/keychain {:only? true :symmetric-keys [:random]})
        kp     (impl/keypair-create :rsa-1024)
        kp2    (impl/keypair-create :rsa-1024)
        ba-akm (as-ba "akm")
        ekc    (tempel/keychain-encrypt kc {:key-pub kp :ba-akm ba-akm})]
    [(is (= kc (tempel/keychain-decrypt ekc {:key-prv kp  :ba-akm ba-akm})))
     (is (nil?  (tempel/keychain-decrypt ekc {:key-prv kp})) "Missing AKM")
     (is (nil?  (tempel/keychain-decrypt ekc {:key-prv kp2 :ba-akm ba-akm})) "Wrong key")
     (is (nil?  (tempel/keychain-decrypt (tempel/keychain-encrypt kc {:password "pwd"}) {:key-prv kp})) "Not pub-encrypted")
     (is (throws? :ex-info "more than one" (tempel/keychain-encrypt kc {:key-pub kp :password "pwd"})))
     (let [ekc (binding [tempel/*config* (assoc tempel/*config* :ba-akm ba-akm)] (tempel/keychain-encrypt kc {:key-pub kp}))]
       (is (= kc (tempel/keychain-decrypt ekc {:key-prv kp :ba-akm ba-akm})) "Global AKM applies once"))]))

(deftest _keychain-private-roundtrip
  (let [kc (keys/keychain {:only? true, :asymmetric-keypairs [:x25519 :ed25519]})
        k  (impl/rand-ba 32)
        rt (tempel/keychain-decrypt (tempel/keychain-encrypt kc {:key-sym k}) {:key-sym k})]
    [(is (= kc rt))
     (is (ba= ba-cnt (tempel/signed (tempel/sign ba-cnt rt) kc {:return :ba-content})))
     (is (ba= ba-cnt (tempel/decrypt-with-2-keypairs (tempel/encrypt-with-2-keypairs ba-cnt kc kc) rt rt)))]))

(deftest _core-ecies-x25519
  (let [kc      (keys/keychain {:only? true, :asymmetric-keypairs [:x25519]})
        kc-pub  (tempel/keychain-thaw-public (tempel/keychain-freeze-public kc))
        kc-sym  (keys/keychain {:only? true, :symmetric-keys [:random]})
        ba-enc  (tempel/encrypt-with-1-keypair ba-cnt kc-pub {:ba-aad ba-aad :ba-akm ba-akm :backup-key kc-pub})
        low-pub (.generatePublic (java.security.KeyFactory/getInstance "XDH")
                  (java.security.spec.XECPublicKeySpec. java.security.spec.NamedParameterSpec/X25519 BigInteger/ZERO))]
    [(is (= (tempel/decrypt-with-1-keypair ba-enc kc {:ba-akm ba-akm :return :_test}) {:aad "aad" :cnt "cnt"}) "Hybrid")
     (is (= (tempel/decrypt-with-1-keypair ba-enc nil {:backup-key kc :return :_test}) {:aad "aad" :cnt "cnt"}) "Backup (simple)")
     (is (= kc-sym (tempel/keychain-decrypt (tempel/keychain-encrypt kc-sym {:key-pub kc-pub}) {:key-prv kc})) "Keychain :key-pub")
     (is (throws? (tempel/encrypt-with-1-keypair ba-cnt low-pub)) "Low-order public key")
     (let [kp-rsa (impl/keypair-create :rsa-1024)
           ba-enc (tempel/encrypt-with-1-keypair ba-cnt kp-rsa {:backup-key kc-pub :asym-cipher-algo :rsa-oaep-sha-256-mgf1})]
       (is (ba= ba-cnt (tempel/decrypt-with-1-keypair ba-enc nil {:backup-key kc})) "Mixed RSA + X25519 backup"))]))

(deftest _keychain-decrypt-errors
  (is (nil? (tempel/keychain-decrypt (tempel/keychain-encrypt (keys/keychain classical) {:key-sym (as-ba 32)}) {:password "pwd"}))
    "Password given for keychain encrypted with key")

  (when-not pbkdf/have-dep-pbkdf-scrypt?
    (let [ekc-scrypt (.decode (java.util.Base64/getDecoder) "VFBMBoEBgItUUEwIgICAAIAAgICAAwECgAqAgJDQVhucxtypTb1Wv0YHhCw3xVhezQAdy4kKVASq2fovVnfTln7FcijJMZwjdCCSdhmFxKULYadaEAlj4Qm5USkeeEySnrInWaOU8Cy0wrVePtxD2f6WboCAoBgK7tsQOrGKKBZ1wLuknK2D59u+2x+f9Yp+1ISoVBmagA==")]
      (is (throws? :ex-info "Missing optional dependency" (tempel/keychain-decrypt ekc-scrypt {:password "pwd"}))
        "Missing dependency isn't reported as a bad password"))))

(deftest _fixed-envelopes ; Guard against accidental format changes, never regenerate these
  (let [b64  #(.decode (java.util.Base64/getDecoder) ^String %)
        fx
        {:kc-a        "VFBMBoEBgH6B5VRQTAiAgIACgACBMgICgAEiMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCtFqHW7gTna92kQddCe3VmuEnAnCpj5nKAlgqs257mfLdGPFcw3q5d+w2GCc2v0TU+w7CuZ7+NdNBpnOPICpMnx7jpkNFOxB+nkW4N+lXUwJtZEYgPswmDwiES+C8HrhWuBDvjl0ENnPRlihLY54muubWQuBn/pQqJ2Tzl7KqDqQIDAQABgTMCBoACfoEoMIIBJDCBmQYJKoZIhvcNAQMBMIGLAoGBAP//////////yQ/aoiFowjTExmKLgNwc0SkCTgiKZ8x0Agu+pjsTmyJRSgh5jjQE3e+VGbPNOkMbMCsKbfJfFDdP4TVtbVHCReSFtXZiXn7G9ExC6aY37WsL/1y29Aa37e44a/taiZ+lrp8kEXxLH+ZJKGZR7OZTgf//////////AgECAgIAoAOBhQACgYEAojf7fJ+xwqj8QrNmKKYJzES5LVD6yktB82OrR6SQzNte8+Owex2NQyBdXRLDruC3FCAVR1JHSC2155R2kqswqXTDjSW2kQrWFPHhUfgAqjKc6o4KSJeDpFrhNqNp+PfEIuMnIdZVMJgc+yU8E+qSixs/GTuqSLV+glAXdTuklhmAgIADAQGAAIDpVFBMBIANgTEC3qwwKjAFBgMrZW4DIQDyhxwFTQQe0Jl3e7pnZuU1Oz491M4dU0uonhJsOBqWCrAzhkNJg6IFYijYyywGJyeC43QWRR4lEuCaoOpyT3r51CJx87WbrVbEpVGqGV7lTkCAkBUOW0oreVrEijD/Y99IUB9+g430OG0qFTHJ2QIL1elCE+XenrBUDhimu7Mkyb1mwuJzvP+NXzSBAWC/380xmU92wakIcD+I50bNxQsKNNnrho4FzHZgX+8m+k13TJM8C4Mu+Ig7uZPVo6+picpJnSW27LHAMFl3X/FcJiBomz4rICuoGyUMqnG9Yy+SbbXTeCRTY1NVDXg0VjSpc3InRvS9rXHPtXebYFR3G242et2IYGkkziXZlCTxaHa21dm829NVHAFZF01RORAtC4SXeFLEc5UWPkyoKaRHr0278yY2VJ++3f1L8AhCF0md5E6rsWpj+TFdf3RjU0+HDtxC7GwDREPqhfclJOA6dKtsGlJWMzohOxzXD40wrVNOG8dQVSzS37T73RnuxRzzAOUWFXT/vlQ2gmSdseHzXku01xwpT93ulxxNllVRyszOvFCe8I9y7AzW20ctwIJSNGKl6ooXiMPjH0N38j7WJKfr2F7bONyenYA5EPOMKzEuc2ZzoQi2qaAVYRPHkDKGf+3/MPOlezblg4O91tkfcLq283I94kyGkkwDEvhjCF6jTlBxjKZ70LU0TaI28vu/vng1pXLFB2o2lGIjPXrxncoPIk+SaxtrqK9Ln/kWGGUFrVCmPd6I7dLPWeTCE4MA2oivlHcwGa1HQ/I9ziE693MkflD4FUr1ir7sKAoBXwGJmdBtnOeTQNrMwXHX4BBvnRWETfXjzxlfNLP1H1kzMXAGPJ7IlZ8BfYWcauGa7U7ggQGO0Holm6GcmR7wygiOLZ7YxYRoO7OJZaVLFQSuGppODD9bbkuBwg1eAew0WxZdvcrGhCzSryfpzSmh3hvkD7yW8jJXdtAoh+jdGrsgxLJhP/9x8knucCiMzuFhqPp7bRK5aiBCjEChx1+tj3aXbtjGyadznD19grhF4NPHk4I1ZtEzMxaKjUnutyQoB0vMtedQRYy13CEMbk44NK4k7YVqia4Bf28Q2i1kOLJkcPrSB4i8bxrO1NVSl9VvdD22yASmryzw2+J/qpZFzWQHuz6ImgUkLLG6Yln/RExh+diL7Ta/OaTku0u3HdwJAOCFO/XPsaj1/NHPg1EC6HZ9L5JSdjmUZ4trzW9cKUWBJyGkdU0Tm37Vv8rnSXl0eQEf88DL4LY+Kv5aLoRkyWGDBpNaVlFhkQ4HeBe1Y0wRxn9rlTpQkLcsNWjN0SZvzJI4XNonOPzE4kM2yAsig/rj48kkm7OAgKCpB0jx2rRMH3XP8VT6h+yq7dz3dCr3Y+fly+1rQIVVEYA="
         :kc-b        "VFBMBoEBgPFUUEwIgICAAoAAgTECDYAArDAqMAUGAytlbgMhANy/+psHE6oCLaeQDzAXWTPFwaFLQ5NZy93hfxBeIwJogTICDoABrDAqMAUGAytlcAMhAHvMcN5qS4CwNX4a7LeeOsSM+NaEWX31uwUtHbutjExHgICAAwEBgACAgJDkYs7R+R2hIQc6QL32gtKADNB8n556V34i8keCE9AB01vilbyxVtZzkdzm1xmw4ZmJzI8qJ05IAox6MZqFOPTeOKC1cw4J4P7MfLSUKD+8LEeBoceLmJ2sDWVRJPqQ+QPGAwGYOoZMBCAZSDKIr9T/Nca/8WIyZhPB06QhI3ZC0/uc5KyyifTyB20sKWgOb48xiCtW/zT0p2fXlnYKgICg5vpQC1n8AtuSpVnjwQIPw9F6kuVkLs1X6RI2ntmnRKSA"
         :pwd         "VFBMAoEBg2FhZAMBAYAGgJCVhcwKm1aCU90UfbSmPl6Wk5lJLvAyzJ8An7+1K55a2b2uw6mAgKDAPIOTEMZgXuobMOIsA6QO3V4ZdMBd5jlJ4IedUTSSxIA="
         :sym         "VFBMAYEBg2FhZIExAwGQazW4RfRrZecZB+4OVarCZJM6Be3fAE5bwT+NYCj22nX+ItRogICgh6owb9DhuGOaD0/c0m+9tR52+C5cW79MGTDDyW9+NgOA"
         :1kp-rsa     "VFBMA4EBg2FhZAKBMgMBAZDFRU+myrWA6hQFnwYqgFkpk2SoqrN+og90kwJmrl1jmmP2TfgAc4hIRsfOR/iaK3YY+aFgDYAc5F9g7AK0ocxZTLmWFEArsozLt/Gs/qpm6NzslemsfoZ0fXVptXhazbS4G6QJ/6/A8UBCpc/GnHhmnajlZijaErsMiEufkw6sgNzuptUu5k3YumUFXXtZF9b8dynYCJTFVBQOxZBDmb1UKxx95+qAgKDePOpeA92M987opQLwbrIDZknNCoddJ6+9XUWgeNfd/4A="
         :1kp-x25519  "VFBMA4EBgA2BMQMBApB8MqNNGpwnhTvSpIF9j5+1kyqbQcNtR1RRLGYagqQPAaJOYY3OrDAqMAUGAytlbgMhAP77u+qyJaWV6pE8+OtfW1/V8YWv3y00QRMYI3tvUaRDoGtNnj293u9Wc7xY6PyESR8rhPKh3SHNEdVUjaC4XopqgICgry5hyOmHijZPjOKFZsaRs4w/oGHxqiaFl28VtUzknlKA"
         :2kp-dh      "VFBMBYEBg2FhZAaBM4EzAwEBkHf5Bvize0qXVoEiTWMJ1PmTeT7IBpaAmTQznm3snDesg6Q/xoCAoIesa6kL8SFk90cNmG9lqu4xOYOUemMnbbeAsGxEb0pPgA=="
         :2kp-x25519  "VFBMBYEBg2FhZA2BMYExAwMBkAYJ6m7MjNipWMonXs9OS0iTm6cRF6D/B8gZbiPJSz6r5rsqGICAoPLYcbQeIVSWXl8l59SkbddgBoo06IG6RHbrlw5WG+3hgA=="
         :sig-rsa     "VFBMCYCDYWFkAoEyg2NudAMBAFXvYQ+JYnsd3aGlmEICSG+0uou2XqXUMgGRnrib4tjcidIXPtiYMr60BaWTV/fYxS7asMyThlhlmy61og+7xL2OsArHeA89/o8H962Fhnhw9UHKWQTdQ7Tse+WeuNoDw7YMmWvneWLP4NVmFEJlcGw0mx8xWHkc6VZ9IyMh0P76gA=="
         :sig-ed25519 "VFBMCYCDYWFkDoEyg2NudAMIwHb0/F8fWqWwv7rgksNoXij5uS9LhL+sCLh+fwy0sqcd98UghTMmNPFRxi6Udr7tQ51yrM39e+1tsXzkQk+dDgqA"}

        kc-b (tempel/keychain-decrypt (b64 (:kc-b fx)) {:key-sym (byte-array (range 32))})
        kc-a (tempel/keychain-decrypt (b64 (:kc-a fx)) {:key-prv kc-b})
        opts {:ba-akm ba-akm :return :_test}
        exp  {:aad "aad" :cnt "cnt"}]

    [(is (= (tempel/decrypt-with-password      (b64 (:pwd         fx)) "pwd"     opts) exp) "Password")
     (is (= (tempel/decrypt-with-symmetric-key (b64 (:sym         fx)) kc-a      opts) exp) "Symmetric key")
     (is (= (tempel/decrypt-with-1-keypair     (b64 (:1kp-rsa     fx)) kc-a      opts) exp) "1 keypair: RSA (hybrid)")
     (is (= (tempel/decrypt-with-1-keypair     (b64 (:1kp-x25519  fx)) kc-b {:return :_test}) {:cnt "cnt"}) "1 keypair: X25519 (simple)")
     (is (= (tempel/decrypt-with-2-keypairs    (b64 (:2kp-dh      fx)) kc-a kc-a opts) exp) "2 keypairs: DH")
     (is (= (tempel/decrypt-with-2-keypairs    (b64 (:2kp-x25519  fx)) kc-b kc-b opts) exp) "2 keypairs: X25519")
     (is (= (tempel/signed                     (b64 (:sig-rsa     fx)) kc-a      opts) exp) "Signature: RSA")
     (is (= (tempel/signed                     (b64 (:sig-ed25519 fx)) kc-b      opts) exp) "Signature: Ed25519")]))

(deftest _signed-with-2-keypairs
  (let [kc    #(keys/keychain {:only? true, :asymmetric-keypairs %})
        pub   #(tempel/keychain-thaw-public (tempel/keychain-freeze-public %))
        fp    #(impl/hash-ba-concat :sha-512 (.getEncoded ^java.security.PublicKey (:key-pub @(get-in @% ["1" :key-pub]))))
        enc   (fn [from to & [opts]] (tempel/encrypt-signed-with-2-keypairs ba-cnt (merge {:from from, :to to, :ba-aad ba-aad, :ba-akm ba-akm} opts)))
        dec   (fn [ba opts] (tempel/decrypt-signed-with-2-keypairs ba (merge {:ba-akm ba-akm, :return :_test} opts)))
        ok    {:cnt "cnt", :aad "aad"}
        forge ; Envelope with sender's genuine signature over transcript args altered by `f`:
        ;; [sig-algo signer receiver sender-copy sender-key-id key1 header cnt]
        (fn [f & enc-args]
          (let [transcript @#'tempel/signed-transcript]
            (with-redefs-fn {#'tempel/signed-transcript (fn [& args] (apply transcript (f (vec args))))}
              #(apply enc enc-args))))]

    (doseq [algos [[:rsa-1024] [:x25519 :ed25519]]]
      (let [[alice bob carol] (repeatedly 3 #(kc algos))
            ba-enc   (enc alice (pub bob))
            as-bob   (fn [ba & [opts]] (dec ba (merge {:as-receiver bob, :from (pub alice)} opts)))
            as-alice (fn [ba & [opts]] (dec ba (merge {:as-sender alice} opts)))]

        [(is (= ok (as-bob   ba-enc)))
         (is (= ok (as-alice ba-enc)) "Sender's copy")
         (is (= ok (as-alice ba-enc {:to (pub bob)})) "Sender's copy, expected receiver")
         (is (ba= ba-aad (as-bob ba-enc {:return :ba-aad})) "Verified AAD")
         (is (= (pd ba-enc) {:kind :encrypted-signed-with-2-keypairs, :version 1, :key-algo (first algos),
                             :receiver-key-id "1", :has-hmac? true, :sender-readable? true, :aad "aad"})
           "No public sender key id")

         (is (throws? :ex-info "Failed to verify"  (as-bob   ba-enc {:from (pub carol)})) "Wrong sender")
         (is (throws? :ex-info "Failed to verify"  (as-alice ba-enc {:to   (pub carol)})) "Wrong receiver, as sender")
         (is (throws? :ex-info "Failed to decrypt" (dec ba-enc {:as-receiver carol, :from (pub alice)})) "Wrong receiver")
         (is (throws? :ex-info "Failed to decrypt" (dec ba-enc {:as-sender    carol})) "Wrong sender, as sender")
         (is (throws? :ex-info "Failed to decrypt" (as-bob   ba-enc {:ba-akm nil})) "Missing AKM")
         (is (throws? :ex-info "Failed to decrypt" (as-alice ba-enc {:ba-akm nil})) "Missing AKM, as sender")

         (testing "Signature binds receiver, sender's copy, sender key id, and envelope" ; AKM: see compat tests
           (let [backup (kc algos)
                 id     (as-ba (:key-id @(keys/get-ckeys-sig alice)))]
             (doseq [[i f opts] [[2 (constantly (fp carol))]
                                 [3 (constantly (fp carol))]
                                 [4 (constantly (as-ba "x"))]                  ; Changed sender key id
                                 [4 (constantly id) {:embed-key-ids? false}]   ; Stripped sender key id
                                 [6 #(bytes/ba-join % (byte-array 1))]]]
               (let [ba (forge #(update % i f) alice (pub bob) (assoc opts :backup-key (pub backup)))]
                 (is (throws? :ex-info "Failed to verify" (as-bob   ba)) (str i))
                 (is (throws? :ex-info "Failed to verify" (as-alice ba)) (str i))
                 (is (throws? :ex-info "Failed to verify" (dec ba {:backup-key backup, :from (pub alice), :to (pub bob), :ba-akm nil})) (str i))))))]))

    (let [[alice bob carol] (repeatedly 3 #(kc [:rsa-1024]))
          ba-enc (enc alice (pub bob))]

      [(testing "Strict envelope type and roles"
         [(is (throws? :ex-info "Unexpected Tempel identifier" (dec (tempel/encrypt-with-1-keypair ba-cnt (pub bob)) {:as-receiver bob, :from (pub alice)})) "Unsigned")
          (is (throws? :ex-info "Unexpected Tempel identifier" (tempel/decrypt-with-1-keypair ba-enc bob)))
          (is (throws? :ex-info "Missing HMAC: always required for signed" (dec (strip-ehmac ba-enc) {:as-receiver bob, :from (pub alice)})))
          (is (throws? :ex-info "trailing data" (dec (bytes/ba-join ba-enc (byte-array 1)) {:as-receiver bob, :from (pub alice)})))
          (doseq [opts [{} {:as-receiver bob} {:as-sender alice, :from (pub alice)} {:backup-key bob, :from (pub alice)}
                        {:as-receiver bob, :from (pub alice), :to (pub bob)}
                        {:as-receiver bob, :from (pub alice), :sender-read-key alice}
                        {:as-receiver bob, :from (pub alice), :as-sender alice}]]
            (is (throws? :ex-info "exactly one of" (dec ba-enc opts)) (str (vec (keys opts)))))
          (is (throws? :ex-info "Must provide" (tempel/encrypt-signed-with-2-keypairs ba-cnt {:from alice})))])

       (testing "Sender's copy"
         (let [[ed x] (map impl/keypair-create [:ed25519 :x25519])
               ba-no  (enc alice (pub bob) {:sender-readable? false})
               other  (kc [:rsa-1024])]
           [(is (= ok (dec ba-no {:as-receiver bob, :from (pub alice)})))
            (is (nil? (:sender-readable? (pd ba-no))))
            (is (throws? :ex-info "isn't sender-readable" (dec ba-no {:as-sender alice})))
            (is (throws? :ex-info "contradicts" (enc alice (pub bob) {:sender-readable? false, :sender-read-key (pub alice)})))
            (is (throws? :ex-info "must be true or false" (enc alice (pub bob) {:sender-readable? nil})))
            (is (throws? :ex-info "Sender-readable output needs" (enc ed (pub bob))) "Never omitted implicitly")
            (is (= ok (dec (enc ed (pub bob) {:sender-read-key (.getPublic ^java.security.KeyPair x)}) {:as-sender ed, :sender-read-key x})) "Direct keys")
            (let [ba (enc alice (pub bob) {:sender-read-key (pub other)})]
              [(is (= ok (dec ba {:as-sender alice, :sender-read-key other})) "Separate `KeyChain`")
               (is (throws? :ex-info "Failed to decrypt" (dec ba {:as-sender alice})))])
            (let [from (keys/keychain-add-asymmetric-keypair (kc [:ed25519]) {:key-algo :x25519, :key-pub (.getPublic ^java.security.KeyPair x)})]
              (is (= ok (dec (enc from (pub bob)) {:as-sender from, :sender-read-key x})) "Public key in `:from`, private elsewhere"))
            (testing "Invalid overrides never fall back"
              [(is (throws? :ex-info "Sender-readable output needs" (enc alice (pub bob) {:sender-read-key false})))
               (is (throws? (dec ba-enc {:as-sender alice, :sender-read-key false})))
               (is (throws? (dec ba-enc {:as-sender alice, :to false})))])]))

       (testing "Keys"
         (let [kp (impl/keypair-create :rsa-1024)]
           [(is (= ok (dec (enc kp kp) {:as-receiver kp, :from kp})) "`KeyPair`s")
            (is (= ok (dec (enc kp kp) {:as-sender    kp})) "`KeyPair`s")
            (is (= ok (dec (enc (get @alice "1") (pub bob)) {:as-receiver (get @bob "1"), :from (pub alice)})) "`KeyChain` entries")
            (is (throws? :ex-info "needs its public key" (enc (.getPrivate kp) (pub bob))))
            (is (throws? :ex-info "needs its public key" (dec (enc alice kp) {:as-receiver (.getPrivate kp), :from (pub alice)})))
            (let [retire #(keys/keychain-remove (keys/keychain-add-asymmetric-keypair % :rsa-1024) "2")] ; Private-only top entry
              [(is (= ok (dec (enc alice (pub bob) {:embed-key-ids? false}) {:as-receiver (retire bob), :from (pub alice)})) "Retired entries skipped by readers")
               (is (throws? :ex-info "Signing key `2` needs its public key" (enc (retire alice) (pub bob))) "Never signs with a lower-priority key")])
            (let [rotate #(keys/keychain-add-asymmetric-keypair % :rsa-1024)
                  ba-enc (enc alice (pub bob) {:embed-key-ids? false})]
              [(is (= ok (dec ba-enc {:as-receiver (rotate bob), :from (pub (rotate alice))})) "Rotated keys, no key ids")
               (is (= ok (dec ba-enc {:as-sender    (rotate alice), :to (pub (rotate bob))})) "Rotated keys, as sender")
               (is (= (pd ba-enc) {:kind :encrypted-signed-with-2-keypairs, :version 1, :key-algo :rsa-1024,
                                   :has-hmac? true, :sender-readable? true, :aad "aad"}))])]))

       (testing "Backup key"
         (let [backup  (kc [:rsa-1024])
               ba-enc  (enc alice (pub bob) {:backup-key (pub backup)})
               recover #(dec ba-enc (merge {:backup-key backup, :from (pub alice), :to (pub bob), :ba-akm nil} %))]
           [(is (= ok (recover {})) "Without per-call AKM")
            (is (throws? :ex-info "Failed to verify" (recover {:from (pub carol)})) "Wrong sender")
            (is (throws? :ex-info "Failed to verify" (recover {:to   (pub carol)})) "Wrong receiver")
            (binding [tempel/*config* (assoc tempel/*config* :backup-key (pub backup))]
              [(is (:has-backup-key? (pd (enc alice (pub bob)))) "Global backup key")
               (is (= ok (dec ba-enc {:as-receiver bob, :from (pub alice)})) "Ignored when decrypting")
               (is (= ok (dec ba-enc {:as-sender alice}))                    "Ignored when decrypting")])]))

       (testing "EC sender identity is independent of SPKI encoding"
         (let [kp  (impl/keypair-create :ec-secp256r1)
               std ^java.security.interfaces.ECPublicKey (.getPublic kp)
               ec-pub ; Same key as `std`, with given encoding and params
               (fn [ba params]
                 (reify java.security.interfaces.ECPublicKey
                   (getAlgorithm [_] "EC")
                   (getFormat    [_] "X.509")
                   (getEncoded   [_] ba)
                   (getW         [_] (.getW std))
                   (getParams    [_] params)))

               compressed ; Valid DER SPKI with compressed point, as some providers produce
               (ec-pub
                 (.parseHex (java.util.HexFormat/of)
                   (format "3039301306072a8648ce3d020106082a8648ce3d030107032200%02x%064x"
                     (if (.testBit (.getAffineY (.getW std)) 0) 3 2) (.getAffineX (.getW std))))
                 (.getParams std))
               enc-ec #(enc % (pub bob) {:sender-readable? false})] ; EC keys can't encrypt

           [(is (= ok (dec (enc-ec kp) {:as-receiver bob, :from compressed})))
            (is (= ok (dec (enc-ec (java.security.KeyPair. compressed (.getPrivate kp))) {:as-receiver bob, :from std})))
            (is (throws? :ex-info "Unexpected EC public key"
                  (let [p (.getParams std)]
                    (enc-ec (java.security.KeyPair. (ec-pub (.getEncoded std) (java.security.spec.ECParameterSpec. (.getCurve p) (.getGenerator p) (.getOrder p) 2))
                           (.getPrivate kp)))))
              "Mismatched domain parameters")
            (when-let [sun-ec (java.security.Security/getProvider "SunEC")]
              (let [gen (java.security.KeyPairGenerator/getInstance "EC" sun-ec)]
                (doseq [curve ["secp256r1" "secp384r1" "secp521r1"]]
                  (.initialize gen (java.security.spec.ECGenParameterSpec. curve))
                  (let [k (.getPublic (.generateKeyPair gen))]
                    (is (ba= (impl/ec-pub-spki k) (.getEncoded k)) "Matches standard uncompressed encoding")))))]))])))

(deftest _wrap-roles
  (let [roles  [:message :signed-receiver :signed-sender :signed-backup] ; :message as all older roles for RSA and X25519
        ba-key (impl/rand-ba 32)]

    (testing "Wrap only unwraps with its role"
      (doseq [key-algo [:rsa-1024 :x25519]
              :let [kp   (impl/keypair-create key-algo)
                    asym (:asym-cipher-algo (impl/key-algo-info key-algo))]
              r1 roles, r2 roles]
        (let [ba-wrapped (impl/encrypt-asymmetric asym key-algo (.getPublic kp) ba-key r1)
              unwrap     #(impl/decrypt-asymmetric asym key-algo (.getPrivate kp) ba-wrapped r2)]
          (if (= r1 r2)
            (is (ba= ba-key (unwrap)))
            (is (throws? (unwrap)) (str [key-algo r1 r2]))))))

    (testing "Signed backup copy isn't ordinary data"
      (doseq [key-algo [:rsa-1024 :x25519]]
        (let [kc     #(keys/keychain {:only? true, :asymmetric-keypairs [%]})
              backup (kc key-algo)
              copy_  (volatile! nil)
              f      keys/get-backup-key-for-encryption]
          (with-redefs [keys/get-backup-key-for-encryption (fn [& args] (vreset! copy_ (apply f args)))]
            (tempel/encrypt-signed-with-2-keypairs ba-cnt {:from (kc :rsa-1024), :to (kc :rsa-1024), :backup-key backup}))
          (is (throws? :ex-info "Failed to decrypt" (tempel/decrypt-with-1-keypair @copy_ backup)) (str key-algo)))))))

(deftest _with-min-runtime
  (let [ms 1]
    [(is (= :ok (tempel/with-min-runtime ms :ok)) "Non-literal duration")
     (is (throws? (tempel/with-min-runtime (- ms) :ok)))]))
