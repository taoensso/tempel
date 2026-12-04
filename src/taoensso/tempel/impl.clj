(ns ^:no-doc taoensso.tempel.impl
  "Private ns, implementation detail.
  Low level cryptography stuff.

  Notes:
    - These low-level utils should use minimal/zero envelope data!
    - For JVM crypto algorithm names, Ref.
      <https://docs.oracle.com/en/java/javase/11/docs/specs/security/standard-names.html>,
      <https://docs.oracle.com/en/java/javase/18/docs/specs/security/standard-names.html>, etc."

  (:refer-clojure :exclude [rand-nth])
  (:require
   [taoensso.truss :as truss :refer [have have?]]
   [taoensso.tempel.df    :as df]
   [taoensso.encore       :as enc]
   [taoensso.encore.bytes :as bytes :refer [as-ba]]))

(comment
  (remove-ns 'taoensso.tempel.impl)
  (:api (enc/interns-overview)))

;; TODO Consider :symmetric-<nbits> key-algo, etc.
;; Benefits not currently worth the user-side complexity so we instead
;; just default to max (256)

;;;; IDs
;;
;; ✓ pbkdf-kit        - #{:scrypt-r8p1-v1 :pbkdf2-hmac-sha-256-v1 :sha-512-v1-deprecated}
;; ✓ sym-cipher-kit   - #{:aes-gcm-<nbits>-v1 :aes-cbc-<nbits>-v1-deprecated :chacha20-poly1305-v1}
;;
;; ✓ hash-algo        - #{:md5 :sha-1 :sha-256 :sha-512}
;; ✓ sym-cipher-algo  - #{:aes-gcm :aes-cbc :chacha20-poly1305}
;; ✓ asym-cipher-algo - #{:rsa-oaep-sha-256-mgf1 :ecies-x25519-v1 :ml-kem-<n>-aes-kw-v1 :ml-kem-768-x25519-aes-kw-v1}
;; ✓ sig-algo         - #{:sha-<nbits>-rsa :sha-<nbits>-rsa-pss :sha-<nbits>-ecdsa :ed25519 :ml-dsa-<n> :ml-dsa-65-ed25519}
;;
;; ✓ ka-algo          - #{:dh :ecdh :xdh}
;; ✓ kf-algo          - #{:rsa :dh :ec :xdh :eddsa :ml-kem :ml-dsa}
;; ✓ key-algo         - #{:rsa-<nbits> :dh-<nbits> :ec-<curve> :x25519 :ed25519 :ml-kem-<n> :ml-kem-768-x25519 :ml-dsa-<n> :ml-dsa-65-ed25519 :symmetric}
;; ✓ key-type         - #{:sym :pub :prv}
;; ✓ key-capability   - #{:ka :sig :sym-cipher :asym-cipher}

;;;; Misc

(defmacro non-throwing? [form] `(try (do ~form true) (catch Throwable _# false)))

(defn missing-dep! [dep maven-gid context]
  (truss/ex-info!
    (str "Missing optional dependency: `" maven-gid "`")
    {:dependency     dep
     :maven-group-id maven-gid
     :context        context}))

(comment
  (missing-dep!
    'org.apache.commons.codec.binary.Hex
    'commons-codec/commons-codec
    'context))

(let [bytes?  enc/bytes?
      ba-hash enc/ba-hash
      ba=     enc/ba=]

  (defn cnt-hash
    ([x  ] (if (bytes? x) (ba-hash x) (hash x)))
    ([x y] (hash [(cnt-hash x) (cnt-hash y)])))

  (defn cnt= [x y]
    (or (identical? x y)
      (and (= (type x) (type y)) (if (bytes? x) (ba= x y) (= x y))))))

;;;; Randomness

(do
  (def ^:dynamic *srng*
    "(fn instance-fn []) => `java.security.SecureRandom`.
    Used as the sole source of randomness in Tempel.
    See also `srng`, `with-srng`, `with-srng-insecure-deterministic`."
    enc/secure-rng)

  (defn srng
    "Returns `java.security.SecureRandom` instance by calling (*srng*).
    See also `*srng*`."
    ^java.security.SecureRandom [] (*srng*))

  (defmacro ^:public with-srng
    "Evaluates body with given (instance-fn) used as sole source of
    randomness in Tempel.

    (instance-fn) should return a `java.security.SecureRandom` instance."
    [instance-fn & body] `(binding [*srng* ~instance-fn] ~@body))

  (defmacro ^:public with-srng-insecure-deterministic!!!
    "Evaluates body with *INSECURE* deterministic `java.util.Random` used
    as sole source of randomness in Tempel.

    Never use when encrypting real data, etc. Provided only for testing."
    [long-seed & body]
    `(let [mock-srng# (enc/secure-rng-mock!!! ~long-seed)]
       (with-srng (fn [] mock-srng#) ~@body))))

(defn ^:public rand-ba
  "Returns secure random byte[] of given length:
    (rand-ba 32) => random 32 byte (256 bit) byte[]."
  ^bytes [len]
  (let [ba (byte-array (int len))]
    (.nextBytes (srng) ba)
    (do                ba)))

(do
  (defn rand-hex-str ^String [nbytes] (enc/ba->hex-str (rand-ba nbytes)))
  (defn rand-nth             [coll] (nth coll (int (* (.nextDouble   (srng)) (count coll)))))
  (defn rand-double  ^double []                       (.nextDouble   (srng)))
  (defn rand-gauss   ^double []                       (.nextGaussian (srng)))
  (defn rand-bool            []                       (.nextBoolean  (srng)))
  (defn rand-long
    (^long   [    ]                      (.nextLong   (srng)))
    (^long   [nmax] (long (* (long nmax) (.nextDouble (srng)))))))

(comment
  (enc/qb 1e6 (rand-long)) ; 616.31
  (with-srng enc/secure-rng              (rand-long))
  (with-srng-insecure-deterministic!!! 5 (rand-long)))

;;;; Hashing

;; (defn hash-murmur3 ^long [^String s] (clojure.lang.Murmur3/hashUnencodedChars s))
;; (comment (hash-murmur3 "hello"))

(let [tl:md-md5     (enc/threadlocal (java.security.MessageDigest/getInstance "MD5"))
      tl:md-sha-1   (enc/threadlocal (java.security.MessageDigest/getInstance "SHA-1"))
      tl:md-sha-256 (enc/threadlocal (java.security.MessageDigest/getInstance "SHA-256"))
      tl:md-sha-512 (enc/threadlocal (java.security.MessageDigest/getInstance "SHA-512"))]

  (defn as-message-digest
    "Returns `java.security.MessageDigest`, or throws.
    Takes `hash-algo` ∈ #{:md5 :sha-1 :sha-256 :sha-512}."
    ^java.security.MessageDigest [hash-algo]
    (case hash-algo
      :md5     (.get tl:md-md5)
      :sha-1   (.get tl:md-sha-1)
      :sha-256 (.get tl:md-sha-256)
      :sha-512 (.get tl:md-sha-512)
      (truss/unexpected-arg! hash-algo
        {:expected #{:md5 :sha-1 :sha-256 :sha-512}
         :context  `as-message-digest}))))

(let [ba0 (byte-array 0)]
  (defn hash-ba-concat
    "Returns hash digest of given byte[] ?content.
    Takes `hash-algo` ∈ #{:md5 :sha-1 :sha-256 :sha-512}.

    For multi-arg content: concatenates all content then hashes the
    concatenation once.

    Less computationally expensive than `hash-ba-cascade`, but also less
    resistant to length-extension attacks, etc."
    (^bytes [hash-algo           ] (.digest (as-message-digest hash-algo)                ba0))
    (^bytes [hash-algo ba-content] (.digest (as-message-digest hash-algo) (or ba-content ba0)))
    (^bytes [hash-algo ba-content & more]
     (let [md (as-message-digest hash-algo)]
       (when-let [bac ba-content]  (.update md ^bytes bac))
       (doseq [bac more] (when bac (.update md ^bytes bac)))
       (do                         (.digest md))))))

(let [ba0 (byte-array 0)]
  (defn hash-ba-cascade
    "Returns hash digest of given byte[] ?content.
    Takes `hash-algo` ∈ #{:md5 :sha-1 :sha-256 :sha-512}.

    For multi-arg content: hashes each individual arg, concatenates the
    hashes, then hashes the concatenation.

    More computationally expensive than `hash-ba-concat`, but also more
    resistant to length-extension attacks, etc."
    ^bytes [hash-algo & ba-content]
    (let [md     (as-message-digest hash-algo)
          hashes (mapv #(.digest md (or % ba0)) ba-content)
          joined (bytes/ba-join* hashes)]
      (.digest md joined))))

(comment (vec (hash-ba-cascade :sha-256 (as-ba "1") (as-ba "2"))))

(enc/defaliases
  {:alias hash-ba, :src hash-ba-cascade, :doc "Alias for `hash-ba-cascade`"})

;;;; HMAC (Hash-based Message Authentication Code)
;; Concept: hash the combination of shared secret (e.g. key) and some content.
;; Note that HMAC can also be used as part of HKDF (RFC 5869), in which case
;; an optional/zeroed salt is used as shared secret.

(let [tl:hmac-md5     (enc/threadlocal (javax.crypto.Mac/getInstance "HmacMD5"))
      tl:hmac-sha-1   (enc/threadlocal (javax.crypto.Mac/getInstance "HmacSHA1"))
      tl:hmac-sha-256 (enc/threadlocal (javax.crypto.Mac/getInstance "HmacSHA256"))
      tl:hmac-sha-512 (enc/threadlocal (javax.crypto.Mac/getInstance "HmacSHA512"))]

  (defn- as-hmac
    "Returns `javax.crypto.Mac`, or throws.
    Takes `hash-algo` ∈ #{:md5 :sha-1 :sha-256 :sha-512}."
    ^javax.crypto.Mac [hash-algo]
    (case hash-algo
      :md5     (.get tl:hmac-md5)
      :sha-1   (.get tl:hmac-sha-1)
      :sha-256 (.get tl:hmac-sha-256)
      :sha-512 (.get tl:hmac-sha-512)
      (truss/unexpected-arg! hash-algo
        {:expected #{:md5 :sha-1 :sha-256 :sha-512}
         :context  `as-hmac}))))

(defn hmac
  "Returns HMAC of given non-empty byte[] secret and non-empty byte[] content.
  Takes `hash-algo` ∈ #{:md5 :sha-1 :sha-256 :sha-512}.

  Has several uses, including derive additional keys from secret:
    (hmac :sha-256 ba-secret ba-label1), etc."

  (^bytes [hash-algo ba-secret ba-content]
   (have? bytes/nempty-ba? ba-secret ba-content)
   (let [hmac     (as-hmac hash-algo)
         key-spec (javax.crypto.spec.SecretKeySpec. ba-secret (.getAlgorithm hmac))]
     (.init    hmac key-spec)
     (.doFinal hmac ba-content)))

  (^bytes [hash-algo ba-secret ba-content & more]
   (have? bytes/nempty-ba? ba-secret)
   (let [hmac     (as-hmac hash-algo)
         key-spec (javax.crypto.spec.SecretKeySpec. ba-secret (.getAlgorithm hmac))
         content? (volatile! false)]

     (.init hmac key-spec)

     (when-let [bac (bytes/nempty-ba ba-content)]
       (.update hmac ^bytes bac)
       (vreset! content? true))

     (doseq [bac more]
       (when-let [bac (bytes/nempty-ba bac)]
         (.update hmac ^bytes bac)
         (vreset! content? true)))

     (if @content?
       (.doFinal hmac)
       (truss/ex-info! "HMAC needs >0 content length" {})))))

(let [ba-dummy (byte-array [0 1 2 3 4 5 6 7])
      cached   (enc/fmemoize #(alength (hmac % ba-dummy ba-dummy)))]

  (defn hmac-len
    "Returns byte[] length of the output generated by `hmac` when using the
    given `hash-algo`."
    ^long [hash-algo] (cached hash-algo)))

;;;; Symmetric ciphers (AES, etc.)

(def ^:const default-sym-key-len "256 bits" 32)
(def ^:const min-iv-len          "128 bits" 16)

(let [tl:cipher-aes-gcm    (enc/threadlocal (javax.crypto.Cipher/getInstance "AES/GCM/NoPadding"))
      tl:cipher-aes-cbc    (enc/threadlocal (javax.crypto.Cipher/getInstance "AES/CBC/PKCS5Padding"))
      tl:chacha20-poly1305 (enc/threadlocal (javax.crypto.Cipher/getInstance "ChaCha20-Poly1305"))]

  (defn- as-symmetric-cipher
    "Returns `javax.crypto.Cipher`, or throws.
    Takes `sym-cipher-algo` ∈ #{:aes-gcm :aes-cbc :chacha20-poly1305}."
    ^javax.crypto.Cipher [sym-cipher-algo]
    (case sym-cipher-algo
      :aes-gcm (.get tl:cipher-aes-gcm)
      :aes-cbc (.get tl:cipher-aes-cbc)
      :chacha20-poly1305 (.get tl:chacha20-poly1305)
      (truss/unexpected-arg! sym-cipher-algo
        {:expected #{:aes-gcm :aes-cbc :chacha20-poly1305}
         :context  `as-symmetric-cipher}))))

(defprotocol ISymmetricCipherKit
  "Private protocol, lowest level symmetric API. Zero enveloping."
  (       sck-kid      [_])
  (       sck-can-aad? [_])
  (^bytes sck-encrypt  [_ ba-iv ba-key ba-content           ?ba-aad] "=> ba-encrypted-content")
  (^bytes sck-decrypt  [_ ba-iv ba-key ba-encrypted-content ?ba-aad] "=> ba-content-decrypted")
  (^long  sck-key-len  [_])
  (^long  sck-iv-len   [_]))

(deftype SymmetricCipherKit-aes-gcm-v1
  [^int key-len ^int iv-len ^int auth-tag-nbits]

  ISymmetricCipherKit
  (sck-kid      [_] :aes-gcm-v1)
  (sck-can-aad? [_] true)
  (sck-key-len  [_] key-len)
  (sck-iv-len   [_] iv-len)
  (sck-encrypt  [_ ba-iv ba-key ba-content ?ba-aad]
    (let [cipher     (as-symmetric-cipher :aes-gcm)
          ba-key     (bytes/ba->sublen key-len ba-key)
          ba-iv      (bytes/ba->sublen iv-len  ba-iv)
          key-spec   (javax.crypto.spec.SecretKeySpec. ba-key "AES")
          param-spec (javax.crypto.spec.GCMParameterSpec. auth-tag-nbits ba-iv)]

      (.init cipher javax.crypto.Cipher/ENCRYPT_MODE key-spec param-spec)
      (when-let [^bytes ba-aad ?ba-aad] (.updateAAD cipher ba-aad))

      (.doFinal cipher ba-content)))

  (sck-decrypt [_ ba-iv ba-key ba-encrypted-content ?ba-aad]
    (let [cipher     (as-symmetric-cipher :aes-gcm)
          ba-key     (bytes/ba->sublen key-len ba-key)
          ba-iv      (bytes/ba->sublen iv-len  ba-iv)
          key-spec   (javax.crypto.spec.SecretKeySpec. ba-key "AES")
          param-spec (javax.crypto.spec.GCMParameterSpec. auth-tag-nbits ba-iv)]

      (.init cipher javax.crypto.Cipher/DECRYPT_MODE key-spec param-spec)
      (when-let [^bytes ba-aad ?ba-aad] (.updateAAD cipher ba-aad))

      (.doFinal cipher ba-encrypted-content))))

(defn- ensure-no-aad! [sck ?ba-aad]
  (when-let [^bytes ba-aad ?ba-aad]
    (when (pos?    (alength ba-aad))
      (truss/ex-info! "AAD not supported for cipher"
        {:cipher (sck-kid sck)}))))

(deftype SymmetricCipherKit-aes-cbc-v1-deprecated
  [^int key-len ^int iv-len]

  ;; Deprecated since:
  ;;   - Doesn't support AAD.
  ;;   - Doesn't include MAC, so cannot verify key before attempting decryption.
  ;;   - GCM mode generally preferred (faster, more secure, includes MAC, etc.).

  ;; Could (but not bothering to) write a v2 kit with manual AAD and MAC, e.g.:
  ;;   - On encrypt:
  ;;     - Add MAC to ciphertext = (hmac ba-derived-key (+ ba-iv ba-encrypted-content ?ba-aad))
  ;;       - Where ba-derived-key is something like (hmac ba-key ba-const-auth) or (hmac ba-key ba-iv), etc.
  ;;   - On decrypt: regen MAC and compare to MAC w/in envelope to provide protection against:
  ;;     1. Attempting decryption with wrong key
  ;;     2. Accidental  data/aad corruption
  ;;     3. Intentional data/aad manipulation (attacker cannot regen MAC without ba-key)

  ISymmetricCipherKit
  (sck-kid      [_] :aes-cbc-v1-deprecated)
  (sck-can-aad? [_] false)
  (sck-key-len  [_] key-len)
  (sck-iv-len   [_] iv-len)
  (sck-encrypt  [sck ba-iv ba-key ba-content ?ba-aad]
    (let [cipher     (as-symmetric-cipher :aes-cbc)
          ba-key     (bytes/ba->sublen key-len ba-key)
          ba-iv      (bytes/ba->sublen iv-len  ba-iv)
          key-spec   (javax.crypto.spec.SecretKeySpec. ba-key "AES")
          param-spec (javax.crypto.spec.IvParameterSpec. ba-iv)]

      (ensure-no-aad! sck ?ba-aad)
      (.init    cipher javax.crypto.Cipher/ENCRYPT_MODE key-spec param-spec)
      (.doFinal cipher ba-content)))

  (sck-decrypt [sck ba-iv ba-key ba-encrypted-content ?ba-aad]
    (let [cipher     (as-symmetric-cipher :aes-cbc)
          ba-key     (bytes/ba->sublen key-len ba-key)
          ba-iv      (bytes/ba->sublen iv-len  ba-iv)
          key-spec   (javax.crypto.spec.SecretKeySpec. ba-key "AES")
          param-spec (javax.crypto.spec.IvParameterSpec. ba-iv)]

      (ensure-no-aad! sck ?ba-aad)
      (.init    cipher javax.crypto.Cipher/DECRYPT_MODE key-spec param-spec)
      (.doFinal cipher ba-encrypted-content))))

(deftype SymmetricCipherKit-chacha20-poly1305-v1
  [^int key-len ^int iv-len]

  ISymmetricCipherKit
  (sck-kid      [_] :chacha20-poly1305-v1)
  (sck-can-aad? [_] true)
  (sck-key-len  [_] key-len)
  (sck-iv-len   [_] iv-len)
  (sck-encrypt  [_ ba-iv ba-key ba-content ?ba-aad]
    (let [cipher     (as-symmetric-cipher :chacha20-poly1305)
          ba-key     (bytes/ba->sublen key-len ba-key)
          ba-iv      (bytes/ba->sublen iv-len  ba-iv)
          key-spec   (javax.crypto.spec.SecretKeySpec. ba-key "ChaCha20")
          param-spec (javax.crypto.spec.IvParameterSpec. ba-iv)]

      (.init cipher javax.crypto.Cipher/ENCRYPT_MODE key-spec param-spec)
      (when-let [^bytes ba-aad ?ba-aad] (.updateAAD cipher ba-aad))

      (.doFinal cipher ba-content)))

  (sck-decrypt [_ ba-iv ba-key ba-encrypted-content ?ba-aad]
    (let [cipher     (as-symmetric-cipher :chacha20-poly1305)
          ba-key     (bytes/ba->sublen key-len ba-key)
          ba-iv      (bytes/ba->sublen iv-len  ba-iv)
          key-spec   (javax.crypto.spec.SecretKeySpec. ba-key "ChaCha20")
          param-spec (javax.crypto.spec.IvParameterSpec. ba-iv)]

      (when (< (enc/java-version) 21)
        ;; Java <21 cipher has a bug that prevents sequential reuse of the same IV even when
        ;; decrypting. That unintentionally prevents legitimate use cases like decrypting right after
        ;; encrypting, etc. We work around this when necessary by first doing a dummy init with a
        ;; unique (bit-flipped) IV. Ref. <https://bugs.openjdk.org/browse/JDK-8305091>
        (let [dummy-ba-iv      (doto (aclone ba-iv) (aset-byte 0 (bit-flip (aget ba-iv 0) 0)))
              dummy-param-spec (javax.crypto.spec.IvParameterSpec. dummy-ba-iv)]
          (.init cipher javax.crypto.Cipher/DECRYPT_MODE key-spec dummy-param-spec)))

      (.init cipher javax.crypto.Cipher/DECRYPT_MODE key-spec param-spec)
      (when-let [^bytes ba-aad ?ba-aad] (.updateAAD cipher ba-aad))

      (.doFinal cipher ba-encrypted-content))))

(let [;; Ref. NIST SP800-38D §5.2.1.1 for params
      sck-aes-gcm-128-v1 (SymmetricCipherKit-aes-gcm-v1. 16 12 128)
      sck-aes-gcm-192-v1 (SymmetricCipherKit-aes-gcm-v1. 24 12 128)
      sck-aes-gcm-256-v1 (SymmetricCipherKit-aes-gcm-v1. 32 12 128)

      sck-aes-cbc-128-v1-deprecated (SymmetricCipherKit-aes-cbc-v1-deprecated. 16 16)
      sck-aes-cbc-256-v1-deprecated (SymmetricCipherKit-aes-cbc-v1-deprecated. 32 16)
      sck-chacha20-poly1305-v1      (SymmetricCipherKit-chacha20-poly1305-v1.  32 12) ; 256 bit only

      expected
      #{:aes-gcm-128-v1
        :aes-gcm-192-v1
        :aes-gcm-256-v1
        :aes-cbc-128-v1-deprecated
        :aes-cbc-256-v1-deprecated
        :chacha20-poly1305-v1}]

  (defn as-symmetric-cipher-kit
    "Returns `ISymmetricCipherKit` implementer, or throws.
    Takes `sym-cipher-algo` ∈ #{:aes-gcm-<nbits>-v1 :aes-cbc-<nbits>-v1-deprecated :chacha20-poly1305-v1}."
    [sym-cipher-algo]
    (if (keyword? sym-cipher-algo)
      (case       sym-cipher-algo
        :aes-gcm-128-v1            sck-aes-gcm-128-v1
        :aes-gcm-192-v1            sck-aes-gcm-192-v1
        :aes-gcm-256-v1            sck-aes-gcm-256-v1

        :aes-cbc-128-v1-deprecated sck-aes-cbc-128-v1-deprecated
        :aes-cbc-256-v1-deprecated sck-aes-cbc-256-v1-deprecated

        :chacha20-poly1305-v1      sck-chacha20-poly1305-v1

        (truss/unexpected-arg! sym-cipher-algo
          {:expected expected
           :context  `as-symmetric-cipher-kit}))

      (enc/satisfies! ISymmetricCipherKit sym-cipher-algo
        {:expected expected
         :context  `as-symmetric-cipher-kit}))))

(defn writer-sck
  "Like `as-symmetric-cipher-kit`, but throws unless `hash-algo` (which
  derives the cipher key) gives a long enough key."
  [sym-cipher-algo hash-algo]
  (let [sck (as-symmetric-cipher-kit sym-cipher-algo)]
    (when (< (hmac-len hash-algo) (sck-key-len sck))
      (truss/ex-info!
        (str "`:hash-algo " hash-algo "` derives keys too short for `" sym-cipher-algo "`: "
          "use `:sha-256` (or explicitly choose a 128-bit cipher like `:aes-gcm-128-v1`)")
        {:hash-algo hash-algo, :sym-cipher-algo sym-cipher-algo}))
    sck))

;;;; Asymmetric crypto

(defn- key-algo-unknown! [x context]
  (truss/unexpected-arg! x
    {:context context
     :expected
     #{:symmetric
       :rsa :rsa-<nbits>
       :dh  :dh-<nbits>
       :ec  :ec-<curve>
       :x25519 :ed25519
       :ml-kem-768 :ml-kem-1024 :ml-kem-768-x25519 :ml-dsa-65 :ml-dsa-87 :ml-dsa-65-ed25519}}))

(defn key-algo-info
  "Returns ?{:keys [kf-algo ka-algo sig-algo cipher-algo, asymmetric? symmetric? wild? pq-level hybrid?]}.

  Capabilities exist iff {:keys [ka-algo sig-algo sym-cipher-algo asym-cipher-algo]} do.
  These specify the default algo for each corresponding capability.
  `pq-level` exists only for post-quantum algos (NIST security category).
  `hybrid?` marks a PQ algo combined with a classical one (same `kf-algo` family)."
  [key-algo]
  (case key-algo
    :symmetric {:symmetric?  true, :sym-cipher-algo :aes-gcm-256-v1}
    :rsa       {:asymmetric? true, :wild? true, :kf-algo :rsa}
    :dh        {:asymmetric? true, :wild? true, :kf-algo :dh}
    :ec        {:asymmetric? true, :wild? true, :kf-algo :ec}

    (:rsa-1024 :rsa-2048 :rsa-3072 :rsa-4096)
    {:kf-algo          :rsa
     ;; :ka-algo       nil
     :sig-algo         :sha-256-rsa
     :asym-cipher-algo :rsa-oaep-sha-256-mgf1
     :asymmetric?      true}

    (:dh-1024 :dh-2048 :dh-3072 :dh-4096)
    {:kf-algo             :dh
     :ka-algo             :dh
     ;; :sig-algo         nil
     ;; :asym-cipher-algo nil
     :asymmetric?         true}

    (:ec-secp256r1 :ec-secp384r1 :ec-secp521r1)
    {:kf-algo             :ec
     :ka-algo             :ecdh
     :sig-algo            :sha-256-ecdsa
     ;; :asym-cipher-algo nil
     :asymmetric?         true}

    :x25519
    {:kf-algo          :xdh
     :ka-algo          :xdh
     :asym-cipher-algo :ecies-x25519-v1
     :asymmetric?      true}

    :ed25519
    {:kf-algo     :eddsa
     :sig-algo    :ed25519
     :asymmetric? true}

    :ml-kem-768  {:kf-algo :ml-kem, :asymmetric? true, :pq-level 3, :asym-cipher-algo :ml-kem-768-aes-kw-v1}
    :ml-kem-1024 {:kf-algo :ml-kem, :asymmetric? true, :pq-level 5, :asym-cipher-algo :ml-kem-1024-aes-kw-v1}
    :ml-kem-768-x25519
    {:kf-algo :ml-kem, :asymmetric? true, :pq-level 3, :hybrid? true, :asym-cipher-algo :ml-kem-768-x25519-aes-kw-v1}

    :ml-dsa-65   {:kf-algo :ml-dsa, :asymmetric? true, :pq-level 3, :sig-algo :ml-dsa-65}
    :ml-dsa-87   {:kf-algo :ml-dsa, :asymmetric? true, :pq-level 5, :sig-algo :ml-dsa-87}
    :ml-dsa-65-ed25519
    {:kf-algo :ml-dsa, :asymmetric? true, :pq-level 3, :hybrid? true, :sig-algo :ml-dsa-65-ed25519}

    #_(key-algo-unknown! key-algo)
    nil))

(comment (key-algo-info :ec-secp256r1))

(defn key-algo?
  "Returns given `key-algo` matching needs, or nil."
  ([key-algo      ] (when (key-algo-info key-algo) key-algo))
  ([key-algo needs]
   (when-let [m-info (key-algo-info key-algo)]
     (when (enc/revery? m-info needs)
       key-algo))))

(comment (key-algo? :dh-1024 [:asymmetric? :ka-algo]))

(defn key-algo!
  "Returns given `key-algo` matching needs, or throws."
  ([key-algo      ] (if (key-algo? key-algo) key-algo (key-algo-unknown! key-algo `key-algo!)))
  ([key-algo needs]
   (if-let [m-info (key-algo-info key-algo)]
     (do
       (doseq [need needs]
         (when-not (get m-info need)
           (case need
             :symmetric?       (truss/ex-info! "Unexpected key algorithm: need symmetric type"            {:key-algo         key-algo, :type {:actual :asymmetric, :expected :symmetric}})
             :asymmetric?      (truss/ex-info! "Unexpected key algorithm: need asymmetric type"           {:key-algo         key-algo, :type {:actual :symmetric,  :expected :asymmetric}})
             :sig-algo         (truss/ex-info! "Unexpected key algorithm: need signature support"         {:key-algo {:given key-algo, :expected #{:rsa-<nbits> :ec-<curve> :ed25519 :ml-dsa-<n> :ml-dsa-65-ed25519}}})
             :ka-algo          (truss/ex-info! "Unexpected key algorithm: need key agreement support"     {:key-algo {:given key-algo, :expected #{:dh-<nbits>  :ec-<curve> :x25519}}})
             :asym-cipher-algo (truss/ex-info! "Unexpected key algorithm: need asymmetric cipher support" {:key-algo {:given key-algo, :expected #{:rsa-<nbits> :x25519 :ml-kem-<n> :ml-kem-768-x25519}}})
             (do               (truss/ex-info! "Unexpected key algorithm: doesn't meet need"              {:key-algo         key-algo, :need need})))))
       key-algo)

     (key-algo-unknown! key-algo `key-algo!))))

(comment
  (key-algo! :dh-1024 [:asymmetric? :ka-algo])
  (key-algo! :dh-1024 [:asymmetric? :sig-algo]))

(defn key-algo= [key-algo1 key-algo2]
  (or
    (enc/identical-kw? key-algo1 key-algo2)
    (let [info1 (key-algo-info key-algo1)
          info2 (key-algo-info key-algo2)]
      (and
        (or                (get info1 :wild?)   (get info2 :wild?))
        (enc/identical-kw? (get info1 :kf-algo) (get info2 :kf-algo))))
    false))

(comment
  [(key-algo= :rsa      :rsa-1024)
   (key-algo= :rsa-1024 :rsa-2048)])

;;;; Post-quantum keys

(defn- pq-pset
  "Returns JCA parameter set name, for a hybrid that of its PQ component."
  ^String [key-algo]
  (case key-algo
    (:ml-kem-768 :ml-kem-768-x25519) "ML-KEM-768"
    :ml-kem-1024 "ML-KEM-1024"
    (:ml-dsa-65  :ml-dsa-65-ed25519) "ML-DSA-65"
    :ml-dsa-87   "ML-DSA-87"))

(defn ml-kem?
  "Returns true iff given `key-algo` or `asym-cipher-algo` is ML-KEM,
  incl. hybrid (`:ml-kem-768-x25519`)."
  [x]
  (contains?
    #{:ml-kem-768           :ml-kem-1024           :ml-kem-768-x25519
      :ml-kem-768-aes-kw-v1 :ml-kem-1024-aes-kw-v1 :ml-kem-768-x25519-aes-kw-v1}
    x))

(defn hybrid? "Returns true iff given `key-algo` is a hybrid."
  [key-algo] (boolean (get (key-algo-info key-algo) :hybrid?)))

(defn ml-dsa?
  "Returns true iff given `key-algo` or `sig-algo` is ML-DSA,
  incl. hybrid (`:ml-dsa-65-ed25519`)."
  [x] (contains? #{:ml-dsa-65 :ml-dsa-87 :ml-dsa-65-ed25519} x))

(defn ml-kem-backup?
  "Returns true iff `backup-key-algo` is ML-KEM and may protect another copy
  of the key for data with `?primary-key-algo`. For an ML-KEM primary: with
  at least the primary's strength, and hybrid if the primary is (else
  breaking ML-KEM alone would expose hybrid data)."
  [?primary-key-algo backup-key-algo]
  (boolean
    (when (ml-kem? backup-key-algo)
      (or (not (ml-kem? ?primary-key-algo))
        (and
          (>= (long (get (key-algo-info backup-key-algo)   :pq-level))
              (long (get (key-algo-info ?primary-key-algo) :pq-level)))
          (or (hybrid? backup-key-algo) (not (hybrid? ?primary-key-algo))))))))

(def ^:private pq-jvm-remedy
  (str "Upgrade the JDK (OpenJDK 17.0.21+, 21.0.13+, 25.0.4+, or 27+), or for `KeyChain`s "
    "use the classical recipe `{:asymmetric-keypairs [:rsa-3072 :dh-3072]}`."))

(def ^:private pq-jvm?_
  "True iff the JVM reads seed-format ML-DSA and ML-KEM private keys (older
  PQ-capable JVMs only read the expanded form, so could disagree about a key)."
  (delay
    (let [hex #(.parseHex (java.util.HexFormat/of) %)
          ok? ; Zero seed is a valid key
          (fn [^String pset prefix n]
            (try
              (.generatePrivate (java.security.KeyFactory/getInstance pset)
                (java.security.spec.PKCS8EncodedKeySpec. (bytes/ba-join (hex prefix) (byte-array n))))
              true
              (catch Exception _ false)))]
      (and
        (ok? "ML-DSA-65"  "3034020100300b060960864801650304031204228020" 32)
        (ok? "ML-KEM-768" "3054020100300b060960864801650304040204428040" 64)))))

(defn- pq-jca! [key-algo f]
  (let [pset (pq-pset key-algo)
        fail!
        (fn [t]
          (truss/ex-info!
            (str "Key algorithm `" key-algo "` needs JVM support for " pset ": this JVM lacks ML-KEM/ML-DSA, "
              "or can't read their seed-format private keys. " pq-jvm-remedy)
            {:key-algo key-algo, :java-version (enc/java-version)} t))]
    (if-not @pq-jvm?_
      (fail! nil)
      (try
        (f pset)
        (catch java.security.NoSuchAlgorithmException t (fail! t))))))

;; AOT code can move between JVMs. Check that the interface exists at run
;; time, and use a direct call when available at build time (native images).
(let [^Class api (try (Class/forName "java.security.AsymmetricKey") (catch ClassNotFoundException _ nil))
      get-params
      (when api
        (enc/compile-if java.security.AsymmetricKey
          (fn [key] (.getParams ^java.security.AsymmetricKey key))
          (let [m (.getMethod api "getParams" (make-array Class 0))]
            (fn [key] (.invoke m key (object-array 0))))))]
  (defn- key-params-name [key]
    (when (and api (.isInstance api key))
      (let [p (get-params key)]
        (when (instance? java.security.spec.NamedParameterSpec p)
          (.getName ^java.security.spec.NamedParameterSpec p))))))

(defn- pq-key-algo [^java.security.Key key]
  (when-let [algos (case (.getAlgorithm key)
                     "ML-KEM"      [:ml-kem-768 :ml-kem-1024]
                     "ML-KEM-768"  [:ml-kem-768]
                     "ML-KEM-1024" [:ml-kem-1024]
                     "ML-DSA"      [:ml-dsa-65 :ml-dsa-87]
                     "ML-DSA-65"   [:ml-dsa-65]
                     "ML-DSA-87"   [:ml-dsa-87]
                     nil)]
    (if-let [name (key-params-name key)]
      (some #(when (= name (pq-pset %)) %) algos)
      (some
        (fn [algo]
          (try
            ;; The parameter-specific factory checks the set. translateKey can
            ;; try to convert an expanded-only private key back into a seed.
            (.getKeySpec (java.security.KeyFactory/getInstance (pq-pset algo)) key
              (if (instance? java.security.PrivateKey key)
                java.security.spec.PKCS8EncodedKeySpec java.security.spec.X509EncodedKeySpec))
            algo
            (catch java.security.NoSuchAlgorithmException    _ nil) ; Set without JVM support
            (catch java.security.spec.InvalidKeySpecException _ nil)))
        algos))))

;; Hybrid keys (`:ml-kem-768-x25519`, `:ml-dsa-65-ed25519`) hold 2 dedicated JCA
;; keys (never reused elsewhere). For encodings see `df/reference-data-formats`.

(let [hex #(.parseHex (java.util.HexFormat/of) %)]
  (def ^:private ^bytes spki-ml-kem-768 (hex "308204b2300b0609608648016503040402038204a100")) ; + 1184 bytes
  (def ^:private ^bytes spki-x25519     (hex "302a300506032b656e032100"))                    ; +   32 bytes
  (def ^:private ^bytes spki-ml-dsa-65  (hex "308207b2300b0609608648016503040312038207a100")) ; + 1952 bytes
  (def ^:private ^bytes spki-ed25519    (hex "302a300506032b6570032100")))                   ; +   32 bytes

(def ^:private hybrids
  "{<key-algo> {:keys [name pq cl spki-pq len-pq spki-cl]}}: name, PQ and
  classical component key algos, their SPKI prefixes, PQ raw public key length
  (classical: 32)."
  {:ml-kem-768-x25519 {:name "ML-KEM-768-X25519", :pq :ml-kem-768, :cl :x25519,  :spki-pq spki-ml-kem-768, :len-pq 1184, :spki-cl spki-x25519}
   :ml-dsa-65-ed25519 {:name "ML-DSA-65-Ed25519", :pq :ml-dsa-65,  :cl :ed25519, :spki-pq spki-ml-dsa-65,  :len-pq 1952, :spki-cl spki-ed25519}})

(defn hybrid-label "Returns UTF-8 \"Tempel <name> v1\" byte[] for given hybrid `key-algo`."
  ^bytes [key-algo] (as-ba (str "Tempel " (get-in hybrids [key-algo :name]) " v1")))

(defn- spki-raw
  "Returns raw public key byte[] from DER SubjectPublicKeyInfo with given prefix, or throws."
  ^bytes [^bytes prefix ^long len ^bytes spki]
  (let [n (alength prefix)]
    (if (and spki (== (alength spki) (+ n len)) (java.util.Arrays/equals spki 0 n prefix 0 n))
      (java.util.Arrays/copyOfRange spki n (+ n len))
      (truss/ex-info! "Unexpected public key encoding" {:length (when spki (alength spki))}))))

(defn- hybrid-prv-encoded
  "Returns ?Tempel byte[] `[$ PQ PKCS#8][$ classical PKCS#8]`."
  ^bytes [^java.security.PrivateKey pq ^java.security.PrivateKey cl]
  (when-let [ba-pq (.getEncoded pq)]
    (when-let [ba-cl (.getEncoded cl)]
      (bytes/with-out [out] [8 ba-pq ba-cl]
        (bytes/write-dynamic-ba out ba-pq)
        (bytes/write-dynamic-ba out ba-cl)))))

(deftype HybridKemPub [^java.security.PublicKey ml-kem ^java.security.PublicKey x25519]
  java.security.PublicKey
  (getAlgorithm [_] "ML-KEM-768-X25519")
  (getFormat    [_] "RAW")
  (getEncoded   [_]
    (bytes/ba-join
      (spki-raw spki-ml-kem-768 1184 (.getEncoded ml-kem))
      (spki-raw spki-x25519     32   (.getEncoded x25519))))

  Object
  (toString [_] "ML-KEM-768-X25519 public key")
  (hashCode [this] (java.util.Arrays/hashCode (.getEncoded this))) ; Canonical, provider-independent
  (equals   [this o]
    (and (instance? HybridKemPub o)
      (java.util.Arrays/equals (.getEncoded this) (.getEncoded ^HybridKemPub o)))))

;; `x25519-pub`: raw X25519 public key, needed for decapsulation. Derived from
;; `x25519`, never encoded.
(deftype HybridKemPrv [^java.security.PrivateKey ml-kem ^java.security.PrivateKey x25519 ^bytes x25519-pub]
  java.security.PrivateKey
  (getAlgorithm [_] "ML-KEM-768-X25519")
  (getFormat    [_] "Tempel")
  (getEncoded   [_] (hybrid-prv-encoded ml-kem x25519))

  Object
  (toString [_] "ML-KEM-768-X25519 private key") ; No secrets
  (hashCode [_] (java.util.Arrays/hashCode x25519-pub)) ; Canonical, non-secret
  (equals   [_ o]
    (and (instance? HybridKemPrv o)
      (= ml-kem (.-ml-kem ^HybridKemPrv o))
      (= x25519 (.-x25519 ^HybridKemPrv o)))))

;; As `HybridKem*`, for `:ml-dsa-65-ed25519`
(deftype HybridSigPub [^java.security.PublicKey ml-dsa ^java.security.PublicKey ed25519]
  java.security.PublicKey
  (getAlgorithm [_] "ML-DSA-65-Ed25519")
  (getFormat    [_] "RAW")
  (getEncoded   [_]
    (bytes/ba-join
      (spki-raw spki-ml-dsa-65 1952 (.getEncoded ml-dsa))
      (spki-raw spki-ed25519   32   (.getEncoded ed25519))))

  Object
  (toString [_] "ML-DSA-65-Ed25519 public key")
  (hashCode [this] (java.util.Arrays/hashCode (.getEncoded this))) ; Canonical, provider-independent
  (equals   [this o]
    (and (instance? HybridSigPub o)
      (java.util.Arrays/equals (.getEncoded this) (.getEncoded ^HybridSigPub o)))))

(deftype HybridSigPrv [^java.security.PrivateKey ml-dsa ^java.security.PrivateKey ed25519]
  java.security.PrivateKey
  (getAlgorithm [_] "ML-DSA-65-Ed25519")
  (getFormat    [_] "Tempel")
  (getEncoded   [_] (hybrid-prv-encoded ml-dsa ed25519))

  Object
  (toString [_] "ML-DSA-65-Ed25519 private key") ; No secrets
  (hashCode [_] (hash [ml-dsa ed25519])) ; As components, like other JCA private keys
  (equals   [_ o]
    (and (instance? HybridSigPrv o)
      (= ml-dsa  (.-ml-dsa  ^HybridSigPrv o))
      (= ed25519 (.-ed25519 ^HybridSigPrv o)))))

(defn- hybrid-keypair
  "Returns `java.security.KeyPair` with hybrid keys from given fresh component keypairs."
  ^java.security.KeyPair [key-algo ^java.security.KeyPair kp-pq ^java.security.KeyPair kp-cl]
  (let [pq-pub (.getPublic kp-pq), pq-prv (.getPrivate kp-pq)
        cl-pub (.getPublic kp-cl), cl-prv (.getPrivate kp-cl)]
    (case key-algo
      :ml-kem-768-x25519
      (java.security.KeyPair. (HybridKemPub. pq-pub cl-pub)
        (HybridKemPrv. pq-prv cl-prv (spki-raw spki-x25519 32 (.getEncoded cl-pub))))

      :ml-dsa-65-ed25519
      (java.security.KeyPair. (HybridSigPub. pq-pub cl-pub) (HybridSigPrv. pq-prv cl-prv)))))

;;;;

(defn- kpg-get [algo-name algo-params]
  (have? string? algo-name)
  (let [kpg (java.security.KeyPairGenerator/getInstance algo-name)
        sr  (srng)]

    (enc/cond
      (int?     algo-params) (.initialize kpg (int algo-params) sr)
      (keyword? algo-params)
      (case     algo-params
        :ec-secp256r1 (.initialize kpg (java.security.spec.ECGenParameterSpec. "secp256r1") sr) ; NIST-P-256
        :ec-secp384r1 (.initialize kpg (java.security.spec.ECGenParameterSpec. "secp384r1") sr) ; NIST-P-384
        :ec-secp521r1 (.initialize kpg (java.security.spec.ECGenParameterSpec. "secp521r1") sr) ; NIST-P-521

        (truss/unexpected-arg! algo-params
          {:expected #{:ec-secp256-r1}
           :context  `kpg-get}))

      :else
      (.initialize kpg ^java.security.spec.AlgorithmParameterSpec algo-params sr))

    kpg))

(let [;; Avoid ThreadLocals here since we want fresh *srng*
      ;; kpb-get* (fn [algo-name algo-params] (enc/threadlocal (kpg-get algo-name algo-params)))
      ;; tl:kpg-rsa-1024 (kpg-get* "RSA" 1024) ; etc.
      ]

  (defn- as-keypair-generator
    "Returns `java.security.KeyPairGenerator`, or throws.
    Takes `key-algo` ∈ #{:rsa-<nbits> :dh-<nbits> :ec-<curve> :x25519 :ed25519 :ml-kem-<n> :ml-dsa-<n>},
    or a hybrid (for its PQ component)."
    ^java.security.KeyPairGenerator [key-algo]
    (case key-algo
      ;; :rsa-1024  @kpg-rsa-1024_
      :rsa-1024     (kpg-get "RSA" 1024)
      :rsa-2048     (kpg-get "RSA" 2048)
      :rsa-3072     (kpg-get "RSA" 3072)
      :rsa-4096     (kpg-get "RSA" 4096)

      :dh-1024      (kpg-get "DH"  1024)
      :dh-2048      (kpg-get "DH"  2048)
      :dh-3072      (kpg-get "DH"  3072)
      :dh-4096      (kpg-get "DH"  4096)

      :ec-secp256r1 (kpg-get "EC" :ec-secp256r1)
      :ec-secp384r1 (kpg-get "EC" :ec-secp384r1)
      :ec-secp521r1 (kpg-get "EC" :ec-secp521r1)
      :x25519       (kpg-get "XDH"   java.security.spec.NamedParameterSpec/X25519)
      :ed25519      (kpg-get "EdDSA" java.security.spec.NamedParameterSpec/ED25519)

      (:ml-kem-768 :ml-kem-1024 :ml-kem-768-x25519 :ml-dsa-65 :ml-dsa-87 :ml-dsa-65-ed25519)
      (pq-jca! key-algo (fn [pset] (kpg-get pset (java.security.spec.NamedParameterSpec. pset))))

      (truss/unexpected-arg! key-algo
        {:expected #{:rsa-<nbits> :dh-<nbits> :ec-<curve> :x25519 :ed25519 :ml-kem-<n> :ml-kem-768-x25519 :ml-dsa-<n> :ml-dsa-65-ed25519}
         :context  `as-keypair-generator}))))

(defn ^:public keypair-create
  "Generates and returns a new `java.security.KeyPair` for given
  `key-algo` ∈ #{:rsa :rsa-<nbits> :dh :dh-<nbits> :ec-<curve> :x25519 :ed25519
                 :ml-kem-768 :ml-kem-1024 :ml-kem-768-x25519
                 :ml-dsa-65 :ml-dsa-87 :ml-dsa-65-ed25519}.

  `:ml-kem-768-x25519` is a hybrid of ML-KEM-768 and X25519 (both freshly
  generated), confidential while either holds. `:ml-dsa-65-ed25519` is a
  hybrid of ML-DSA-65 and Ed25519 (likewise), unforgeable while either holds.
  ML-KEM and ML-DSA keys need JVM support, see `keychain`.

  Slow! Consider instead using `keypair-creator`."
  (^java.security.KeyPair [key-algo needs] (keypair-create (key-algo! key-algo needs)))
  (^java.security.KeyPair [key-algo      ]
   (let [kpg (as-keypair-generator key-algo)]
     (if (hybrid? key-algo)
       (hybrid-keypair key-algo (.generateKeyPair kpg) (keypair-create (get-in hybrids [key-algo :cl])))
       (.generateKeyPair kpg)))))

(defn ^:public keypair-creator
  "Returns a stateful (fn keypair-get [key-algo]) like `keypair-create` that
  eagerly pre-computes keypairs of all previously-requested algos.

  Compare:
    (keypair-create :rsa-2048) ; Slow, keypair generated on demand
    ;; vs
    (defonce kpc (keypair-creator {:buffer-len 128, :n-threads [:perc 10]}))
    (kpc :rsa-2048) ; Slow first call, keypair generated on demand
    (kpc :rsa-2048) ; Fast subsequent calls, will use cache of up to
                    ; 128 pre-generated keypairs

  Cache isn't used within `with-srng`, etc."
  [&
   [{:keys [buffer-len n-threads]
     :or   {buffer-len 16
            n-threads  [:perc 10]}}]]

  (let [fns_ (atom {}) ; {<key-algo> (fn keypair-get [])}
        shared-fp (enc/future-pool n-threads)]

    (fn keypair-get
      ([key-algo needs] (keypair-get (key-algo! key-algo needs)))
      ([key-algo      ]
       (if (thread-bound? #'*srng*)
         ;; Buffer is shared and filled async, so must keep it clear
         ;; of custom (e.g. deterministic) rng in both directions
         (keypair-create key-algo)
         (let [fn_
               (enc/swap-val! fns_ key-algo
                 (fn [?fn_]
                   (or
                     ?fn_
                     (delay
                       (enc/pre-cache buffer-len shared-fp
                         (fn keypair-get [] (keypair-create key-algo)))))))]
           (@fn_)))))))

(defn keypair-create*
  "Like `keypair-create` but returns {:keys [keypair key-prv key-pub ba-prv ba-pub ...]}."
  ([key-algo needs] (keypair-create* (key-algo! key-algo needs)))
  ([key-algo      ]
   (let [kp (keypair-create key-algo) ; java.security.KeyPair
         key-prv (.getPrivate kp)     ; java.security.Key
         key-pub (.getPublic  kp)     ; java.security.Key
         ]

     {:key-algo               key-algo
      :keypair                      kp
      :key-prv                 key-prv
      :key-pub                 key-pub
      :ba-prv     (.getEncoded key-prv)
      :ba-pub     (.getEncoded key-pub)
      ;; :fmt-prv (.getFormat  key-prv)
      ;; :fmt-pub (.getFormat  key-pub)
      })))

(comment
  (keypair-create :rsa-1024 )
  (keypair-create :rsa-1024 [:sig-algo])

  (enc/qb 10 ; [953.16 5.16 4.61]
    (keypair-create :rsa-2048)
    (keypair-create :dh-2048)
    (keypair-create :ec-secp256r1))

  (let [kpc (keypair-creator)]
    (kpc :rsa-2048) ; Trigger pre-cache
    (Thread/sleep 2000) ; Warm-up
    (enc/qb 10 ; [795.2 3.02]
      (keypair-create :rsa-2048)
      (kpc            :rsa-2048)))

  (with-srng-insecure-deterministic!!! 10
    (vec (:ba-pub (keypair-create* :rsa-2048)))))

;;;;

(defprotocol IKeyPair
  (^:private -keypair-info [x] "Returns ?{:keys [key-algo key-prv key-pub]}"))

(defn- keypair-info-rsa [^java.security.interfaces.RSAKey key]
  (let [n-bits  (.bitLength (.getModulus key))
        key-algo (keyword (str "rsa-" n-bits))]
    {:key-algo key-algo}))

(defn- keypair-info-dh [^javax.crypto.interfaces.DHKey key]
  (let [n-bits  (.bitLength (.getP (.getParams key)))
        key-algo (keyword (str "dh-" n-bits))]
    {:key-algo key-algo}))

(defn- ec-params [^java.security.interfaces.ECKey key]
  (let [curve (.getCurve (.getParams key))]
    [(let [f (.getField curve)]
       (when (instance? java.security.spec.ECFieldFp f)
         (.getP ^java.security.spec.ECFieldFp f)))
     (.getA curve)
     (.getB curve)]))

(comment (ec-params (:key-prv (keypair-create* :ec-secp256r1))))

(defn- keypair-info-ec [^java.security.interfaces.ECKey key]
  ;; Unfortunately the only way to identify a curve is via its field+coefficients
  (let [key-algo
        (case (ec-params key)
          [115792089210356248762697446949407573530086143415290314195533631308867097853951N
           115792089210356248762697446949407573530086143415290314195533631308867097853948N
           41058363725152142129326129780047268409114441015993725554835256314039467401291N]
          :ec-secp256r1

          [39402006196394479212279040100143613805079739270465446667948293404245721771496870329047266088258938001861606973112319N
           39402006196394479212279040100143613805079739270465446667948293404245721771496870329047266088258938001861606973112316N
           27580193559959705877849011840389048093056905856361568521428707301988689241309860865136260764883745107765439761230575N]
          :ec-secp384r1

          [6864797660130609714981900799081393217269435300143305409394463459185543183397656052122559640661454554977296311391480858037121987999716643812574028291115057151N
           6864797660130609714981900799081393217269435300143305409394463459185543183397656052122559640661454554977296311391480858037121987999716643812574028291115057148N
           1093849038073734274511112390766805569936207598951683748994586394495953116150735016013708737573759623248592132296706313309438452531591012912142327488478985984N]
          :ec-secp521r1

          (truss/ex-info! "Unexpected `java.security.interfaces.ECKey` curve"
            {:expected #{:ec-secp256-r1 :ec-secp384r1 :ec-secp521r1}
             :context  `keypair-info-ec}))]

    {:key-algo key-algo}))

(comment (keypair-info-ec (:key-prv (keypair-create* :ec-secp256r1))))

(defn- keypair-info-named [^java.security.spec.NamedParameterSpec spec]
  (let [key-algo
        (case (.getName spec)
          "X25519"  :x25519
          "Ed25519" :ed25519
          (truss/ex-info! "Unexpected named key algorithm"
            {:expected #{"X25519" "Ed25519"}
             :actual   (.getName spec)
             :context  `keypair-info-named}))]
    {:key-algo key-algo}))

(defn- keypair-info-pq [^java.security.Key x]
  (when-let [key-algo (pq-key-algo x)]
    (pq-jca! key-algo identity) ; Refuse keys this JVM couldn't use or reload
    (cond
      (instance? java.security.PrivateKey x) {:key-algo key-algo, :key-prv x}
      (instance? java.security.PublicKey  x) {:key-algo key-algo, :key-pub x})))

(extend-protocol IKeyPair
  java.security.interfaces.RSAPrivateKey (-keypair-info [x] (assoc (keypair-info-rsa x) :key-prv x))
  java.security.interfaces.RSAPublicKey  (-keypair-info [x] (assoc (keypair-info-rsa x) :key-pub x))
  javax.crypto.interfaces.DHPrivateKey   (-keypair-info [x] (assoc (keypair-info-dh  x) :key-prv x))
  javax.crypto.interfaces.DHPublicKey    (-keypair-info [x] (assoc (keypair-info-dh  x) :key-pub x))
  java.security.interfaces.ECPrivateKey  (-keypair-info [x] (assoc (keypair-info-ec  x) :key-prv x))
  java.security.interfaces.ECPublicKey   (-keypair-info [x] (assoc (keypair-info-ec  x) :key-pub x))
  java.security.interfaces.XECPrivateKey (-keypair-info [x] (assoc (keypair-info-named (.getParams x)) :key-prv x))
  java.security.interfaces.XECPublicKey  (-keypair-info [x] (assoc (keypair-info-named (.getParams x)) :key-pub x))
  java.security.interfaces.EdECPrivateKey (-keypair-info [x] (assoc (keypair-info-named (.getParams x)) :key-prv x))
  java.security.interfaces.EdECPublicKey  (-keypair-info [x] (assoc (keypair-info-named (.getParams x)) :key-pub x))
  HybridKemPrv (-keypair-info [x] {:key-algo :ml-kem-768-x25519, :key-prv x})
  HybridKemPub (-keypair-info [x] {:key-algo :ml-kem-768-x25519, :key-pub x})
  HybridSigPrv (-keypair-info [x] {:key-algo :ml-dsa-65-ed25519, :key-prv x})
  HybridSigPub (-keypair-info [x] {:key-algo :ml-dsa-65-ed25519, :key-pub x})
  java.security.KeyPair
  (-keypair-info [x]
    (let [{key-algo-prv :key-algo, :as info-prv} (-keypair-info (.getPrivate x))
          {key-algo-pub :key-algo, :as info-pub} (-keypair-info (.getPublic  x))]

      (if (and (not= key-algo-prv key-algo-pub)
            (or (and key-algo-prv key-algo-pub)
                (and (.getPrivate x) (.getPublic x)
                  (some #(get (key-algo-info %) :pq-level) [key-algo-prv key-algo-pub]))))
        (truss/ex-info! "Unmatched `java.security.KeyPair` algorithms"
          {:key-algos {:private key-algo-prv, :public key-algo-pub}})

        (merge info-prv info-pub))))

  nil    (-keypair-info [_] nil)
  Object (-keypair-info [x] (keypair-info-pq x))) ; PQ keys have no specific interfaces

(comment
  (keypair-info (java.security.KeyPair. nil nil))
  (keypair-info
    (java.security.KeyPair.
      (:key-pub (keypair-create* :rsa-1024))
      (:key-prv (keypair-create* :rsa-2048)))))

(defn keypair-info
  "Returns ?{:keys [key-algo key-prv key-pub]}"
  [x]
  (when (or
          (instance? java.security.Key     x)
          (instance? java.security.KeyPair x))
    (-keypair-info x)))

(defn keypair-algo [x] (get (keypair-info x) :key-algo))

(comment
  [(keypair-algo (:keypair (keypair-create* :rsa-2048)))
   (keypair-info (:keypair (keypair-create* :rsa-2048)))
   (keypair-info (:key-pub (keypair-create* :rsa-2048)))
   (keypair-info (:key-prv (keypair-create* :rsa-2048)))
   (keypair-info (:keypair (keypair-create*  :dh-2048)))
   (keypair-info (:key-pub (keypair-create*  :dh-2048)))
   (keypair-info (:key-prv (keypair-create*  :dh-4096)))
   (keypair-info (:key-prv (keypair-create* :ec-secp384r1)))
   (keypair-info nil)])

(let [curves ; {<key-algo> <delay [ECParameterSpec ba-spki-prefix]>}
      (enc/map-vals
        (fn [[std-name hex]]
          (delay
            (let [ap (java.security.AlgorithmParameters/getInstance "EC")]
              (.init ap (java.security.spec.ECGenParameterSpec. std-name))
              [(.getParameterSpec ap java.security.spec.ECParameterSpec)
               (.parseHex (java.util.HexFormat/of) hex)])))
        {:ec-secp256r1 ["secp256r1" "3059301306072a8648ce3d020106082a8648ce3d030107034200"]
         :ec-secp384r1 ["secp384r1" "3076301006072a8648ce3d020106052b81040022036200"]
         :ec-secp521r1 ["secp521r1" "30819b301006072a8648ce3d020106052b8104002303818600"]})]

  (defn ec-pub-spki
    "Returns DER SubjectPublicKeyInfo byte[] for given NIST curve public key, independent
    of provider: RFC 5480 named curve with uncompressed fixed-width point. Throws if key's
    domain parameters don't fully match the named curve."
    ^bytes [^java.security.interfaces.ECPublicKey key]
    (let [[^java.security.spec.ECParameterSpec spec ^bytes prefix] @(get curves (keypair-algo key))
          params (.getParams key)
          p      (.getP ^java.security.spec.ECFieldFp (.getField (.getCurve spec)))
          n      (quot (+ (.bitLength p) 7) 8)
          x      (.getAffineX (.getW key))
          y      (.getAffineY (.getW key))
          coord? (fn [^BigInteger c] (and c (>= (.signum c) 0) (neg? (.compareTo c p))))]

      (if-not (and (= (.getCurve     spec) (.getCurve     params))
                   (= (.getGenerator spec) (.getGenerator params))
                   (= (.getOrder     spec) (.getOrder     params))
                   (= (.getCofactor  spec) (.getCofactor  params))
                   (coord? x) (coord? y))
        (truss/ex-info! "Unexpected EC public key parameters or point" {:key-algo (keypair-algo key)})
        (let [plen (alength prefix)
              out  (byte-array (+ plen 1 n n))
              put  (fn [^BigInteger c off] ; Right-aligned big-endian, `c` fits since < p
                     (let [ba (.toByteArray c), len (min n (alength ba))]
                       (System/arraycopy ba (- (alength ba) len) out (- (+ (long off) n) len) len)))]
          (System/arraycopy prefix 0 out 0 plen)
          (aset out plen (byte 4))
          (put x (+ plen 1))
          (put y (+ plen 1 n))
          out)))))

(comment (ec-pub-spki (:key-pub (keypair-create* :ec-secp521r1))))

;;;;

(let [tl:kf-rsa (enc/threadlocal (java.security.KeyFactory/getInstance "RSA"))
      tl:kf-dh  (enc/threadlocal (java.security.KeyFactory/getInstance "DiffieHellman"))
      tl:kf-ec  (enc/threadlocal (java.security.KeyFactory/getInstance "EC"))
      tl:kf-xdh (enc/threadlocal (java.security.KeyFactory/getInstance "XDH"))
      tl:kf-ed  (enc/threadlocal (java.security.KeyFactory/getInstance "EdDSA"))]

  (defn- as-key-factory
    "Returns `java.security.KeyFactory`, or throws.
    Takes `key-algo` ∈ #{:rsa :rsa-<nbits> :dh :dh-<nbits> :ec-<curve> :x25519 :ed25519 :ml-kem-<n> :ml-dsa-<n>},
    or a hybrid (for its PQ component)."
    ^java.security.KeyFactory
    [key-algo]
    (case key-algo
      (:rsa :rsa-1024 :rsa-2048 :rsa-3072 :rsa-4096)  (.get tl:kf-rsa)
      (:dh   :dh-1024  :dh-2048  :dh-3072  :dh-4096)  (.get tl:kf-dh)
      (:ec :ec-secp256r1 :ec-secp384r1 :ec-secp521r1) (.get tl:kf-ec)
      :x25519                                         (.get tl:kf-xdh)
      :ed25519                                        (.get tl:kf-ed)
      (:ml-kem-768 :ml-kem-1024 :ml-kem-768-x25519 :ml-dsa-65 :ml-dsa-87 :ml-dsa-65-ed25519)
      (pq-jca! key-algo (fn [pset] (java.security.KeyFactory/getInstance ^String pset)))

      (truss/unexpected-arg! key-algo
        {:expected #{:rsa :rsa-<nbits> :dh :dh-<nbits> :ec :ec-<curve> :x25519 :ed25519 :ml-kem-<n> :ml-kem-768-x25519 :ml-dsa-<n> :ml-dsa-65-ed25519}
         :context  `as-key-factory}))))

(defn- x25519-from-raw ^java.security.PublicKey [^bytes ba-raw]
  (.generatePublic (as-key-factory :x25519)
    (java.security.spec.X509EncodedKeySpec. (bytes/ba-join spki-x25519 ba-raw))))

(defn- decode-hybrid-pub
  "Returns hybrid public key from canonical byte[], see `df/reference-data-formats`."
  [key-algo ^java.security.KeyFactory kf-pq ^bytes ba]
  (let [{nm :name, :keys [cl spki-pq len-pq spki-cl]} (hybrids key-algo)
        n (long len-pq)]
    (when-not (== (alength ba) (+ n 32))
      (truss/ex-info! (str "Unexpected " nm " public key length") {:length (alength ba)}))
    (let [k-pq (.generatePublic kf-pq
                 (java.security.spec.X509EncodedKeySpec. (bytes/ba-join spki-pq (java.util.Arrays/copyOf ba n))))
          k-cl (.generatePublic (as-key-factory cl)
                 (java.security.spec.X509EncodedKeySpec. (bytes/ba-join spki-cl (java.util.Arrays/copyOfRange ba n (+ n 32)))))]
      (case key-algo
        :ml-kem-768-x25519 (HybridKemPub. k-pq k-cl)
        :ml-dsa-65-ed25519 (HybridSigPub. k-pq k-cl)))))

(declare key-shared-create)
(let [ba-base-point (doto (byte-array 32) (aset-byte 0 9))] ; u = 9
  (defn- decode-hybrid-prv
    "Returns hybrid private key from Tempel byte[], see `df/reference-data-formats`."
    [key-algo ^java.security.KeyFactory kf-pq ^bytes ba]
    (let [{nm :name, :keys [pq cl]} (hybrids key-algo)]
      (bytes/with-in [in bais] ba
        (let [decode #(.generatePrivate ^java.security.KeyFactory %1 (java.security.spec.PKCS8EncodedKeySpec. ^bytes %2))
              k-pq   (decode kf-pq               (df/read-dynamic-ba in))
              k-cl   (decode (as-key-factory cl) (df/read-dynamic-ba in))]
          (if (and (zero? (.available bais))
                (= (keypair-algo k-pq) pq)
                (= (keypair-algo k-cl) cl))
            (case key-algo
              :ml-kem-768-x25519
              (HybridKemPrv. k-pq k-cl ; Derive public key: X25519(k, 9)
                (key-shared-create :xdh :x25519 k-cl (x25519-from-raw ba-base-point)))
              :ml-dsa-65-ed25519 (HybridSigPrv. k-pq k-cl))
            (truss/ex-info! (str "Unexpected " nm " private key encoding") {})))))))

(let [decode-prv (fn [^java.security.KeyFactory kf ba-prv] (.generatePrivate kf (java.security.spec.PKCS8EncodedKeySpec. ba-prv)))
      decode-pub (fn [^java.security.KeyFactory kf ba-pub] (.generatePublic  kf (java.security.spec.X509EncodedKeySpec.  ba-pub)))]

  (defn as-key
    "Returns `java.security.Key` matching given needs, or throws.
    Takes `key-algo` ∈ #{:rsa :rsa-<nbits> :dh :dh-<nbits> :ec :ec-<curve>}."
    ^java.security.Key [private? ?key-algo ?needs x-key]

    ;; Check if needs are in principle met by given key-algo
    (when (and ?key-algo ?needs) (key-algo! ?key-algo ?needs))

    (let [key-class (if private? java.security.PrivateKey java.security.PublicKey)
          fail!
          (fn [throwable error-data]
            (truss/ex-info! (str "Failed to prepare expected `" (.getName ^java.lang.Class key-class) "`")
              (enc/assoc-some error-data
                :given-type (type x-key)
                :requested-key-algo ?key-algo)
              throwable))

          key
          (enc/cond
            (instance? java.security.Key     x-key) x-key
            (instance? java.security.KeyPair x-key)
            (if private?
              (.getPrivate ^java.security.KeyPair x-key)
              (.getPublic  ^java.security.KeyPair x-key))

            (and (enc/bytes? x-key) (nil? ?key-algo)) ; Never guess the algo
            (truss/ex-info! "Can't use encoded key bytes without their key algorithm: give a `KeyPair` or `java.security.Key`, or add the bytes to a `KeyChain` with `:key-algo`" {})

            (enc/bytes? x-key)
            (let [kf      (as-key-factory ?key-algo)
                  hybrid? (hybrid? ?key-algo)]
              (try
                (if private?
                  (if hybrid? (decode-hybrid-prv ?key-algo kf x-key) (decode-prv kf x-key))
                  (if hybrid? (decode-hybrid-pub ?key-algo kf x-key) (decode-pub kf x-key)))
                (catch Throwable t
                  (fail! t {:error :decode-failure}))))

            :else
            (fail! nil
              {:error :unexpected-key-arg-type
               :type  {:actual   (type x-key)
                       :expected '#{java.security.Key java.security.KeyPair byte-array}}}))

          {:keys [key-algo]} (keypair-info key)]

      (enc/cond
        (not (instance? key-class key))
        (fail! nil
          {:error :key-type-mismatch
           :type  {:actual   (type key)
                   :expected key-class}})

        (and ?key-algo (not (key-algo= ?key-algo key-algo)))
        (fail! nil
          {:error :key-algo-mismatch
           :algo  {:actual    key-algo
                   :expected ?key-algo}})

        :if-let [t (when ?needs (truss/throws (key-algo! key-algo ?needs)))]
        (fail!   t
          {:error        :key-needs-mismatch
           :algo         key-algo
           :capabilities {:actual   (key-algo-info key-algo),
                          :expected ?needs}})

        :else key))))

(defn as-key-pub
  "Returns `java.security.PublicKey`, or throws.
  Takes `key-algo` ∈ #{:rsa :rsa-<nbits> :dh :dh-<nbits> :ec :ec-<curve>}."
  ^java.security.PublicKey [?key-algo ?needs x-pub]
  (as-key false ?key-algo ?needs x-pub))

(defn as-key-prv
  "Returns `java.security.PrivateKey`, or throws.
  Takes `key-algo` ∈ #{:rsa-<nbits> :dh-<nbits> :ec :ec-<curve>}."
  ^java.security.PrivateKey [?key-algo ?needs x-prv]
  (as-key true ?key-algo ?needs x-prv))

(comment
  [(as-key-pub :rsa-2048 nil (:ba-pub  (keypair-create* :rsa-2048)))
   (as-key-pub :rsa      nil (:ba-pub  (keypair-create* :rsa-2048)))
   (as-key-pub nil       nil (:keypair (keypair-create* :rsa-2048)))]
  [(as-key-pub :rsa-1024 nil (:ba-pub  (keypair-create* :rsa-2048)))])

;;;; Asymmetric ciphers using 1 keypair

(let [params (fn [mgf1-spec psrc] (javax.crypto.spec.OAEPParameterSpec. "SHA-256" "MGF1" mgf1-spec psrc))]
  ;; Explicit params for `:rsa-oaep-sha-256-mgf1` since provider defaults differ
  (def ^:private ^java.security.spec.AlgorithmParameterSpec rsa-oaep-params    (params java.security.spec.MGF1ParameterSpec/SHA1   javax.crypto.spec.PSource$PSpecified/DEFAULT)) ; As SunJCE default
  (def ^:private ^java.security.spec.AlgorithmParameterSpec rsa-oaep-params-bc (params java.security.spec.MGF1ParameterSpec/SHA256 javax.crypto.spec.PSource$PSpecified/DEFAULT)) ; As Bouncy Castle default, legacy reads only
  (defn- rsa-oaep-params-labelled ^java.security.spec.AlgorithmParameterSpec [ba-label]
    (params java.security.spec.MGF1ParameterSpec/SHA1 (javax.crypto.spec.PSource$PSpecified. ba-label))))

(def ^:private role-labels
  "{<role> <label>} for newer wrap roles, used as RSA-OAEP label, ECIES AAD,
  and ML-KEM UKM. Older roles have no label here (RSA and X25519 wire unchanged)."
  {:signed-receiver "Tempel signed-with-2-keypairs v1 receiver"
   :signed-sender    "Tempel signed-with-2-keypairs v1 sender"
   :signed-backup    "Tempel signed-with-2-keypairs v1 backup"})

(let [tl:cipher-rsa-oaep-sha-256-mgf1 (enc/threadlocal (javax.crypto.Cipher/getInstance "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"))]

  (defn- as-asymmetric-cipher
    "Returns `javax.crypto.Cipher`, or throws.
    Takes `asym-cipher-algo` ∈ #{:rsa-oaep-sha-256-mgf1}."
    ^javax.crypto.Cipher [asym-cipher-algo]
    (case asym-cipher-algo
      :rsa-oaep-sha-256-mgf1 (.get tl:cipher-rsa-oaep-sha-256-mgf1)
      (truss/unexpected-arg! asym-cipher-algo
        {:expected #{:rsa-oaep-sha-256-mgf1}
         :context  `as-asymmetric-cipher}))))

(let [ba-label (as-ba "Tempel ECIES X25519 v1")
      ba-iv    (byte-array 12) ; Zero IV is safe since each `ba-kek` is single-use
      sck      (as-symmetric-cipher-kit :aes-gcm-256-v1)]

  (defn- ecies-x25519-kek
    "Returns 32-byte key from XDH shared secret via HKDF-SHA-256 (RFC 5869),
    binding the ephemeral public key as `info`."
    ^bytes [ba-ss ba-eph-pub]
    (let [ba-prk (hmac :sha-256 ba-label ba-ss)] ; Extract
      (hmac :sha-256 ba-prk ba-label ba-eph-pub (byte-array [1])))) ; Expand, 1 block

  (defn- encrypt-ecies-x25519
    "ECIES with fresh ephemeral X25519 key, HKDF-SHA-256, AES-256-GCM
    (with optional role label as AAD). Returns `[eph-pub][ecnt]` byte[]."
    ^bytes [key-pub ba-content ?ba-label]
    (let [kp-eph     (keypair-create :x25519)
          ba-eph-pub (.getEncoded (.getPublic kp-eph))
          ba-kek     (ecies-x25519-kek (key-shared-create :xdh :x25519 kp-eph key-pub) ba-eph-pub)
          ba-ecnt    (sck-encrypt sck ba-iv ba-kek ba-content ?ba-label)]

      (bytes/with-out [out] [16 ba-eph-pub ba-ecnt]
        (bytes/write-dynamic-ba out ba-eph-pub)
        (bytes/write-dynamic-ba out ba-ecnt))))

  (defn- decrypt-ecies-x25519
    ^bytes [key-prv ba-encrypted-content ?ba-label]
    (bytes/with-in [in bais] ba-encrypted-content
      (let [ba-eph-pub (df/read-dynamic-ba in)
            ba-ecnt    (df/read-dynamic-ba in)
            _          (when (pos? (.available bais)) (truss/ex-info! "Unexpected trailing data" {}))
            ba-kek     (ecies-x25519-kek (key-shared-create :xdh :x25519 key-prv ba-eph-pub) ba-eph-pub)]
        (sck-decrypt sck ba-iv ba-kek ba-ecnt ?ba-label)))))

;; Tempel receiver wrapper using the RFC 9936 key derivation and wrap:
;; [ML-KEM-<n> or hybrid encapsulation][AES-256-KW (RFC 3394) of 32-byte key0 (40 bytes)]

(enc/compile-if javax.crypto.KEM
  (defn require-ml-kem! ^javax.crypto.KEM [key-algo]
    (pq-jca! key-algo (fn [pset] (javax.crypto.KEM/getInstance ^String pset))))
  ;; AOT on older Java 17 must still allow ML-KEM on a newer runtime.
  (defn require-ml-kem! [key-algo]
    (try
      (let [kem (Class/forName "javax.crypto.KEM")]
        (pq-jca! key-algo
          (fn [pset] (clojure.lang.Reflector/invokeStaticMethod kem "getInstance" (object-array [pset])))))
      (catch ClassNotFoundException t
        (truss/ex-info! (str (pq-pset key-algo) " needs JVM support for javax.crypto.KEM. " pq-jvm-remedy)
          {:key-algo key-algo, :java-version (enc/java-version)} t)))))

(defn- kem-encapsulate [key-algo key-pub]
  (let [e (.encapsulate (.newEncapsulator (require-ml-kem! key-algo) ^java.security.PublicKey key-pub (srng)))]
    [(.getEncoded ^javax.crypto.SecretKey (.key e)) (.encapsulation e)]))

(defn- kem-decapsulate ^bytes [key-algo key-prv ^bytes ba-enc]
  (.getEncoded ^javax.crypto.SecretKey
    (.decapsulate (.newDecapsulator (require-ml-kem! key-algo) ^java.security.PrivateKey key-prv) ba-enc)))

;; Hybrid KEM, as composite ML-KEM `id-MLKEM768-X25519-SHA3-256` (draft-ietf-lamps-pq-composite-kem-24
;; §3, X-Wing's combiner). Encapsulation: [ML-KEM-768 (1088 bytes)][ephemeral X25519 public key (32 bytes)].

(let [ba-label (byte-array (mapv unchecked-byte [0x5c 0x2e 0x2f 0x2f 0x5e 0x5c])) ; "\.//^\"
      combine
      (fn [ss-ml-kem ss-x25519 ct-x25519 pk-x25519]
        (let [md (java.security.MessageDigest/getInstance "SHA3-256")]
          (doseq [ba [ss-ml-kem ss-x25519 ct-x25519 pk-x25519 ba-label]] (.update md ^bytes ba))
          (.digest md)))]

  (defn- hybrid-encapsulate [^HybridKemPub key-pub]
    (let [[ss-ml-kem ct-ml-kem] (kem-encapsulate :ml-kem-768-x25519 (.-ml-kem key-pub))
          kp-eph    (keypair-create :x25519)
          ct-x25519 (spki-raw spki-x25519 32 (.getEncoded (.getPublic kp-eph)))
          pk-x25519 (spki-raw spki-x25519 32 (.getEncoded ^java.security.PublicKey (.-x25519 key-pub)))
          ss-x25519 (key-shared-create :xdh :x25519 kp-eph (.-x25519 key-pub))]
      [(combine ss-ml-kem ss-x25519 ct-x25519 pk-x25519) (bytes/ba-join ct-ml-kem ct-x25519)]))

  (defn- hybrid-decapsulate ^bytes [^HybridKemPrv key-prv ^bytes ba-enc]
    (let [ct-ml-kem (java.util.Arrays/copyOf      ba-enc 1088)
          ct-x25519 (java.util.Arrays/copyOfRange ba-enc 1088 (+ 1088 32))
          ss-ml-kem (kem-decapsulate :ml-kem-768-x25519 (.-ml-kem key-prv) ct-ml-kem)
          ss-x25519 (key-shared-create :xdh :x25519 (.-x25519 key-prv) (x25519-from-raw ct-x25519))]
      (combine ss-ml-kem ss-x25519 ct-x25519 (.-x25519-pub key-prv)))))

(let [enc-len (fn [key-algo] (case key-algo :ml-kem-768 1088 :ml-kem-1024 1568 :ml-kem-768-x25519 (+ 1088 32))) ; Encapsulation bytes
      kw-len  40

      ;; DER CMSORIforKEMOtherInfo (RFC 9629 §5): SEQUENCE {id-aes256-wrap (absent params),
      ;; kekLength 32, ukm [0] EXPLICIT OCTET STRING <ukm>}, short-form lengths
      der-info
      (fn [^String ukm]
        (let [ba-ukm (as-ba ukm), n (alength ba-ukm)]
          (assert (<= n 107))
          (bytes/ba-join
            (byte-array (mapv unchecked-byte [0x30 (+ n 20) 0x30 0x0B 0x06 0x09 0x60 0x86 0x48 0x01 0x65 0x03 0x04 0x01 0x2D
                                              0x02 0x01 0x20 0xA0 (+ n 2) 0x04 n]))
            ba-ukm)))

      ;; UKM binds each wrap to the role chosen by its use site.
      ;; Ordinary message UKM is unchanged for interop.
      role-infos ; {<key-algo> {<role> <info>}}
      (into {}
        (for [key-algo [:ml-kem-768 :ml-kem-1024 :ml-kem-768-x25519]
              :let [ukm (str "Tempel " (.toUpperCase (name key-algo) java.util.Locale/ROOT) " v1")]] ; E.g. "Tempel ML-KEM-768 v1"
          [key-algo
           (merge
             {:message    (der-info ukm)
              :backup-key (der-info (str ukm " backup-key"))
              :keychain   (der-info (str ukm " keychain"))}
             (enc/map-vals der-info role-labels))]))

      role-info
      (fn [key-algo role]
        (or (get-in role-infos [key-algo role])
          (truss/unexpected-arg! role
            {:expected (set (keys (get role-infos :ml-kem-768)))
             :context  `ml-kem-role})))

      kek ; HKDF-SHA-256 (RFC 5869), zero salt, 1 block
      (fn [ba-info ba-ss] (hmac :sha-256 (hmac :sha-256 (byte-array 32) ba-ss) ba-info (byte-array [1])))

      aes-kw
      (fn [mode ba-kek ba-in]
        (let [c (javax.crypto.Cipher/getInstance "AES/KW/NoPadding")]
          (.init    c (int mode) (javax.crypto.spec.SecretKeySpec. ^bytes ba-kek "AES"))
          (.doFinal c ^bytes ba-in)))]

  (defn ml-kem-wrap-len! [key-algo ^bytes ba-wrapped]
    (let [expected (+ (long (enc-len key-algo)) kw-len)
          actual   (alength ba-wrapped)]
      (when-not (== actual expected)
        (truss/ex-info! "Unexpected ML-KEM wrapper length"
          {:key-algo key-algo, :length {:actual actual, :expected expected}}))))

  (defn- encrypt-ml-kem ^bytes [key-algo role key-pub ^bytes ba-key0]
    (let [ba-info (role-info key-algo role)
          n-enc   (enc-len  key-algo)]
      (when-not (== (alength ba-key0) 32)
        (truss/ex-info! "ML-KEM cipher only wraps 32-byte keys" {:length (alength ba-key0)}))
      (let [[ba-ss ^bytes ba-enc]
            (if (hybrid? key-algo)
              (hybrid-encapsulate key-pub)
              (kem-encapsulate    key-algo key-pub))]
        (when-not (== (alength ba-enc) (long n-enc))
          (truss/ex-info! "Unexpected ML-KEM encapsulation length" {:key-algo key-algo, :length (alength ba-enc)}))
        (bytes/ba-join ba-enc (aes-kw javax.crypto.Cipher/ENCRYPT_MODE (kek ba-info ba-ss) ba-key0)))))

  (defn- decrypt-ml-kem ^bytes [key-algo role key-prv ^bytes ba-wrapped]
    (let [ba-info (role-info key-algo role)
          n-enc   (long (enc-len key-algo))]
      (ml-kem-wrap-len! key-algo ba-wrapped)
      (let [ba-enc (java.util.Arrays/copyOfRange ba-wrapped 0 (int n-enc))
            ba-ss
            (if (hybrid? key-algo)
              (hybrid-decapsulate key-prv ba-enc)
              (kem-decapsulate    key-algo key-prv ba-enc))]
        (aes-kw javax.crypto.Cipher/DECRYPT_MODE (kek ba-info ba-ss)
          (java.util.Arrays/copyOfRange ba-wrapped (int n-enc) (int (+ n-enc kw-len))))))))

(def ^:private pq-sym-cipher-algos "256-bit AEAD" #{:aes-gcm-256-v1 :chacha20-poly1305-v1})

(defn ml-kem-profile
  "Returns [hash-algo sym-cipher-algo] for Tempel's ML-KEM content profile:
  `:sha-256` or `:sha-512`, and a 256-bit AEAD cipher. Weaker known algos
  are upgraded (to `:sha-256`, `:aes-gcm-256-v1`), others returned as given."
  [hash-algo sym-cipher-algo]
  [(case hash-algo (:md5 :sha-1) :sha-256 hash-algo)
   (case sym-cipher-algo (:aes-gcm-128-v1 :aes-gcm-192-v1 :aes-cbc-128-v1-deprecated :aes-cbc-256-v1-deprecated) :aes-gcm-256-v1 sym-cipher-algo)])

(defn ml-kem-profile!
  "Throws unless given envelope algos match Tempel's ML-KEM profile.
  Arity 2 checks only the content algos."
  ([hash-algo sym-cipher-algo]
   (when-not (and (contains? pq-sym-cipher-algos sym-cipher-algo) (contains? #{:sha-256 :sha-512} hash-algo))
     (truss/ex-info! "Unexpected algorithms for ML-KEM data"
       {:hash-algo hash-algo, :sym-cipher-algo sym-cipher-algo})))

  ([key-algo asym-cipher-algo hash-algo sym-cipher-algo]
   (when-not (and (ml-kem? key-algo) (= asym-cipher-algo (get (key-algo-info key-algo) :asym-cipher-algo)))
     (truss/ex-info! "Unexpected algorithms for ML-KEM data"
       {:key-algo key-algo, :asym-cipher-algo asym-cipher-algo}))
   (ml-kem-profile! hash-algo sym-cipher-algo)))

(defn- asym-cipher-key!
  "Returns key's algo, or throws unless `asym-cipher-algo` is its cipher."
  [asym-cipher-algo key]
  (let [key-algo (keypair-algo key)]
    (if (= asym-cipher-algo (get (key-algo-info key-algo) :asym-cipher-algo))
      key-algo
      (truss/ex-info! "Unexpected asymmetric cipher algorithm for key"
        {:asym-cipher-algo asym-cipher-algo, :key-algo key-algo}))))

(defn encrypt-asymmetric
  "Takes `asym-cipher-algo` ∈ #{:rsa-oaep-sha-256-mgf1 :ecies-x25519-v1 :ml-kem-<n>-aes-kw-v1
                                :ml-kem-768-x25519-aes-kw-v1}.
  RSA content length is limited by public key length, so generally used
  only to encrypt a random key for a symmetric cipher.
  ML-KEM (incl. hybrid) only wraps 32-byte keys.

  `role` binds the wrap to its use, chosen by the use site (never from opts):
  #{:message :backup-key :keychain} (ML-KEM only), or `role-labels` (all ciphers)."
  (^bytes [asym-cipher-algo key-algo key-pub ba-content] (encrypt-asymmetric asym-cipher-algo key-algo key-pub ba-content nil))
  (^bytes [asym-cipher-algo key-algo key-pub ba-content role]
   (let [key-pub   (as-key-pub key-algo [:asymmetric? :asym-cipher-algo] key-pub)
         ?ba-label (some-> (get role-labels role) as-ba)
         key-algo  (asym-cipher-key! asym-cipher-algo key-pub)]
     (case asym-cipher-algo
       :ecies-x25519-v1 (encrypt-ecies-x25519 key-pub ba-content ?ba-label)
       (:ml-kem-768-aes-kw-v1 :ml-kem-1024-aes-kw-v1 :ml-kem-768-x25519-aes-kw-v1) (encrypt-ml-kem key-algo role key-pub ba-content)
       (let [cipher (as-asymmetric-cipher asym-cipher-algo)]
         (.init    cipher javax.crypto.Cipher/ENCRYPT_MODE key-pub
           (if ?ba-label (rsa-oaep-params-labelled ?ba-label) rsa-oaep-params) (srng))
         (.doFinal cipher ba-content))))))

(defn decrypt-asymmetric
  "Takes `asym-cipher-algo` as `encrypt-asymmetric`.
  Needs the `role` used to encrypt, see `encrypt-asymmetric`."
  (^bytes [asym-cipher-algo key-algo key-prv ba-encrypted-content] (decrypt-asymmetric asym-cipher-algo key-algo key-prv ba-encrypted-content nil))
  (^bytes [asym-cipher-algo key-algo key-prv ba-encrypted-content role]
   (let [key-prv   (as-key-prv key-algo [:asymmetric? :asym-cipher-algo] key-prv)
         ?ba-label (some-> (get role-labels role) as-ba)
         key-algo  (asym-cipher-key! asym-cipher-algo key-prv)]
     (case asym-cipher-algo
       :ecies-x25519-v1 (decrypt-ecies-x25519 key-prv ba-encrypted-content ?ba-label)
       (:ml-kem-768-aes-kw-v1 :ml-kem-1024-aes-kw-v1 :ml-kem-768-x25519-aes-kw-v1) (decrypt-ml-kem key-algo role key-prv ba-encrypted-content)
       (let [cipher  (as-asymmetric-cipher asym-cipher-algo)
             decrypt (fn [^java.security.spec.AlgorithmParameterSpec params]
                       (.init    cipher javax.crypto.Cipher/DECRYPT_MODE key-prv params)
                       (.doFinal cipher ba-encrypted-content))]
         (if ?ba-label
           (decrypt (rsa-oaep-params-labelled ?ba-label)) ; No legacy fallback
           (try
             (decrypt rsa-oaep-params)
             (catch javax.crypto.BadPaddingException e
               (try (decrypt rsa-oaep-params-bc) (catch javax.crypto.BadPaddingException _ (throw e)))))))))))

;;;; Asymmetric ciphers using 2 keypairs
;; Note that >2 party key-agreement is possible, but impractical since it
;; needs multiple (combinatorial!) passing of awkward partial agreements
;; between parties.
;;
;; In practice, it's often better (simpler and more flexible) to instead do
;; something like the following for parties `p1` ... `pn`:
;;   - `p1` acts as owner/hub, generates a random key `rk`
;;   - `p1` then shares `rk` with `pi`s using pairwise DH
;;
;;   Note that this also easily supports the addition + removal of
;;   participants (removal => `p1` rotate key).
;;
;;   Ref. <https://stackoverflow.com/a/58993471/1982742>,
;;        <https://crypto.stackexchange.com/a/1026/106804>

(let [tl:ka-dh       (enc/threadlocal (javax.crypto.KeyAgreement/getInstance "DiffieHellman")) ; PKCS #3
      tl:ka-ecdh     (enc/threadlocal (javax.crypto.KeyAgreement/getInstance "ECDH")) ; RFC 3278
      tl:ka-xdh      (enc/threadlocal (javax.crypto.KeyAgreement/getInstance "XDH"))  ; RFC 7748
      ;; tl:ka-ecmqv (enc/threadlocal (javax.crypto.KeyAgreement/getInstance "ECMQV"))
      ]

  (defn as-key-agreement
    "Returns `javax.crypto.KeyAgreement`, or throws.
    Takes `ka-algo` ∈ #{:dh :ecdh :xdh}."
    ^javax.crypto.KeyAgreement [ka-algo]
    (case ka-algo
      :dh   (.get tl:ka-dh)
      :ecdh (.get tl:ka-ecdh)
      :xdh  (.get tl:ka-xdh)
      (truss/unexpected-arg! ka-algo
        {:expected #{:dh :ecdh :xdh}
         :context  `as-key-agreement}))))

(defn key-shared-create
  "Returns the shared key generated by the given key agreement
  protocol and input private and public keys:

    (bytes=
      (key-shared-create :dh participant1-key-prv participant2-key-pub)
      (key-shared-create :dh participant2-key-prv participant1-key-pub))
    => true

  Takes `ka-algo` ∈ #{:dh :ecdh :xdh}."
  ^bytes [ka-algo key-algo participant1-key-prv participant2-key-pub]
  (let [ka      (as-key-agreement ka-algo)
        key-prv (as-key-prv key-algo [:asymmetric? :ka-algo] participant1-key-prv)
        key-pub (as-key-pub key-algo [:asymmetric? :ka-algo] participant2-key-pub)]
    (.init           ka key-prv (srng))
    (.doPhase        ka key-pub true)
    (let [secret (.generateSecret ka)]
      ;; Some X25519 providers return all zeros for a low-order input (RFC 7748 §6.1).
      (when (and (= ka-algo :xdh) (java.security.MessageDigest/isEqual secret (byte-array 32)))
        (truss/ex-info! "Invalid all-zero X25519 shared secret" {}))
      secret)))

;;;; Signatures

(defn- sig-rsa-pss [md-name mgf1-spec salt-len]
  (doto (java.security.Signature/getInstance "RSASSA-PSS")
    (.setParameter (java.security.spec.PSSParameterSpec. md-name "MGF1" mgf1-spec (int salt-len) 1))))

(let [tl:sig-sha-256-rsa     (enc/threadlocal (java.security.Signature/getInstance "SHA256withRSA"))
      tl:sig-sha-512-rsa     (enc/threadlocal (java.security.Signature/getInstance "SHA512withRSA"))
      tl:sig-sha-256-rsa-pss (enc/threadlocal (sig-rsa-pss "SHA-256" java.security.spec.MGF1ParameterSpec/SHA256 32))
      tl:sig-sha-512-rsa-pss (enc/threadlocal (sig-rsa-pss "SHA-512" java.security.spec.MGF1ParameterSpec/SHA512 64))
      tl:sig-sha-256-ecdsa   (enc/threadlocal (java.security.Signature/getInstance "SHA256withECDSA"))
      tl:sig-sha-512-ecdsa   (enc/threadlocal (java.security.Signature/getInstance "SHA512withECDSA"))
      tl:sig-ed25519         (enc/threadlocal (java.security.Signature/getInstance "Ed25519"))]

  (defn- as-signature
    "Returns `java.security.Signature` or throws.
    Takes `sig-algo` ∈ #{:sha-<nbits>-rsa :sha-<nbits>-rsa-pss :sha-<nbits>-ecdsa :ed25519 :ml-dsa-<n>}."
    ^java.security.Signature [sig-algo]
    (case sig-algo
      :sha-256-rsa     (.get tl:sig-sha-256-rsa)
      :sha-512-rsa     (.get tl:sig-sha-512-rsa)
      :sha-256-rsa-pss (.get tl:sig-sha-256-rsa-pss)
      :sha-512-rsa-pss (.get tl:sig-sha-512-rsa-pss)
      :sha-256-ecdsa   (.get tl:sig-sha-256-ecdsa)
      :sha-512-ecdsa   (.get tl:sig-sha-512-ecdsa)
      :ed25519         (.get tl:sig-ed25519)
      (:ml-dsa-65 :ml-dsa-87) (pq-jca! sig-algo (fn [pset] (java.security.Signature/getInstance ^String pset))) ; Pure, empty context
      (truss/unexpected-arg! sig-algo
        {:expected #{:sha-<nbits>-rsa :sha-<nbits>-rsa-pss :sha-<nbits>-ecdsa :ed25519 :ml-dsa-<n>}
         :context  `as-signature}))))

(let [ba-ml-dsa-65-prefix (as-ba "Tempel ML-DSA-65 v1")
      ba-ml-dsa-87-prefix (as-ba "Tempel ML-DSA-87 v1")]
  (defn- signature-update [^java.security.Signature sig sig-algo ba-content]
    (case sig-algo ; Domain separation
      :ml-dsa-65 (.update sig ^bytes ba-ml-dsa-65-prefix)
      :ml-dsa-87 (.update sig ^bytes ba-ml-dsa-87-prefix)
      nil)
    (.update sig ^bytes ba-content)))

;; Hybrid `:ml-dsa-65-ed25519` signature: ML-DSA-65 (3309 bytes) || Ed25519 (64 bytes)
;; signatures, each over UTF-8 "Tempel ML-DSA-65-Ed25519 v1" || content. Both must verify.
(let [ba-label (hybrid-label :ml-dsa-65-ed25519)
      sigs     (fn [] [(pq-jca! :ml-dsa-65-ed25519 (fn [pset] (java.security.Signature/getInstance ^String pset))) ; Pure, empty context
                       (as-signature :ed25519)])
      update!  (fn [^java.security.Signature sig ^bytes ba-content] (.update sig ^bytes ba-label) (.update sig ba-content) sig)]

  (defn- hybrid-sign ^bytes [^HybridSigPrv key-prv ba-content]
    (let [[s-ml-dsa s-ed25519] (sigs)
          sign (fn [^java.security.Signature sig ^java.security.PrivateKey key]
                 (.initSign sig key (srng))
                 (.sign ^java.security.Signature (update! sig ba-content)))]
      (bytes/ba-join
        (sign s-ml-dsa  (.-ml-dsa  key-prv))
        (sign s-ed25519 (.-ed25519 key-prv)))))

  (defn- hybrid-verify [^HybridSigPub key-pub ba-content ^bytes ba-sig]
    (let [[s-ml-dsa s-ed25519] (sigs)
          verify (fn [^java.security.Signature sig ^java.security.PublicKey key from to]
                   (.initVerify sig key)
                   (.verify ^java.security.Signature (update! sig ba-content)
                     (java.util.Arrays/copyOfRange ba-sig (int from) (int to))))]
      (and (== (alength ba-sig) (+ 3309 64))
        (verify s-ml-dsa  (.-ml-dsa  key-pub) 0    3309)
        (verify s-ed25519 (.-ed25519 key-pub) 3309 (+ 3309 64))))))

(defn signature-create
  "Returns the signature created by signing the given content with the
  given private key.

  Takes `sig-algo` ∈ #{:sha-<nbits>-rsa :sha-<nbits>-rsa-pss :sha-<nbits>-ecdsa :ed25519 :ml-dsa-<n>
                       :ml-dsa-65-ed25519}."
  ^bytes [sig-algo key-algo signer-key-prv ba-content]
  (let [signer-key-prv (as-key-prv key-algo [:asymmetric? :sig-algo] signer-key-prv)]
    (if (identical? sig-algo :ml-dsa-65-ed25519)
      (hybrid-sign signer-key-prv ba-content)
      (let [sig (as-signature sig-algo)]
        (.initSign       sig signer-key-prv (srng))
        (signature-update sig sig-algo ba-content)
        (.sign           sig)))))

(defn signature-verify
  "Returns true iff the given signature was created by signing the given
    content with the private key corresponding to the given public key.

    I.e. verifies if the keypair owner signed this content.

    Takes `sig-algo` ∈ #{:sha-<nbits>-rsa :sha-<nbits>-rsa-pss :sha-<nbits>-ecdsa :ed25519 :ml-dsa-<n>
                         :ml-dsa-65-ed25519}."
  [sig-algo key-algo signer-key-pub ba-content ba-signature]
  (let [signer-key-pub (as-key-pub key-algo [:asymmetric? :sig-algo] signer-key-pub)]
    (if (identical? sig-algo :ml-dsa-65-ed25519)
      (hybrid-verify signer-key-pub ba-content ba-signature)
      (let [sig (as-signature sig-algo)]
        (.initVerify      sig signer-key-pub)
        (signature-update sig sig-algo ba-content)
        (.verify          sig ^bytes ba-signature)))))

;;;; Derived keys, etc.

(do
  ;; Random 512 bit consts generated with (vec (rand-ba 64))
  (def ^:private const-ba-derive-iv->salt    (byte-array [74 60 68 101 58 -66 110 -53 44 -85 96 27 122 37 105 -3 -96 125 62 -106 121 -116 58 38 87 29 120 -99 84 7 -93 -42 -118 61 -67 19 -110 -26 -33 -123 -24 -79 89 -58 -62 45 118 14 6 42 -119 -79 -49 10 88 80 10 -105 15 -26 67 3 20 0]))
  (def ^:private const-ba-derive-key0->key1  (byte-array [31 69 -48 -116 116 122 -87 -112 -49 16 43 -76 58 117 116 -113 124 53 -76 113 104 28 103 36 8 -11 -3 -34 -78 63 18 -5 -120 17 -47 -101 81 -90 -100 -24 -83 -53 46 78 -36 75 118 122 -111 27 -6 -83 -15 107 -52 20 -76 -77 3 124 1 -70 -47 -46]) )
  (def ^:private const-ba-derive-key1->key2  (byte-array [-20 79 35 72 -46 -91 -11 -32 -26 -67 -102 102 -77 103 -74 94 26 -20 1 11 66 -26 74 87 -68 -119 -68 -122 -92 51 -87 80 -12 -78 109 -58 -9 59 -41 -31 -81 -1 36 -18 5 -54 25 50 -75 4 45 -24 -109 98 -73 -61 -18 59 96 -91 77 -75 -32 -41]))
  (def ^:private const-ba-derive-key1->ehmac (byte-array [-126 3 -69 42 -54 125 -116 -30 20 -64 -96 -16 24 80 22 112 -57 25 -68 25 81 113 9 -105 -25 40 37 95 75 -11 41 30 -120 98 -74 -106 -36 96 54 126 52 -26 3 97 -86 -101 -41 -36 107 9 93 119 59 -32 -79 -100 -81 41 36 69 125 -14 -26 26])))

(defn ba-akm! [ba-akm]
  (when-not (or (nil? ba-akm) (enc/bytes? ba-akm)) ; Else would be silently ignored
    (truss/ex-info! "`:ba-akm` must be a byte[]" {:given {:type (type ba-akm)}})))

(do
  (defn derive-ba-salt  "ba-iv -> ba-salt"                 ^bytes [hash-algo ba-iv               ] (hmac hash-algo ba-iv                const-ba-derive-iv->salt))
  (defn derive-ba-key1  "User/password key (key0) -> key1" ^bytes [hash-algo ba-key0 ba-iv ba-akm]
    (ba-akm! ba-akm)
    (hmac hash-algo ba-key0 ba-iv ba-akm const-ba-derive-key0->key1))
  (defn derive-ba-ehmac "key1 -> embedded HMAC"            ^bytes [hash-algo ba-key1 ba-iv ba-cnt] (hmac hash-algo ba-key1 ba-iv ba-cnt const-ba-derive-key1->ehmac))
  (defn derive-ba-key2  "key1 -> final key (key2)"         ^bytes [hash-algo ba-key1 ba-iv       ] (hmac hash-algo ba-key1 ba-iv        const-ba-derive-key1->key2)))

(defn write-ehmac
  "Generates HMAC of output stream's content up to this point, and writes
  it to stream."
  [out ^java.io.ByteArrayOutputStream baos embed-hmac? hash-algo ba-key1 ba-iv]
  (if-not embed-hmac?
    (bytes/write-dynamic-ba out nil)
    (let [ba-to-hash (.toByteArray baos) ; Hash all content so far
          ba-ehmac   (derive-ba-ehmac hash-algo ba-key1 ba-iv ba-to-hash)]
      (bytes/write-dynamic-ba out ba-ehmac))))

(defn read-ehmac*
  "Returns [idx-ehmac ?ba-ehmac]"
  [in ^java.io.ByteArrayInputStream bais ^bytes ba-in]
  (let [idx-ehmac (- (alength ba-in) (.available bais)) ; Current pos in `ba-in`
        ?ba-ehmac (df/read-dynamic-?ba in)]
    [idx-ehmac ?ba-ehmac]))

(defn ehmac-pass?
  "Generates HMAC of output stream's content up to embedded HMAC, and compares
  to the embedded HMAC. Returns true iff the two match."
  [ehmac* ba-in hash-algo ba-key1 ba-iv]
  (let [[idx-ehmac ?ba-ehmac] ehmac*]
    (if-let [ba-ehmac-ref ?ba-ehmac]
      (let [ba-to-hash (bytes/ba->sublen idx-ehmac ba-in)
            ba-ehmac   (derive-ba-ehmac hash-algo ba-key1 ba-iv ba-to-hash)]
        (java.security.MessageDigest/isEqual ba-ehmac ba-ehmac-ref))
      true)))

;;;; Common error messages

(do
  (def ^:const error-msg-bad-backup-key "Failed to decrypt Tempel data (with backup key)")
  (def ^:const error-msg-bad-pwd        "Failed to decrypt Tempel data (with password)")
  (def ^:const error-msg-bad-ehmac      "Unexpected HMAC: bad decryption key, or corrupt data.")
  (def ^:const error-msg-missing-ehmac
    (str "Missing HMAC: required for encrypted keychains, CBC data, and with `:require-hmac? true`. "
      "To recover trusted legacy data, decrypt with `:ignore-hmac? true`, then re-encrypt."))
  (def error-msgs-missing-ehmac-strict
    {:ml-kem     "Missing HMAC: always required for data with ML-KEM keys, so the data is corrupt or was modified."
     :signed     "Missing HMAC: always required for signed encryption, so the data is corrupt or was modified."}))

(defn ehmac-required?
  "Returns true iff data encrypted with `sym-cipher-algo` needs an embedded HMAC
  for integrity, i.e. the cipher isn't AEAD (`:aes-cbc-*-deprecated`)."
  [sym-cipher-algo] (not (sck-can-aad? (as-symmetric-cipher-kit sym-cipher-algo))))

(defn ehmac-required!
  "Throws if an HMAC is required but absent. Checked before key derivation so
  that legacy data without an HMAC fails with a clear error rather than
  looking like a bad password or key. `?strict` (the reason, a key of
  `error-msgs-missing-ehmac-strict`) always requires one."
  ([ehmac* ignore-hmac? required?] (ehmac-required! ehmac* ignore-hmac? required? nil))
  ([ehmac* ignore-hmac? required? ?strict]
   (when (nil? (second ehmac*))
     (enc/cond
       ?strict                            (truss/ex-info! (get error-msgs-missing-ehmac-strict ?strict) {:missing-hmac? true, :ml-kem? (= ?strict :ml-kem)})
       (and required? (not ignore-hmac?)) (truss/ex-info! error-msg-missing-ehmac {:missing-hmac? true})))))

(defn ehmac-checker
  "Checks required MAC presence before key derivation. Returns a function
  that authenticates the envelope with key1 once it becomes available."
  [ehmac* ba-envelope hash-algo ba-iv ignore? required? ?strict]
  (let [ignore? (and ignore? (not ?strict))]
    (ehmac-required! ehmac* ignore? required? ?strict)
    (fn [key1]
      (if (or ignore? (ehmac-pass? ehmac* ba-envelope hash-algo key1 ba-iv))
        key1
        (truss/ex-info! error-msg-bad-ehmac {})))))
