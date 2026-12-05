(ns ^:no-doc taoensso.tempel.df
  "Private ns, implementation detail.
  Data format stuff."
  (:require
   [taoensso.truss :as truss :refer [have have?]]
   [taoensso.encore       :as enc]
   [taoensso.encore.bytes :as bytes])

  (:import
   [java.io
    DataOutput DataOutputStream
    DataInput  DataInputStream]))

(comment
  (remove-ns 'taoensso.tempel.df)
  (:api (enc/interns-overview)))

;;;; Bounded envelope fields

(defn- read-size ^long [^DataInputStream in]
  (let [n (bytes/read-dynamic-uint in)]
    (when (> n (.available in))
      (throw (java.io.EOFException. "Tempel field exceeds remaining input")))
    n))

(defn read-dynamic-ba  ^bytes [in] (bytes/read-ba  in (read-size in)))
(defn read-dynamic-?ba        [in] (bytes/read-?ba in (read-size in)))
(defn read-dynamic-str       [in] (bytes/utf8-ba->str   (read-dynamic-ba  in)))
(defn read-dynamic-?str      [in] (bytes/?utf8-ba->?str (read-dynamic-?ba in)))
(defn skip-dynamic-ba [^DataInputStream in] (.skipBytes in (read-size in)))

;;;; IDs
;; - `kid` => keyword id, used to uniquely identify some algo/kit/etc.
;; - `bid` => byte    id, used to uniquely freeze (serialize) some `kid`.
;;   - All standard `bid`s should be ∈ ℕ[0,126].
;;   - All `bid`s currently hard-coded, closed to extension.
;;   - `bid` 127           reserved for possible later use by >1 byte ids.
;;   - `bid`s ∈ ℤ[-128,-1] reserved for possible later use by users.
;;   - `bid`s included in envelope data during encryption so that decryption
;;     can automatically identify the correct config. This enables easy
;;     automatic migration of kit/algo/etc. over time.

(def ^:private ^:const error-msg-newer-version
  "The data might have been written by a newer version of Tempel, or it might be corrupt.")

(def ^:private ^:const error-msg-not-tempel
  "The data might not have been written by Tempel, or it might be corrupt.")

(let [m-ids
      (let [+entries
            (fn [acc kind m-kids-by-bid]
              (-> acc
                (assoc-in [:by-bid kind]                 m-kids-by-bid)
                (assoc-in [:by-kid kind] (enc/invert-map m-kids-by-bid))))]

        (-> {}
          (+entries :envelope
            {; 0 nil
             1 :encrypted-with-symmetric-key-v1
             2 :encrypted-with-password-v1
             3 :encrypted-with-1-keypair-hybrid-v1
             4 :encrypted-with-1-keypair-simple-v1
             5 :encrypted-with-2-keypairs-v1
             6 :encrypted-keychain-v1
             7 :keychain-prv-v1
             8 :keychain-pub-v1
             9 :signed-v1
             ;; 10 Unpublished v1.3 development format, don't reuse
             11 :encrypted-signed-with-2-keypairs-v1})

          (+entries :pbkdf-algo
            {0 nil
             1 :pbkdf2-hmac-sha-256-v1
             2 :scrypt-r8p1-v1
             3 :sha-512-v1-deprecated})

          (+entries :sym-cipher-algo
            {; 0 nil
             1 :aes-gcm-128-v1
             2 :aes-gcm-256-v1
             3 :aes-cbc-128-v1-deprecated
             4 :aes-cbc-256-v1-deprecated
             5 :chacha20-poly1305-v1})

          (+entries :asym-cipher-algo
            {; 0 nil
             1 :rsa-oaep-sha-256-mgf1
             2 :ecies-x25519-v1
             3 :ml-kem-768-aes-kw-v1
             4 :ml-kem-1024-aes-kw-v1
             5 :ml-kem-768-x25519-aes-kw-v1})

          (+entries :sig-algo
            {; 0 nil
             1 :sha-256-rsa
             2 :sha-512-rsa
             3 :sha-256-ecdsa ; Read only
             4 :sha-256-ecdsa ; Read + write
             5 :sha-512-ecdsa
             6 :sha-256-rsa-pss
             7 :sha-512-rsa-pss
             8 :ed25519
             9 :ml-dsa-65
             10 :ml-dsa-87
             11 :ml-dsa-65-ed25519})

          ;; Read both SHA-256 ECDSA ids, but always write v1.2's id
          ;; (inverted map would otherwise choose arbitrarily)
          (assoc-in [:by-kid :sig-algo :sha-256-ecdsa] 4)

          (+entries :ka-algo
            {; 0 nil
             1 :dh
             2 :ecdh
             3 :xdh})

          (+entries :key-algo
            {; 0  nil
             1  :symmetric
             2  :rsa-1024
             3  :rsa-2048
             4  :rsa-3072
             5  :rsa-4096
             6  :dh-1024
             7  :dh-2048
             8  :dh-3072
             9  :dh-4096
             10 :ec-secp256r1
             11 :ec-secp384r1
             12 :ec-secp521r1
             13 :x25519
             14 :ed25519
             15 :ml-kem-768
             16 :ml-dsa-65
             17 :ml-kem-1024
             18 :ml-dsa-87
             19 :ml-kem-768-x25519
             20 :ml-dsa-65-ed25519})

          (+entries :key-type
            {0 nil ; For removed ckey entries
             1 :sym
             2 :pub
             3 :prv})

          (+entries :hash-algo
            {; 0 nil
             1 :md5
             2 :sha-1
             3 :sha-256
             4 :sha-512})))

      lup
      (fn lookup-id [m kind id thaw?]
        (if-let [e (find m id)]
          (val e)
          (truss/ex-info!
            (if thaw?
              (str "Unexpected Tempel identifier: `" id "`. " error-msg-newer-version)
              (str "Unexpected Tempel identifier: `" id "`"))
            {:identifier {:kind kind, :value id, :type (type id)}
             :expected   (set (keys m))})))]

  (let [m (:by-kid m-ids)] (defn- freeze-kid [kind kid] (-> m (lup kind kind false) (lup kind kid false))))
  (let [m (:by-bid m-ids)] (defn- thaw-bid   [kind bid] (-> m (lup kind kind true)  (lup kind bid true)))))

(comment
  (thaw-bid :envelope (freeze-kid :envelope :encrypted-with-symmetric-key-v1))
  (thaw-bid :key-algo (freeze-kid :key-algo :symmetric)))

(defn write-kid [^DataOutput out kind kid] (.writeByte out (freeze-kid kind kid)))
(defn  read-kid
  ([^DataInput in kind             ] (thaw-bid kind (.readByte in)))
  ([^DataInput in kind expected-kid]
   (let [kid   (read-kid in kind)
         pass? (if (set?    expected-kid)
                 (contains? expected-kid kid)
                 (=         expected-kid kid))]
     (if pass?
       kid
       (truss/ex-info! (str "Unexpected Tempel identifier: `" kid "`. " error-msg-newer-version)
         {:identifier {:actual kid, :expected expected-kid}
          :kind       kind})))))

;;;; Headers, etc.

(let [ba-head (bytes/str->utf8-ba "TPL")]
  (defn write-head [^DataOutput out] (.write out ba-head))
  (defn  read-head [^DataInput   in]
    (try
      (let [ba (bytes/read-ba in 3)] ba)
      (catch java.io.EOFException _ nil)))

  (defn read-head? [^DataInput in] (when-let [ba (read-head in)] (enc/ba= ba ba-head)))
  (defn read-head! [^DataInput in]
    (let [ba (read-head in)]
      (or
        (and ba (enc/ba= ba ba-head))
        (truss/ex-info! (str "Expected Tempel header not found in data stream. " error-msg-not-tempel)
          {:read {:actual (vec ba), :expected (vec ba-head)}})))))

(defn write-resv       [^DataOutput out] (bytes/write-dynamic-ba out nil))
(defn  read-resv ^long [^DataInput   in] (long (.readByte in)))
(defn  read-resv!      [^DataInput   in]
  (let [b (read-resv in)]
    (or
      (== b (bytes/from-ubyte 0))
      (truss/ex-info!
        (str "Reserved Tempel extension point unexpectedly in use. " error-msg-newer-version)
        {:value {:actual b, :expected 0}}))))

;;;; Flags
;; Efficient (BitSet) flag storage

(let [;; Can store 8 flags in 1 byte:
      ;;   - 5x Indexes 0->4 reserved for global flags (base schema)
      ;;   - 3x Indexes 5->7 reserved for local  flags (schema+)
      base-schema-freeze {:has-hmac 0 :has-backup-key 1}
      base-schema-thaw   (enc/invert-map base-schema-freeze)]

  (defn write-flags
    "m-flags: {:keys [has-hmac has-backup-key]} "
    [^DataOutput out schema+ m-flags]
    (let [flags    (reduce-kv (fn [acc k v] (if v (conj acc k) acc)) #{} m-flags)
          schema   (enc/merge base-schema-freeze schema+)
          ba-flags (bytes/freeze-set schema flags)]
      (bytes/write-dynamic-ba out ba-flags)))

  (defn skip-flags [^DataInput in] (skip-dynamic-ba in))
  (defn read-flags [^DataInput in schema+]
    (when-let [ba (read-dynamic-?ba in)]
      (let [schema (enc/merge base-schema-thaw schema+)]
        (try
          (bytes/thaw-set schema ba)
          (catch Throwable t
            (truss/ex-info! (str "Unexpected Tempel flag encountered. " error-msg-newer-version)
              {} t)))))))

(comment (vec (bytes/freeze-set {0 0 1 1 2 2 3 3 4 4 5 5 6 6 7 7} #{0 1 2 3 4 5 6 7})))

(defn ml-kem-envelope?
  "Returns the ML-KEM (incl. hybrid) key-algo of a nested envelope, or falsey.
  Checks only the receiver header. An unused recovery copy may be absent,
  corrupt, or from a newer version."
  [ba]
  (when ba
    (try
      (bytes/with-in [in] ba
        (when (and (read-head? in) (= :encrypted-with-1-keypair-hybrid-v1 (read-kid in :envelope)))
          (skip-flags in)
          (skip-dynamic-ba in) ; AAD
          (#{:ml-kem-768 :ml-kem-1024 :ml-kem-768-x25519} (read-kid in :key-algo))))
      (catch java.io.IOException _ false)
      (catch clojure.lang.ExceptionInfo _ false))))

;;;; Envelope data formats

(def reference-data-formats
  "{<envelope-id> [[<num-bytes> <purpose>] ...]}.
    - Public data includes: flags, aad, content, key-algo, key-ids
    - Other  data in order: other algos, params, content"

  '{:encrypted-with-password-v1
    [:public-data [3 head] [1 env] [$ ?ba-flags] [$ ?ba-aad]
     :main [1 hash-algo] [1 sym-cipher-algo] [1 pbkdf-algo] [2 pbkdf-nwf] [$ ba-salt] [$ ba-iv] [$ ba-ecnt] [$ ?ba-ekey1b]
     :end  [1 resv] [$ ?ba-ehmac] [1 resv]]

    :encrypted-with-symmetric-key-v1
    [:public-data [3 head] [1 env] [$ ?ba-flags] [$ ?ba-aad] [$ ?key-id]
     :main [1 hash-algo] [1 sym-cipher-algo] [$ ba-iv] [$ ba-ecnt] [$ ?ba-ekey1b]
     :end  [1 resv] [$ ?ba-ehmac] [1 resv]]

    ;; ML-KEM (incl. hybrid) ba-ekey0: [KEM ciphertext][40-byte AES-256-KW (RFC 3394) of
    ;; 32-byte key0], fixed length. KEK: HKDF-SHA-256 (zero salt) of KEM shared secret, with
    ;; DER CMSORIforKEMOtherInfo (RFC 9629 §5) `info` binding a UKM per algo and role
    ;; (e.g. "Tempel ML-KEM-768-X25519 v1"), see `impl`. Hybrid `:ml-kem-768-x25519` KEM is
    ;; composite ML-KEM `id-MLKEM768-X25519-SHA3-256` (draft-ietf-lamps-pq-composite-kem-24):
    ;;   ciphertext: ML-KEM-768 ciphertext (1088 bytes) || ephemeral X25519 public key (32 bytes)
    ;;   secret:     SHA3-256(ML-KEM secret || X25519 secret || ephemeral X25519 public key
    ;;                        || receiver's X25519 public key || 0x5c2e2f2f5e5c)
    ;; With an ML-KEM primary key, any backup or sender copy needs ML-KEM at least as
    ;; strong, and hybrid if the primary is. ML-KEM profile: HMAC, hash-algo sha-256 or
    ;; sha-512, sym-cipher-algo aes-gcm-256 or chacha20-poly1305.
    :encrypted-with-1-keypair-<type>-v1 ; <type> ∈ #{hybrid simple}
    [:public-data [3 head] [1 env] [$ ?ba-flags] [$ ?ba-aad] [1 key-algo] [$ ?key-id]
     :main [?1 hash-algo] ?[1 sym-cipher-algo] [1 asym-cipher-algo] ?[$ ba-iv] [$ ba-ecnt] ?[$ ba-ekey0] ?[$ ?ba-ekey1b]
     :end  [1 resv] ?[$ ?ba-ehmac] ?[1 resv]]

    :encrypted-with-2-keypairs-v1
    [:public-data [3 head] [1 env] [$ ?ba-flags] [$ ?ba-aad] [1 key-algo] [$ ?receiver-key-id] [$ ?sender-key-id]
     :main [1 hash-algo] [1 ka-algo] [1 sym-cipher-algo] [$ ba-iv] [$ ba-ecnt] [$ ?ba-ekey1b]
     :end  [1 resv] [$ ?ba-ehmac] [1 resv]]

    ;; ML-DSA-<n> (incl. hybrid): hash-algo sha-512. Hybrid `:ml-dsa-65-ed25519` sig:
    ;;   ML-DSA-65 sig (3309 bytes) || Ed25519 sig (64 bytes), each over UTF-8
    ;;   "Tempel ML-DSA-65-Ed25519 v1" || signed bytes. Valid iff both verify.
    ;;   Tempel's own construction, not composite ML-DSA (RFC 10073), which needs
    ;;   an ML-DSA context string that the JDK doesn't support.
    :signed-v1
    [:public-data [3 head] [1 env] [$ ?ba-flags] [$ ?ba-aad] [1 key-algo] [$ ?key-id] [$ba-cnt]
     :main [1 hash-algo] [1 sig-algo] [$ ba-sig]
     :end  [1 resv]]

    ;; As `:encrypted-with-1-keypair-hybrid-v1`, with receiver's key, and:
    ;;   - Always has HMAC
    ;;   - Local flag 5 `:has-sender-copy`, iff sender copy (`sc-`) fields present
    ;;   - To extend: new header fields (behind a new flag) are signed, resv fields aren't
    ;;   - Random key0 wrapped for receiver (ekey0) and sender (sc-ekey0), post-AKM key1
    ;;     for backup (ekey1b, `:encrypted-with-1-keypair-<type>-v1`). Wraps bound to role
    ;;     labels (RSA-OAEP label, ECIES AES-GCM AAD, ML-KEM UKM):
    ;;     ekey0    "Tempel signed-with-2-keypairs v1 receiver"
    ;;     sc-ekey0 "Tempel signed-with-2-keypairs v1 sender"
    ;;     ekey1b   "Tempel signed-with-2-keypairs v1 backup"
    ;;   - ML-KEM receiver or sender copy: ML-KEM profile. ML-KEM receiver:
    ;;     sender copy and backup also ML-KEM, at least as strong (hybrid for hybrid).
    ;;   - Sender's signature over transcript of 4-byte big-endian length-prefixed fields:
    ;;     "Tempel signed-with-2-keypairs v1", sig-algo name (e.g. "ed25519"),
    ;;     sender's, receiver's, and sender copy's (else empty) key fingerprint,
    ;;     ?sender-key-id as in ecnt (else empty), key1 commitment (32-byte
    ;;     HMAC-SHA-256 keyed with post-AKM key1 over "Tempel signed-with-2-keypairs v1 key1",
    ;;     recomputed by readers, never stored), header (all bytes before ba-ecnt's
    ;;     length prefix), ba-cnt.
    ;;     ML-DSA-<n> prepends the UTF-8 bytes "Tempel ML-DSA-<n> v1" before signing.
    ;;     `:ml-dsa-65-ed25519`: see `:signed-v1`.
    ;;   - Key fingerprint (fp): 64-byte SHA-512 of DER SubjectPublicKeyInfo. EC keys
    ;;     always use RFC 5480 named curve SPKI with uncompressed point
    ;;     (0x04 || X || Y, each coordinate fixed-width big-endian). Hybrids instead use
    ;;     UTF-8 "Tempel <name> v1" || public key-cnt, e.g. "Tempel ML-KEM-768-X25519 v1",
    ;;     "Tempel ML-DSA-65-Ed25519 v1" (unlike SPKI, can't begin with 0x30). Readers
    ;;     check fps against their own or trusted keys.
    :encrypted-signed-with-2-keypairs-v1
    [:public-data [3 head] [1 env] [$ ?ba-flags] [$ ?ba-aad] [1 key-algo] [$ ?receiver-key-id]
     :main
     [1 hash-algo] [1 sym-cipher-algo] [1 asym-cipher-algo] [$ ba-iv] [$ ba-ekey0]
     ?[1 sc-key-algo] ?[$ sc-ba-ekey0] [$ ?ba-ekey1b] [$ ba-ecnt]
     :end  [1 resv] [$ ba-ehmac] [1 resv]
     :ecnt
     [1 sig-algo] [1 sender-key-algo] [$ ?sender-key-id] [$ ba-receiver-fp]
     [$ ?ba-sc-fp] [$ ba-sig] [$ ba-cnt] [1 resv]]

    :encrypted-keychain-v1
    [:public-data [3 head] [1 env] [$ ?ba-flags] [$ ?ba-aad] [$ ba-kc-pub] [$ ?key-id] [1 resv]
     :main
     [1 hash-algo] [1 sym-cipher-algo] [1 pbkdf-algo] [2 pbkdf-nwf] [$ ba-salt] [$ ?ba-ekey0]
     [$ ba-iv] [$ ba-ecnt] [1 resv] [$ ba-ekey] [$ ?ba-ekey1b]
     :end [1 resv] [$ ?ba-hmac] [1 resv]]

    ;; key-cnt: symmetric key, X.509 SubjectPublicKeyInfo, or PKCS#8. Except hybrids
    ;; (raw public keys, Tempel private key). `:ml-kem-768-x25519` (as composite ML-KEM):
    ;;   :pub raw ML-KEM-768 encapsulation key (1184 bytes) || raw X25519 public key (32 bytes)
    ;;   :prv [$ ML-KEM-768 PKCS#8] [$ X25519 PKCS#8] (X25519 public key derived on decode)
    ;; `:ml-dsa-65-ed25519`:
    ;;   :pub raw ML-DSA-65 public key (1952 bytes) || raw Ed25519 public key (32 bytes)
    ;;   :prv [$ ML-DSA-65 PKCS#8] [$ Ed25519 PKCS#8]
    :keychain-<part>-v1 ; <part> ∈ #{prv pub}
    [:public-data [3 head] [1 env] [$ ?ba-flags] [1 resv] [2 n-entries] [1 resv]
     :rest
     [[[$ key-id] [1 key-type] ?[[1 key-algo] [2 key-priority] [$ key-cnt]]] ...]
     [1 resv]]})
