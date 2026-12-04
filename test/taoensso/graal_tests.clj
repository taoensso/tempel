(ns taoensso.graal-tests
  (:require [taoensso.tempel :as tempel])
  (:gen-class))

(defn- round-trip [cipher-algo sig-algo]
  (let [content (byte-array [1 2 3])
        receiver (tempel/keypair-create cipher-algo)
        signer   (tempel/keypair-create sig-algo)]
    (assert (java.util.Arrays/equals content
              ^bytes (tempel/decrypt-with-1-keypair
                       (tempel/encrypt-with-1-keypair content receiver) receiver))
      (str cipher-algo " decryption failed"))
    (assert (java.util.Arrays/equals content
              ^bytes (tempel/signed (tempel/sign content signer) signer {:return :ba-content}))
      (str sig-algo " verification failed"))
    (let [sender-read (tempel/keypair-create cipher-algo) ; PQ signing keys can't encrypt
          ba-enc (tempel/encrypt-signed-with-2-keypairs content {:from signer, :to receiver, :sender-read-key sender-read})]
      (assert (java.util.Arrays/equals content
                ^bytes (tempel/decrypt-signed-with-2-keypairs ba-enc {:as-receiver receiver, :from signer}))
        (str cipher-algo "+" sig-algo " signed receiver failed"))
      (assert (java.util.Arrays/equals content
                ^bytes (tempel/decrypt-signed-with-2-keypairs ba-enc {:as-sender signer, :sender-read-key sender-read, :to receiver}))
        (str cipher-algo "+" sig-algo " signed sender failed")))))

(defn- pq? [] ; Expected, independent of Tempel's own check
  (let [v (Runtime/version), u (.update v)]
    (case (.feature v) 17 (>= u 21), 21 (>= u 13), 25 (>= u 4), 26 (>= u 2), (>= (.feature v) 27))))

(defn- default-keychain []
  (let [content (byte-array [1 2 3])
        kc      (try (tempel/keychain)
                  (catch clojure.lang.ExceptionInfo e
                    (assert (not (pq?)) (str "Default keychain failed: " (ex-message e)))
                    (assert (.contains (str (ex-message e)) "JVM support") (str "Unclear error: " (ex-message e)))
                    (tempel/keychain {:asymmetric-keypairs [:rsa-3072 :dh-3072]})))] ; Classical recipe
    (assert (java.util.Arrays/equals content
              ^bytes (tempel/decrypt-with-1-keypair (tempel/encrypt-with-1-keypair content kc) kc))
      "Default keychain decryption failed")
    (assert (= (if (pq?) :ml-dsa-65-ed25519 :rsa-3072) (:key-algo (tempel/public-data (tempel/sign content kc))))
      "Unexpected default signing key")))

(defn -main [& _]
  (default-keychain)
  (round-trip :x25519 :ed25519)
  (when (pq?)
    (round-trip :ml-kem-768        :ml-dsa-65)
    (round-trip :ml-kem-1024       :ml-dsa-87)
    (round-trip :ml-kem-768-x25519 :ml-dsa-65-ed25519))
  (shutdown-agents))
