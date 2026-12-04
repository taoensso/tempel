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
      (str sig-algo " verification failed"))))

(defn- pq? [] ; Expected, independent of Tempel's own check
  (let [v (Runtime/version), u (.update v)]
    (case (.feature v) 17 (>= u 21), 21 (>= u 13), 25 (>= u 4), 26 (>= u 2), (>= (.feature v) 27))))

(defn -main [& _]
  (round-trip :x25519 :ed25519)
  (when (pq?)
    (round-trip :ml-kem-768        :ml-dsa-65)
    (round-trip :ml-kem-1024       :ml-dsa-87)
    (round-trip :ml-kem-768-x25519 :ml-dsa-65))
  (shutdown-agents))
