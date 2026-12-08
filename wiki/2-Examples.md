See below for some simple **task-oriented examples** to give you an idea of what you can do with Tempel.

# Login system

We'll create and maintain a secret `KeyChain` for each user, storing these only in their encrypted form:

```clojure
(defonce my-users-db_
  ;; {<user-id> <encrypted-KeyChain>} or something equivalent for your real database
  (atom {}))

(defn get-encrypted-keychain
  "Returns user's encrypted `KeyChain`, or nil if no such user exists."
  [user-id]
  (get @my-users-db_ user-id))
```

## Create admin account

Let's start by manually creating a **privileged admin account**. We'll use this account's `KeyChain` as a backup key when encrypting the `KeyChain`s of other user accounts:

```clojure
(defonce admin-public-keychain
  (let [kc (tempel/keychain)]
    (swap! my-users-db_ assoc "Admin"
      (tempel/keychain-encrypt kc
        {:pbkdf-nwf :ref-2000-msecs
         :password  "admin-secret-password"}))
    ;; Pin the public keys from the trusted original, not unverified DB data.
    (tempel/keychain-thaw-public (tempel/keychain-freeze-public kc))))

admin-public-keychain
;; => #taoensso.tempel.KeyChain[{:n-pub 3, :secret? false} 0x47230e9]
```

Note that because of the high value of this admin account (it'll have access to all other user data), we've chosen to override (increase) the default password-stretching work factor (`:pbkdf-nwf`) from the `*config*` default of ~100 msecs to ~2000 msecs (reference timings).

This just means that we want it to take about 2 seconds to transform a password to a key. The longer this takes, the more difficult/expensive it'll make attempted brute-force attacks.

Note that it's a handy feature of Tempel to easily support different work factors like this on a per-item basis.

See the `*config*` [docstring](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#*config*) for more info on the `:pbkdf-nwf` option, etc.

## Create user account

```clojure
(defn user-create-new-account!
  "Creates a new `KeyChain` for user, and writes the encrypted `KeyChain` to DB.
  Returns the unencrypted `KeyChain`."
  [user-id user-password]

  (let [;; Create a new secret `KeyChain` for user.
        ;; This will include new random keys as specified in the `*config*` var.
        ;;
        ;; Default config should be reasonable for most users, but see the
        ;; var's docstring for details.
        unencrypted-keychain (tempel/keychain {})

        ;; Encrypt the user's `KeyChain` with their secret password.
        ;; Don't store password or unencrypted `KeyChain`!
        encrypted-keychain
        (tempel/keychain-encrypt unencrypted-keychain
          {:password   user-password
           :backup-key admin-public-keychain})]

    ;; Create account only if user doesn't already exist, otherwise
    ;; we'd replace (and lose) the existing user's `KeyChain`!
    (swap! my-users-db_
      (fn [db]
        (if (contains? db user-id)
          (throw (ex-info "User already exists" {:user-id user-id}))
          (assoc db user-id encrypted-keychain))))

    unencrypted-keychain))

(user-create-new-account! "Alice" "alice-secret-password")
(user-create-new-account! "Barry" "barry-secret-password")
```

## Log in

For a login that also requires a second factor, see the [MFA FAQ](./3-FAQ#can-i-use-sso-or-mfa-with-tempel).

```clojure
(defonce password-rate-limiter
  ;; Basic in-memory rate limiter to help protect against brute-force
  ;; attacks from the same user-id. In real applications you'll likely
  ;; want a persistent rate limiter for user-id, IP, etc.
  (tempel/rate-limiter
    {"1 attempt/s per 5 sec/s" [1        5000]
     "2 attempt/s per 1 min/s" [2 (* 1 60000)]
     "5 attempt/s per 5 min/s" [5 (* 5 60000)]}))

(comment
  (password-rate-limiter           "dummy-user-id")
  (password-rate-limiter :rl/reset "dummy-user-id"))

(defn user-log-in
  "Attempts to log user in.
  Returns user's unencrypted secret `KeyChain` on success, or throws."
  [user-id user-password]

  ;; Ensure a minimum runtime to help protect against timing attacks,
  ;; Ref. <https://en.wikipedia.org/wiki/Timing_attack>.
  (tempel/with-min-runtime 2000

    (if-let [rate-limited (password-rate-limiter user-id)]
      (throw (ex-info "Bad login attempt (rate limited)" {:limit-info rate-limited}))

      (or
        (when-let   [encrypted-keychain (get-encrypted-keychain user-id)]
          (when-let [decrypted-keychain
                     (tempel/keychain-decrypt encrypted-keychain
                       {:password user-password})]

            (password-rate-limiter :rl/reset user-id) ; Reset rate limiter
            decrypted-keychain))

        (throw
          (ex-info "Bad login attempt (bad user-id or password)"
            {:user-id user-id}))))))

(comment
  (password-rate-limiter :rl/reset "Alice")
  (user-log-in "Alice" "alice-secret-password") ; => Alice's secret `KeyChain`
  (user-log-in "Alice" "wrong-password")        ; => Throws
  )
```

## Change password

```clojure
(defn user-change-password!
  "Attempts to change user's password.
  Returns user's unencrypted secret `KeyChain` on success, or throws.

  Note that the user's underlying `KeyChain` doesn't actually change, only
  the password used for its encrypted form.

  I.e. changing a user's password doesn't automatically rotate their chain's
  internal keys. This is a useful property since key changes can be disruptive
  and are actually rarely needed."
  [user-id [old-user-password new-user-password]]

  (tempel/with-min-runtime 2000
    (if-let [rate-limited (password-rate-limiter user-id)]
      (throw (ex-info "Bad login attempt (rate limited)" {:limit-info rate-limited}))

      (or
        (when-let [old-encrypted-keychain (get-encrypted-keychain user-id)]
          (when-let [decrypted-keychain
                     (tempel/keychain-decrypt old-encrypted-keychain
                       {:password old-user-password})]

            (let [new-encrypted-keychain
                  (tempel/keychain-encrypt decrypted-keychain
                    {:password   new-user-password
                     :backup-key admin-public-keychain})] ; Keep for password resets

              (password-rate-limiter :rl/reset user-id)
              (swap! my-users-db_ assoc user-id new-encrypted-keychain)
              decrypted-keychain)))

        (throw
          (ex-info "Bad login attempt (bad user-id or password)"
            {:user-id user-id}))))))

(comment
  (password-rate-limiter :rl/reset "Alice")
  (user-change-password! "Alice" ["alice-secret-password" "alice-secret-password2"]) ; => Alice's secret `KeyChain`
  (user-change-password! "Alice" ["wrong-password"        "alice-secret-password2"]) ; => Throws
  )
```

## Reset forgotten password

This is where we'll make use of the backup admin key we setup earlier.

This example assumes trusted storage. **Backup recovery does not authenticate the
original user**: anyone with the admin public key can construct a recoverable
keychain. If database writes are untrusted, authenticate the stored envelope
separately (for example, with a signature and a pinned verification key) before
resetting a password. Pin the admin public key in trusted configuration too.

```clojure
(defn user-reset-forgotten-password!
  "Uses Admin `KeyChain` to reset user's password and return their decrypted `KeyChain`."
  [user-id admin-password new-user-password]

  (let [encrypted-user-keychain  (get-encrypted-keychain user-id)
        encrypted-admin-keychain (get-encrypted-keychain "Admin")

        decrypted-admin-keychain
        (tempel/keychain-decrypt encrypted-admin-keychain
          {:password admin-password})

        decrypted-user-keychain
        (tempel/keychain-decrypt encrypted-user-keychain
          {:backup-key decrypted-admin-keychain})

        new-encrypted-user-keychain
        (tempel/keychain-encrypt decrypted-user-keychain
          {:password   new-user-password
           :backup-key admin-public-keychain})]

    (swap! my-users-db_ assoc user-id new-encrypted-user-keychain)
    decrypted-user-keychain))

(user-reset-forgotten-password! "Alice" "admin-secret-password" "alice-secret-password")
```

## Ring sessions

What to do once a user has successfully logged in and you have their unencrypted `KeyChain` handy?

One common pattern is to add the user's unencrypted `KeyChain` to their server-side session so that future requests from that user have easy access to the `KeyChain` and therefore to the user's private (encrypted) data.

When the user later logs out (or the user's session expires), the unencrypted `KeyChain` can be discarded.

### Advanced variation

If you really want to minimize the amount of time that a user's unencrypted `KeyChain` is held (even in memory), an advanced pattern is possible.

On successful login:
1. Encrypt a **temporary copy** of the user's `KeyChain` with a random key
2. Stick this **encrypted** `KeyChain` copy into the user's session
3. Send the random key to the user's client (browser, etc.), then discard it
4. Ensure that the client includes this key with every subsequent request

This way, each request from the user contains the random key necessary to access the user's `KeyChain` - but only for the duration of the request. The user's unencrypted `KeyChain` is otherwise never present on the server.

The above process can be made convenient with a simple Ring middleware to add a delayed decrypted `KeyChain` to Ring requests that contain the decryption key relayed by the requesting client.

Performance tip: when using this approach, make sure to use a random byte[] key for step 1 rather than a random **password**. Passwords will involve expensive and unnecessary key stretching. Compare:

```clojure
(let [rand-str "yhH4xtEy4A2P6uA9vwPvY8Z8WpSjuSVLfWqHfVZ4gkFVy82fdphHvjWURvCz"]
  (tempel/keychain-encrypt alice-keychain {:key-sym (tempel/as-ba rand-str)}) ; Fast
  (tempel/keychain-encrypt alice-keychain {:password              rand-str})  ; Slow!
  )
```

# Encryption

See [here](./1-Getting-started#data-protection) for an overview of Tempel's data protection API.

## Symmetric

Example use case: allow users to encrypt their data so that only they can view or modify it.

Using [`encrypt-with-password`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#encrypt-with-password) and [`decrypt-with-password`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#decrypt-with-password):

```clojure
;;; Symmetric encryption with a password
(let [ba-secret-data (nippy/freeze {:my-secret-data? true})
      ba-encrypted   (tempel/encrypt-with-password ba-secret-data "my-secret-password")
      ba-decrypted   (tempel/decrypt-with-password ba-encrypted   "my-secret-password")]
  (= (nippy/thaw ba-decrypted) {:my-secret-data? true}))
```

Using [`encrypt-with-symmetric-key`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#encrypt-with-symmetric-key) and [`decrypt-with-symmetric-key`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#decrypt-with-symmetric-key):

```clojure
;;; Symmetric encryption with `KeyChain`
(let [alice-secret-keychain (tempel/keychain {})
      ba-secret-data (nippy/freeze {:my-secret-data? true})
      ba-encrypted   (tempel/encrypt-with-symmetric-key ba-secret-data alice-secret-keychain)
      ba-decrypted   (tempel/decrypt-with-symmetric-key ba-encrypted   alice-secret-keychain)]
  (= (nippy/thaw ba-decrypted) {:my-secret-data? true}))

;;; Symmetric encryption with a byte[] key
(let [ba-secret-key  (tempel/rand-ba 32) ; Random 256-bit key
      ba-secret-data (nippy/freeze {:my-secret-data? true})
      ba-encrypted   (tempel/encrypt-with-symmetric-key ba-secret-data ba-secret-key)
      ba-decrypted   (tempel/decrypt-with-symmetric-key ba-encrypted   ba-secret-key)]
  (= (nippy/thaw ba-decrypted) {:my-secret-data? true}))
```

## Asymmetric

Note that these examples don't provide [⧉ forward secrecy](https://en.wikipedia.org/wiki/Forward_secrecy): messages are encrypted for long-lived keys, so anyone who later obtains a private decryption key can read recorded messages for it. Chat-style messaging that needs more should use a ratcheting protocol (e.g. Signal's).

### Send secret message to user

Example use case: allow users to submit a bug report, ensuring that it's viewable only by the intended recipient (e.g. engineering department).

Anyone with the department's public key can submit a report. To verify who submitted one, use the [signed message example](#send-signed-secret-message-to-user).

Using [`encrypt-with-1-keypair`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#encrypt-with-1-keypair) and [`decrypt-with-1-keypair`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#decrypt-with-1-keypair):

```clojure
(let [alice-secret-keychain (tempel/keychain {}) ; Only Alice will have this
      alice-public-keychain ; Anyone may have this
      (:keychain
       (tempel/public-data
         (tempel/keychain-encrypt alice-secret-keychain
           {:password "alice-secret-password"})))

      ba-secret-data (nippy/freeze {:my-secret-data? true})
      ba-encrypted   (tempel/encrypt-with-1-keypair ba-secret-data alice-public-keychain)
      ba-decrypted   (tempel/decrypt-with-1-keypair ba-encrypted   alice-secret-keychain)]

  ;; Alice can decrypt the data:
  (= (nippy/thaw ba-decrypted) {:my-secret-data? true}))
```

### Send signed secret message to user

Alice sends Bob a private message. Bob verifies that Alice wrote it for him, and Alice can reopen the same envelope from her Sent folder.

Using [`encrypt-signed-with-2-keypairs`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#encrypt-signed-with-2-keypairs) and [`decrypt-signed-with-2-keypairs`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#decrypt-signed-with-2-keypairs):

```clojure
(let [alice-secret-keychain (tempel/keychain {}) ; Only Alice will have this
      bob-secret-keychain   (tempel/keychain {}) ; Only Bob will have this

      ;; Anyone may have these, but each user must get the other's from a trusted source
      alice-public-keychain (tempel/keychain-thaw-public (tempel/keychain-freeze-public alice-secret-keychain))
      bob-public-keychain   (tempel/keychain-thaw-public (tempel/keychain-freeze-public bob-secret-keychain))

      ba-secret-data (nippy/freeze {:my-secret-data? true})
      ba-encrypted   (tempel/encrypt-signed-with-2-keypairs ba-secret-data
                       {:from alice-secret-keychain, :to bob-public-keychain})]

  [;; Bob can decrypt the data, and knows that Alice sent it to him:
   (= (nippy/thaw (tempel/decrypt-signed-with-2-keypairs ba-encrypted
                    {:as-receiver bob-secret-keychain, :from alice-public-keychain}))
     {:my-secret-data? true})

   ;; Alice opens the same envelope. Giving :to also checks that it belongs in Bob's thread.
   (= (nippy/thaw (tempel/decrypt-signed-with-2-keypairs ba-encrypted
                    {:as-sender alice-secret-keychain, :to bob-public-keychain}))
     {:my-secret-data? true})])
```

- Only Bob, Alice, and a backup key (if configured) can decrypt. Alice's copy costs one extra key wrap (~1.2 KB with default `KeyChain`s): give `{:sender-readable? false}` when encrypting to leave it out.
- Alice's signature binds the message to Bob. If Bob discloses the signature, it can also serve as evidence of authorship to others. Tempel returns the verified content and AAD and keeps the signature inside the envelope.
- When rotating keys, keep old private AND public keys (at lower priority) to read older messages.
- With default `KeyChain`s (v1.3+), uses [post-quantum keys](./4-Post-quantum). Give `{:require-pq? true}` when encrypting and decrypting to require them.

### Send secret message between 2 users

Example use case: allow 2 users to participate in a private conversation viewable only by them. No need for both users to be online simultaneously.

This is an example of [⧉ end-to-end](https://en.wikipedia.org/wiki/End-to-end_encryption) (E2EE) encryption. Either user can create or decrypt these messages. To establish which user wrote a message, see the [signed message example](#send-signed-secret-message-to-user).

This uses classical key agreement only (the default `KeyChain`'s `:dh-3072` keys), even with [post-quantum keys](./4-Post-quantum) available. For post-quantum protection, use the signed message example.

Using [`encrypt-with-2-keypairs`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#encrypt-with-2-keypairs) and [`decrypt-with-2-keypairs`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#decrypt-with-2-keypairs):

```clojure
(let [alice-secret-keychain (tempel/keychain {}) ; Only Alice will have this
      barry-secret-keychain (tempel/keychain {}) ; Only Barry will have this

      alice-public-keychain ; Anyone may have this
      (:keychain
       (tempel/public-data
         (tempel/keychain-encrypt alice-secret-keychain
           {:password "alice-secret-password"})))

      barry-public-keychain ; Anyone may have this
      (:keychain
       (tempel/public-data
         (tempel/keychain-encrypt barry-secret-keychain
           {:password "barry-secret-password"})))

      ba-secret-data        (nippy/freeze {:my-secret-data? true})
      ba-encrypted          (tempel/encrypt-with-2-keypairs ba-secret-data alice-public-keychain barry-secret-keychain)
      ba-decrypted-by-alice (tempel/decrypt-with-2-keypairs ba-encrypted   alice-secret-keychain barry-public-keychain)
      ba-decrypted-by-barry (tempel/decrypt-with-2-keypairs ba-encrypted   barry-secret-keychain alice-public-keychain)]

  ;; Both Alice and Barry can decrypt the data:
  [(= (nippy/thaw ba-decrypted-by-alice) {:my-secret-data? true})
   (= (nippy/thaw ba-decrypted-by-barry) {:my-secret-data? true})])
```

### Send secret message between >2 users

Example use case: allow a set of users to participate in a private conversation viewable only by them. No need for any particular users to be online simultaneously.

This is an advanced version of the last example and would require a custom scheme, for example:

- Have 1 user act as the group/room owner.
- Have the owner generate a random symmetric key for the group/room.
- Have the owner distribute the shared key to every other user via [`encrypt-with-1-keypair`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#encrypt-with-1-keypair) or [`encrypt-with-2-keypairs`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#encrypt-with-2-keypairs), etc.

### Share an organization's keychain

Example use case: encrypt an organization's data once, while letting each member unlock it with their own private key.

Create one shared `KeyChain`, then encrypt a copy for each member using their trusted public keychain:

```clojure
(let [org-keychain          (tempel/keychain {})
      alice-secret-keychain (tempel/keychain {})
      alice-public-keychain
      (tempel/keychain-thaw-public
        (tempel/keychain-freeze-public alice-secret-keychain))

      ba-encrypted-keychain
      (tempel/keychain-encrypt org-keychain {:key-pub alice-public-keychain})

      ba-encrypted-data
      (tempel/encrypt-with-symmetric-key (tempel/as-ba "Organization secret") org-keychain)

      ;; Alice unlocks her copy of the shared keychain, then the data:
      alice-org-keychain
      (tempel/keychain-decrypt ba-encrypted-keychain {:key-prv alice-secret-keychain})]

  (tempel/utf8-ba->str
    (tempel/decrypt-with-symmetric-key ba-encrypted-data alice-org-keychain)))
;; => "Organization secret"
```

Repeat `keychain-encrypt` with the same `org-keychain` for each member. Keep these encrypted copies in trusted storage: public-key encryption alone doesn't prove who shared the keychain.

Anyone with the shared keychain can read and write the shared data. Removing their encrypted copy won't revoke keys they've already obtained; to exclude a former member from future data, use a new shared keychain and distribute it only to remaining members.

### Unlock one keychain from several devices

A user wants to unlock one encrypted `KeyChain` with a password and **either their laptop or their phone**. Give each device an encrypted copy of the same random secret. Either device can then supply the secret that Tempel needs alongside the password (`:ba-akm`). When the password changes, save the keychain with the new password and the same secret. The phone's copy of the secret still works, even if the phone was offline during the change.

This example runs both devices on one JVM. In an application, each device keeps its own private encryption key. Before adding a device, check that the user may add it and that the public key belongs to that device. Store only encrypted copies of the account secret.

```clojure
(let [kc     (tempel/keychain)
      device-opts {:only? true :asymmetric-keypairs [:ml-kem-768-x25519]}
      laptop (tempel/keychain device-opts)
      phone  (tempel/keychain device-opts)
      public-part (comp tempel/keychain-thaw-public tempel/keychain-freeze-public)
      phone-public (public-part phone)
      seal   (fn [keychain password secret]
               (when-not (and (bytes? secret) (= 32 (alength ^bytes secret)))
                 (throw (ex-info "Missing or invalid account secret" {})))
               (tempel/keychain-encrypt keychain
                 {:password password :ba-akm secret :backup-key nil}))
      unlock (fn [encrypted password secret]
               (tempel/keychain-decrypt encrypted {:password password :ba-akm secret}))
      wrap   (fn [secret public-key]
               (tempel/encrypt-with-1-keypair secret public-key {:backup-key nil}))

      ;; Enroll the laptop.
      secret      (tempel/rand-ba 32)
      encrypted   (seal kc "old password" secret)
      laptop-copy (wrap secret (public-part laptop))

      ;; Unlock on the laptop, then enroll the phone without rewriting the keychain.
      from-laptop (tempel/decrypt-with-1-keypair laptop-copy laptop)
      unlocked    (or (unlock encrypted "old password" from-laptop)
                      (throw (ex-info "Could not unlock keychain" {})))
      phone-copy  (wrap from-laptop phone-public)

      ;; Change the password. Keep both device copies.
      changed     (seal unlocked "new password" from-laptop)

      ;; Retire the laptop. Only the phone's public key is needed for its new copy.
      new-secret  (tempel/rand-ba 32)
      retired     (seal unlocked "new password" new-secret)
      new-phone-copy (wrap new-secret phone-public)
      from-phone  (fn [copy] (tempel/decrypt-with-1-keypair copy phone))]
  [(= kc (unlock changed   "new password" (from-phone phone-copy)))
   (= kc (unlock retired   "new password" (from-phone new-phone-copy)))
   (nil? (unlock retired   "new password" from-laptop))])
;; => [true true true]
```

To remove the laptop, change the account secret. Just deleting the laptop's copy would let anyone who saved it keep using it. Save the new encrypted keychain and the remaining devices' copies of the new secret together, and only if the account hasn't changed since you unlocked it. Otherwise two updates can undo each other or leave users locked out.

An old copy of the keychain still opens with its old password and account secret. If someone with the retired laptop could open that copy, they could have the data keys too. Rotate those keys before encrypting new data. This example turns off backup recovery, so losing the password or all enrolled devices means losing access.

# Public data

Tempel has extensive support for "**Additional Authenticated Data**" / "**Additional Associated Data**", see [`help:aad`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#help:aad) for details.

And see [`public-data`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#public-data) for a util that can help identify Tempel output, and access public (unencrypted) info embedded in Tempel output.

# Signing

See [`tempel/sign`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#sign) and [`tempel/signed`](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#signed) for details.
