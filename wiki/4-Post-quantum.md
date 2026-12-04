# Overview

Since **v1.3**, Tempel's default `KeyChain` includes [⧉ post-quantum](https://en.wikipedia.org/wiki/Post-quantum_cryptography) (PQ) keys. These are designed to stay secure even against a future large-scale quantum computer, which could break classical public-key algorithms like RSA, DH, and X25519.

The main risk today is "**harvest now, decrypt later**": an attacker can record data encrypted with classical public keys now, and decrypt it if such a computer ever exists. Password and symmetric-key encryption don't use public keys, so aren't affected in this way.

## What you get by default

| Operation (default `KeyChain`s)                                  | Keys used                                                         |
| ---------------------------------------------------------------- | ----------------------------------------------------------------- |
| `encrypt-with-1-keypair`, or `keychain-encrypt` with `:key-pub`  | Receiver's ML-KEM-768 + X25519 hybrid                             |
| `sign`                                                           | Signer's ML-DSA-65 + Ed25519 hybrid                               |
| `encrypt-signed-with-2-keypairs`                                 | Receiver's encryption hybrid, sender's signing hybrid, sender's encryption hybrid (for sender's copy) |
| `encrypt-with-2-keypairs`                                        | Both parties' DH-3072 (**classical only**)                        |

The default encryption key (`:ml-kem-768-x25519`) is a **hybrid**: data stays confidential while *either* ML-KEM-768 or X25519 holds. ML-KEM and its implementations are still young, and a hybrid can't be weaker than classical X25519. This is the approach taken by e.g. OpenSSH, age, and OpenPGP.

The default signing key (`:ml-dsa-65-ed25519`) is a hybrid for the same reason: signatures stay unforgeable while *either* ML-DSA-65 or Ed25519 holds, when verified with a trusted hybrid public key. Note that `:require-pq?` also accepts pure ML-DSA signatures.

Data encrypted for an ML-KEM key (the receiver's, or in signed encryption the sender's copy) always uses a 256-bit AEAD cipher (AES-256-GCM, or ChaCha20-Poly1305 if requested) and an embedded HMAC. An ML-KEM `:backup-key` on other data (e.g. password-encrypted) applies the cipher rule to its own key wrap only. AES-256-GCM is now the default cipher for everything.

## JVM requirements

ML-KEM and ML-DSA need a JVM that provides them and reads their compact "seed" private-key format: OpenJDK **17.0.21+**, **21.0.13+**, **25.0.4+**, **26.0.2+**, or **27+** (incl. vendor builds based on these, e.g. Corretto).

Older PQ-capable builds (24, 25.0.0–25.0.3, 26.0.0–26.0.1) can't read seed-format keys written by newer ones, so Tempel refuses PQ keys there rather than let two JVMs disagree about a `KeyChain`.

Creating PQ keys on other JVMs throws: Tempel never silently substitutes classical keys. To stay classical, use the classical recipe below.

## Algorithms

| Key algo                       | Use                 | Public key  | Per-message cost        |
| ------------------------------ | ------------------- | ----------- | ----------------------- |
| `:ml-kem-768-x25519` (default) | Encryption (hybrid) | 1,216 bytes | 1,160 bytes wrapped key |
| `:ml-kem-768`                  | Encryption          | 1,184 bytes | 1,128 bytes wrapped key |
| `:ml-kem-1024`                 | Encryption          | 1,568 bytes | 1,608 bytes wrapped key |
| `:ml-dsa-65-ed25519` (default) | Signing (hybrid)    | 1,984 bytes | 3,373 bytes signature   |
| `:ml-dsa-65`                   | Signing             | 1,952 bytes | 3,309 bytes signature   |
| `:ml-dsa-87`                   | Signing             | 2,592 bytes | 4,627 bytes signature   |

For comparison, an `:rsa-3072` wrapped key or signature is 384 bytes. `:ml-kem-1024` and `:ml-dsa-87` give a larger security margin (NIST category 5, vs 3 for the others), but aren't hybrid.

## KeyChain recipes

Keys are added in order, each with top priority, so later keys are preferred for writing:

```clojure
;; Default: symmetric key, DH-3072, ML-KEM-768 + X25519 hybrid, ML-DSA-65 + Ed25519 hybrid
(tempel/keychain)

;; Classical only (the v1.2 default), e.g. for older JVMs or Tempel readers
(tempel/keychain {:asymmetric-keypairs [:rsa-3072 :dh-3072]})

;; Without (classical) `encrypt-with-2-keypairs` support
(tempel/keychain {:asymmetric-keypairs [:ml-kem-768-x25519 :ml-dsa-65-ed25519]})

;; Larger PQ margin, without the hybrids
(tempel/keychain {:asymmetric-keypairs [:dh-3072 :ml-kem-1024 :ml-dsa-87]})
```

You can also set `:asymmetric-keypairs` in `*config*` for all new `KeyChain`s.

## Requiring post-quantum keys

With `:require-pq?` true, **every public-key encryption or signature** involved in an operation must use a PQ key, otherwise Tempel throws. This includes any backup or sender copy, and applies both when writing and when reading. `encrypt-with-2-keypairs` always throws, since it's classical only.

- Set it in `*config*` to enforce it everywhere, or pass it as a call option.
- To read older classical data with it set in `*config*`, pass `{:require-pq? false}` for that call.

See the [`*config*` docstring](https://cljdoc.org/d/com.taoensso/tempel/CURRENT/api/taoensso.tempel#*config*) for details.

## Migrating existing KeyChains and data

1. **Upgrade readers first**: every service that reads your `KeyChain`s (including recovery tooling) needs Tempel v1.3 on a PQ-capable JVM before any `KeyChain` gets PQ keys (see [gotchas](#mixed-fleets-and-gotchas)). That includes new `KeyChain`s: e.g. during a rolling deploy, keep creating classical ones with `(tempel/keychain {:asymmetric-keypairs [:rsa-3072 :dh-3072]})` until this step and the next are done. Pin this per call, not in `*config*`: `keychain-add-missing-recommended-keys` follows `*config*` too, so would add no PQ keys.

2. **Upgrade backup `KeyChain`s** (e.g. an admin `KeyChain` used as `:backup-key`) and pin their new public keys. Data with an ML-KEM key needs an ML-KEM backup (see `:backup-key` in `*config*`), so encrypting for an upgraded receiver with a classical backup key throws. And anything recoverable with a classical backup key (incl. PQ private keys in a backed-up `KeyChain`) is only as safe as that key. A pure ML-KEM backup (e.g. `:ml-kem-1024`) isn't given a hybrid key by `keychain-add-missing-recommended-keys`, so can't back up data for default (hybrid) receivers: add one with `(tempel/keychain-add-asymmetric-keypair keychain :ml-kem-768-x25519)`.

3. **Upgrade owners' `KeyChain`s**, e.g. when each user next logs in. Persist the upgraded private `KeyChain` *before* publishing its new public keys (over an authenticated channel). Publish on every login (idempotently), so a failed publish is retried:

   ```clojure
   (let [{:keys [keychain changed?]}
         (tempel/keychain-add-missing-recommended-keys owner-keychain {:return :map})]
     (when changed?
       (save! ; Keep any other options you save with (e.g. `:ba-content`, `:ba-aad`)
         (tempel/keychain-encrypt keychain
           {:password password, :backup-key admin-public-keychain, :require-pq? true})))
     (publish! (tempel/keychain-freeze-public keychain))
     keychain)
   ```

   Existing keys keep their ids and relative priorities, and still read older data. New writes use the highest-priority suitable keys: normally the new PQ keys, but a classical key you'd already ranked above your PQ keys stays preferred, so check the priorities in `@keychain`. With `:require-pq? true`, writes use the highest-priority PQ keys, and fail rather than fall back to classical ones. If concurrent logins could upgrade the same `KeyChain`, make sure only one upgrade is saved and published. Senders writing signed encryption to a receiver with a hybrid key need a hybrid key for their own copy too, or `:sender-readable? false`.

   If the old `KeyChain` was ever stored with a classical `:backup-key`, its symmetric key is only as safe as that key. When `changed?`, also add a fresh one before saving, with `(tempel/keychain-add-symmetric-key keychain :random)`: new writes use it, and the old one still reads older data.

4. **Decide which signatures to accept.** A public `KeyChain` still accepts its old classical signatures. Once all your signers have upgraded, verify with `{:require-pq? true}` (omit it when you need to verify historical classical signatures).

5. **Re-encrypt retained data** you want protected: data written with classical public keys stays classical. Decrypt and re-encrypt it under the new keys, verifying the result before retiring old keys. Copies an attacker has *already recorded* keep their original protection, and nothing can change that. For the same reason, rewrapping an old shared symmetric key under a PQ key doesn't help: recorded copies of the old wrap still reveal it. Generate a fresh key instead, and re-encrypt retained data under it.

## Mixed fleets and gotchas

- **A `KeyChain` with PQ keys can't be loaded at all** on a JVM without PQ support, or by Tempel < v1.3. Not even its classical or public keys, and not even via `public-data` on an encrypted `KeyChain`.

- **GraalVM native-image**: the GraalVM that **builds** the image must be based on a [qualifying JDK](#jvm-requirements), e.g. Oracle GraalVM 25.0.4+ or GraalVM Community 25.2+ (the Community 25.0.x line ended at 25.0.2, which doesn't qualify).

## Storage sizes

v1.3 defaults make stored output **bigger**, which can break fixed-width database columns. Sizes in bytes, measured on JDK 27 (overheads are for empty content):

| Output                                                    | Classical `[:rsa-3072 :dh-3072]` | v1.3 default |
| --------------------------------------------------------- | -------------------------------- | ------------ |
| Detached signature (`sign` with `:embed-content? false`)  | 400                              | 3,389        |
| Public `KeyChain` (`keychain-freeze-public`)              | ~1,260                           | ~4,050       |
| Password-encrypted `KeyChain`                             | ~3,680                           | ~4,920       |
| `encrypt-with-1-keypair` overhead                         | 470                              | 1,246        |
| `encrypt-signed-with-2-keypairs` overhead                 | 1,383                            | 5,924        |

- An upgraded v1.2 `KeyChain` keeps its old keys, so is larger than a new one: ~4,480 public, ~7,150 password-encrypted.
- Add your content (and AAD) length to the overheads.
- A `:backup-key` adds another key wrap (~1.3 KB with the default hybrid key).
- `:sender-readable? false` saves ~1.2 KB on signed encryption.
