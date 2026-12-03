This project uses [**Break Versioning**](https://www.taoensso.com/break-versioning).

---

# `v1.3.0-SNAPSHOT` (2026-12-06)

- **Dependency**: [on Clojars](https://clojars.org/com.taoensso/tempel/versions/1.3.0-alpha1)
- **Versioning**: [Break Versioning](https://www.taoensso.com/break-versioning)

This is a **major pre-release** that adds **post-quantum algorithms**, signed encryption, and stronger defaults.

It **needs Java 17+**, and its post-quantum features (incl. new default KeyChains) need OpenJDK 17.0.21+, 21.0.13+, 25.0.4+ or 27+.

There are some **BREAKING** changes and data compatibility issues to review below.

Its **post-quantum data formats may still change** before v1.3.0 final, so please don't use this pre-release for KeyChains or data that you can't recreate. Note that new default KeyChains include post-quantum keys.

Please **test carefully** with copies of your existing data before upgrading production systems, and [report](https://github.com/taoensso/tempel/issues) any unexpected issues. Thank you! 🙏

\- [Peter Taoussanis](https://www.taoensso.com)

## Since `v1.2.0` (2026-12-03)

### Upgrade notes

**Existing KeyChains and data keep working unchanged**.

Data written with existing KeyChains and default settings is still readable by v1.2, so rolling back won't strand data unless you use the new key algorithms, new default KeyChains, or signed encryption.

Action is needed only if you:

- Create new KeyChains with the default `:asymmetric-keypairs`: these now use post-quantum keys. They need a post-quantum JVM and Tempel v1.3+ wherever they're used, a hybrid `:backup-key` if you use one, and they write larger output. Use `{:asymmetric-keypairs [:rsa-3072 :dh-3072]}` to keep creating v1.2's KeyChains.
- Use PBKDF2 for password encryption (the default without the optional scrypt dependency) with a `:ref-<num>-msecs` work factor: new writes take ~12x longer to encrypt and decrypt, so check your latency budget. Upgrade readers before writers: v1.2 can't read new writes over its `:pbkdf-nwf-max` if set, or any at `:ref-2000-msecs` or higher.
- Encrypt with `:hash-algo` `:md5` or `:sha-1`: use `:sha-256` (the default), or set `:sym-cipher-algo :aes-gcm-128-v1`.

**Recommended**: once everything that uses a KeyChain runs v1.3 on a post-quantum JVM, add post-quantum keys to it with the new `keychain-add-missing-recommended-keys` (see the [post-quantum guide](../../wiki/4-Post-quantum)).

### BREAKING

- [mod] New default KeyChains prefer post-quantum keys and need a PQ-capable JVM (17.0.21+, 21.0.13+, 25.0.4+, 27+). Output is larger. Use `:asymmetric-keypairs [:rsa-3072 :dh-3072]` for v1.2-compatible KeyChains. [[6e197a1](https://github.com/taoensso/tempel/commit/6e197a1a2c3b1c9ed801eced9b7502480a49a46f)]
- [mod] Default cipher is now AES-256-GCM. Writes with `:hash-algo` `:md5` or `:sha-1` need `:sha-256`, or an explicit 128-bit cipher. [[ffee075](https://github.com/taoensso/tempel/commit/ffee075543a844b86e9a8b8eb2de8d2dfd809f32)]
- [mod] PBKDF2: re-baseline reference presets. `:ref-<num>-msecs` work factors use ~12x more iterations (password encryption without scrypt). Upgrade readers before writers. [[80ce6f0](https://github.com/taoensso/tempel/commit/80ce6f00b38404c3002a11bc666a6d026c93eafe)]

### Fixes

- [fix] `keychain-freeze-public`: export public keys with non-exportable private keys. [[93b8543](https://github.com/taoensso/tempel/commit/93b85430859a52fc2ae05a1052e0bfee2b16e3e4)]
- [fix] `keychain-add-*`: always return `:key-id` with `{:return :map}`. [[0626924](https://github.com/taoensso/tempel/commit/0626924558ae59192ec3ac2dca73501231ebd1cc)]
- [fix] `with-min-runtime`: allow non-literal duration. [[9204a16](https://github.com/taoensso/tempel/commit/9204a166dabc2749682ae2e4133804d356c26f68)]
- [fix] `keychain-update-priority`: require an integer from the update fn. [[7654375](https://github.com/taoensso/tempel/commit/76543755e66313b7eeff77f1849acd81df14458b)]
- [fix] `:keypair-creator`: check that the returned keypair is complete and of the requested algorithm. [[b683c5c](https://github.com/taoensso/tempel/commit/b683c5cf85f23ba8efa80f4cfcb6842f3723ebb1)]
- [fix] Docs: fix two docstring examples. [[76a4496](https://github.com/taoensso/tempel/commit/76a4496562ffdf7f7f79ddc14cc9479aa8cee2c8)]
- [fix] Keys: clearer error for encoded key bytes given without a key algorithm. [[48d8b2e](https://github.com/taoensso/tempel/commit/48d8b2ec6dd801189e18c3539665914c5068f297)]

### New

- [new] Add post-quantum encryption and signatures: hybrid ML-KEM-768 + X25519, ML-KEM-768/1024, ML-DSA-65/87. [[988844c](https://github.com/taoensso/tempel/commit/988844c918e401d6c1f37e7f728c4fd6379a6359)]
- [new] Add hybrid signing key `:ml-dsa-65-ed25519`: ML-DSA-65 + Ed25519, unforgeable while either holds. [[5be4476](https://github.com/taoensso/tempel/commit/5be4476a1e90f18b1ec4d2b83cc01ed4ac8e69e5)]
- [new] Add signed encryption: `encrypt-signed-with-2-keypairs`, `decrypt-signed-with-2-keypairs`. [[bc464f1](https://github.com/taoensso/tempel/commit/bc464f158011e524b82082fedd5145ac59f7e57c)]
- [new] Add `:require-pq?` option to require post-quantum keys. [[913f8e7](https://github.com/taoensso/tempel/commit/913f8e72e4afdc6433396da1ece70e73a20f9019)]
- [new] `keychain-add-missing-recommended-keys`: upgrade existing KeyChains. [[cbb458f](https://github.com/taoensso/tempel/commit/cbb458f000103b265447d5cba1f551ce42989570)]
- [doc] Wiki: add post-quantum guide. [[3dc150b](https://github.com/taoensso/tempel/commit/3dc150b900c48198201d8a533d46ba82024df562)]

---

# `v1.2.0` (2026-12-03)

- **Dependency**: [on Clojars](https://clojars.org/com.taoensso/tempel/versions/1.2.0)
- **Versioning**: [Break Versioning](https://www.taoensso.com/break-versioning)

This is a **maintenance and feature release** with security fixes, new key algorithms, and public-key encryption for keychains. It needs Java 17+.

No significant changes since v1.2.0-RC1.

Please test carefully with copies of your existing data before upgrading production systems, and report any unexpected issues. Thank you! 🙏

\- [Peter Taoussanis](https://www.taoensso.com)

## Since `v1.1.0` (2025-12-10)

### Upgrade notes

**Most users on default settings need no changes**. Data written with default settings is readable by v1.1 and vice versa, so rolling back won't strand data unless you use the new algorithms, `:key-pub`, or RSA keys with a non-default JCA provider (see below).

Action is needed only if you:

- Run Java < 17: upgrade your JVM, or stay on v1.1.
- Use `:pbkdf-nwf :ref-5000-msecs`: a typo gave this only ~10 msecs of work. It now takes ~5 secs as intended (~500x slower), so check your latency budget and re-encrypt existing data.
- Have a private `:backup-key` in `*config*`: this let a wrong password pass `keychain-decrypt`. Backup keys must now be given per call to decrypt.
- Use RSA keys with Bouncy Castle (or similar) as your preferred JCA provider: upgrade readers before writers.
- Are affected by a breaking change below (all rare).

**Recommended** when decrypting untrusted data: enable the new opt-in `:require-hmac?` and `:pbkdf-nwf-max` options (see `*config*` docstring).

### BREAKING

- [mod] Require Java 17+, add Ed25519 [[147641f](https://github.com/taoensso/tempel/commit/147641ff663edd8f10ab62da8af3ccf2f2faa04a)]
- [mod] Require explicit backup-key recovery [[4c5c025](https://github.com/taoensso/tempel/commit/4c5c0250070f20ccac043eef4c49c56e00775c34)]
- [mod] Require HMAC for keychains and CBC [[14745af](https://github.com/taoensso/tempel/commit/14745af89aa45c231ef70e11854b440bca63c76a)]
- [mod] `signed`: reject MD5 and SHA-1 [[0437fc1](https://github.com/taoensso/tempel/commit/0437fc18a52a2bcf597610b5c6411f51c302e073)]
- [mod] Reject zero-round SHA-512 PBKDF [[9f0bcb3](https://github.com/taoensso/tempel/commit/9f0bcb3328fa154af48d41883807eec602f86461)]
- [mod] `:ba-akm`: require a byte array [[fc15cf2](https://github.com/taoensso/tempel/commit/fc15cf2eec31304d77ffe5927ea6cd940f8032fb)]

### Fixes

- [sec] Check envelope field sizes before allocating [[2321f80](https://github.com/taoensso/tempel/commit/2321f80c8e6a2e914edf0121190be246427dfd19)]
- [sec] `:pbkdf-nwf :ref-5000-msecs`: fix wrong work factor [[1013203](https://github.com/taoensso/tempel/commit/1013203c89ef8460ba0c55f9fdc89c286448edb4)]
- [sec] `keypair-creator`: isolate buffer from custom RNGs [[f3c50ff](https://github.com/taoensso/tempel/commit/f3c50ff27cd0d11b68f7004bd498dd544627856a)]
- [sec] X25519: reject all-zero shared secrets [[18331c6](https://github.com/taoensso/tempel/commit/18331c686682b53d16775fc1ab593f343c71764e)]
- [fix] `keychain-add-*`: preserve added keys [[fdd519d](https://github.com/taoensso/tempel/commit/fdd519debf4b2d86b6dcba64a6aa3ecd742ce1bb)]
- [fix] `decrypt-with-2-keypairs`: fix key lookup [[bc4fabc](https://github.com/taoensso/tempel/commit/bc4fabcfa03a76d031f659417c01e27b895d7e59)]
- [fix] RSA-OAEP: fix provider-dependent params [[212e7ae](https://github.com/taoensso/tempel/commit/212e7aef05a0391e70aa390330fbb3591cea79ba)]
- [fix] `keychain-decrypt`: don't return nil for non-key errors [[85f0237](https://github.com/taoensso/tempel/commit/85f0237340d9f911e3b433257a5b8da9c1f58174)]
- [fix] Backup keys: fix recursion with global `:backup-key` [[0de3910](https://github.com/taoensso/tempel/commit/0de3910fe6fddd0f8105473de1139efafcfa493c)]
- [fix] `KeyChain`s: don't share byte[]s with callers [[8343902](https://github.com/taoensso/tempel/commit/834390297beb2d39b9bd5306d57310d598b9fe35)]
- [fix] `ChainKey`s: don't share symmetric byte[]s [[11a110e](https://github.com/taoensso/tempel/commit/11a110ece75e2ca6fde5a5ed0ee9cbddb3189e81)]
- [fix] Reject `:random` as direct encryption key [[97f3cc1](https://github.com/taoensso/tempel/commit/97f3cc1e66b81c9d0bf53d8b5b6d4e6fc6e49402)]
- [fix] `sign`: support SHA-512 ECDSA envelopes [[b6d9069](https://github.com/taoensso/tempel/commit/b6d906955ba1289dd938ecbe047de85933120ea1)]
- [sec] Misc defensive hardening [[5e2f0f9](https://github.com/taoensso/tempel/commit/5e2f0f9384f98c2ff9a0d49b716296dfaa15723b)]
- [fix] `KeyChain`s: clear error for out-of-range priorities [[7037dd4](https://github.com/taoensso/tempel/commit/7037dd49514d6b2c5d0e98ad6ed7ef1be42c425e)]
- [fix] Fix login system examples [[27404ae](https://github.com/taoensso/tempel/commit/27404ae655938d73f906645d6790a4e401f0d091)]

### New

- [new] Add new key algo: `:x25519` [[7b29928](https://github.com/taoensso/tempel/commit/7b299284e1b275f230b914b4c61b55cea3f26e71)]
- [new] Add new public-key encryption: `:x25519` [[330d557](https://github.com/taoensso/tempel/commit/330d5572585a9518dee8f95b3646810958290740)]
- [new] Add new key algo: `:ed25519` [[147641f](https://github.com/taoensso/tempel/commit/147641ff663edd8f10ab62da8af3ccf2f2faa04a)]
- [new] [#12](https://github.com/taoensso/tempel/issues/12) `keychain-encrypt`: support public keys [[405c999](https://github.com/taoensso/tempel/commit/405c99984a23fedd5b403513535f93a573c3e365)]
- [new] Add `:require-hmac?` decryption option [[7c6fff1](https://github.com/taoensso/tempel/commit/7c6fff14b0752824582fccf0e5b28b0435885e20)]
- [new] Add `:pbkdf-nwf-max` decryption option [[0b55255](https://github.com/taoensso/tempel/commit/0b55255df2a0db6897489471e63d85a1aefb8079)]
- [new] `sign`: add RSA-PSS signature algorithms [[3f6669e](https://github.com/taoensso/tempel/commit/3f6669e5ee36a875accd435e2c18c405f2dd145f)]
- [doc] Backup recovery caveats, forward secrecy, AES-256 note [[346d124](https://github.com/taoensso/tempel/commit/346d124f990ef2e51ffa7518d2a629c09f61efde)]
- [doc] Wiki: cover password settings and sharing [[dcd91db](https://github.com/taoensso/tempel/commit/dcd91dbd2f8debd4d20dc1903ab0f8e9e59d96b8)]

---

# `v1.2.0-RC1` (2026-11-21)

- **Dependency**: [on Clojars](https://clojars.org/com.taoensso/tempel/versions/1.2.0-RC1)
- **Versioning**: [Break Versioning](https://www.taoensso.com/break-versioning)

This is a **release candidate** for v1.2, with security fixes, new key algorithms, and public-key encryption for keychains. It needs Java 17+.

Please test carefully with copies of your existing data before upgrading production systems, and report any unexpected issues. Thank you! 🙏

\- [Peter Taoussanis](https://www.taoensso.com)

## Since `v1.1.0` (2025-12-10)

### Upgrade notes

**Most users on default settings need no changes**. Data written with default settings is readable by v1.1 and vice versa, so rolling back won't strand data unless you use the new algorithms, `:key-pub`, or RSA keys with a non-default JCA provider (see below).

Action is needed only if you:

- Run Java < 17: upgrade your JVM, or stay on v1.1.
- Use `:pbkdf-nwf :ref-5000-msecs`: a typo gave this only ~10 msecs of work. It now takes ~5 secs as intended (~500x slower), so check your latency budget and re-encrypt existing data.
- Have a private `:backup-key` in `*config*`: this let a wrong password pass `keychain-decrypt`. Backup keys must now be given per call to decrypt.
- Use RSA keys with Bouncy Castle (or similar) as your preferred JCA provider: upgrade readers before writers.
- Are affected by a breaking change below (all rare).

**Recommended** when decrypting untrusted data: enable the new opt-in `:require-hmac?` and `:pbkdf-nwf-max` options (see `*config*` docstring).

### BREAKING

- [mod] Require Java 17+, add Ed25519 [[147641f](https://github.com/taoensso/tempel/commit/147641ff663edd8f10ab62da8af3ccf2f2faa04a)]
- [mod] Require explicit backup-key recovery [[4c5c025](https://github.com/taoensso/tempel/commit/4c5c0250070f20ccac043eef4c49c56e00775c34)]
- [mod] Require HMAC for keychains and CBC [[14745af](https://github.com/taoensso/tempel/commit/14745af89aa45c231ef70e11854b440bca63c76a)]
- [mod] `signed`: reject MD5 and SHA-1 [[0437fc1](https://github.com/taoensso/tempel/commit/0437fc18a52a2bcf597610b5c6411f51c302e073)]
- [mod] Reject zero-round SHA-512 PBKDF [[9f0bcb3](https://github.com/taoensso/tempel/commit/9f0bcb3328fa154af48d41883807eec602f86461)]
- [mod] `:ba-akm`: require a byte array [[fc15cf2](https://github.com/taoensso/tempel/commit/fc15cf2eec31304d77ffe5927ea6cd940f8032fb)]

### Fixes

- [sec] Check envelope field sizes before allocating [[2321f80](https://github.com/taoensso/tempel/commit/2321f80c8e6a2e914edf0121190be246427dfd19)]
- [sec] `:pbkdf-nwf :ref-5000-msecs`: fix wrong work factor [[1013203](https://github.com/taoensso/tempel/commit/1013203c89ef8460ba0c55f9fdc89c286448edb4)]
- [sec] `keypair-creator`: isolate buffer from custom RNGs [[f3c50ff](https://github.com/taoensso/tempel/commit/f3c50ff27cd0d11b68f7004bd498dd544627856a)]
- [sec] X25519: reject all-zero shared secrets [[18331c6](https://github.com/taoensso/tempel/commit/18331c686682b53d16775fc1ab593f343c71764e)]
- [fix] `keychain-add-*`: preserve added keys [[fdd519d](https://github.com/taoensso/tempel/commit/fdd519debf4b2d86b6dcba64a6aa3ecd742ce1bb)]
- [fix] `decrypt-with-2-keypairs`: fix key lookup [[bc4fabc](https://github.com/taoensso/tempel/commit/bc4fabcfa03a76d031f659417c01e27b895d7e59)]
- [fix] RSA-OAEP: fix provider-dependent params [[212e7ae](https://github.com/taoensso/tempel/commit/212e7aef05a0391e70aa390330fbb3591cea79ba)]
- [fix] `keychain-decrypt`: don't return nil for non-key errors [[85f0237](https://github.com/taoensso/tempel/commit/85f0237340d9f911e3b433257a5b8da9c1f58174)]
- [fix] Backup keys: fix recursion with global `:backup-key` [[0de3910](https://github.com/taoensso/tempel/commit/0de3910fe6fddd0f8105473de1139efafcfa493c)]
- [fix] `KeyChain`s: don't share byte[]s with callers [[8343902](https://github.com/taoensso/tempel/commit/834390297beb2d39b9bd5306d57310d598b9fe35)]
- [fix] `ChainKey`s: don't share symmetric byte[]s [[11a110e](https://github.com/taoensso/tempel/commit/11a110ece75e2ca6fde5a5ed0ee9cbddb3189e81)]
- [fix] Reject `:random` as direct encryption key [[97f3cc1](https://github.com/taoensso/tempel/commit/97f3cc1e66b81c9d0bf53d8b5b6d4e6fc6e49402)]
- [fix] `sign`: support SHA-512 ECDSA envelopes [[b6d9069](https://github.com/taoensso/tempel/commit/b6d906955ba1289dd938ecbe047de85933120ea1)]
- [sec] Misc defensive hardening [[5e2f0f9](https://github.com/taoensso/tempel/commit/5e2f0f9384f98c2ff9a0d49b716296dfaa15723b)]
- [fix] `KeyChain`s: clear error for out-of-range priorities [[7037dd4](https://github.com/taoensso/tempel/commit/7037dd49514d6b2c5d0e98ad6ed7ef1be42c425e)]
- [fix] Fix login system examples [[27404ae](https://github.com/taoensso/tempel/commit/27404ae655938d73f906645d6790a4e401f0d091)]

### New

- [new] Add new key algo: `:x25519` [[7b29928](https://github.com/taoensso/tempel/commit/7b299284e1b275f230b914b4c61b55cea3f26e71)]
- [new] Add new public-key encryption: `:x25519` [[330d557](https://github.com/taoensso/tempel/commit/330d5572585a9518dee8f95b3646810958290740)]
- [new] Add new key algo: `:ed25519` [[147641f](https://github.com/taoensso/tempel/commit/147641ff663edd8f10ab62da8af3ccf2f2faa04a)]
- [new] [#12](https://github.com/taoensso/tempel/issues/12) `keychain-encrypt`: support public keys [[405c999](https://github.com/taoensso/tempel/commit/405c99984a23fedd5b403513535f93a573c3e365)]
- [new] Add `:require-hmac?` decryption option [[7c6fff1](https://github.com/taoensso/tempel/commit/7c6fff14b0752824582fccf0e5b28b0435885e20)]
- [new] Add `:pbkdf-nwf-max` decryption option [[0b55255](https://github.com/taoensso/tempel/commit/0b55255df2a0db6897489471e63d85a1aefb8079)]
- [new] `sign`: add RSA-PSS signature algorithms [[3f6669e](https://github.com/taoensso/tempel/commit/3f6669e5ee36a875accd435e2c18c405f2dd145f)]
- [doc] Backup recovery caveats, forward secrecy, AES-256 note [[346d124](https://github.com/taoensso/tempel/commit/346d124f990ef2e51ffa7518d2a629c09f61efde)]
- [doc] Wiki: cover password settings and sharing [[dcd91db](https://github.com/taoensso/tempel/commit/dcd91dbd2f8debd4d20dc1903ab0f8e9e59d96b8)]

---

# `v1.1.0` (2025-12-10)

- **Dependency**: [on Clojars](https://clojars.org/com.taoensso/tempel/versions/1.1.0)
- **Versioning**: [Break Versioning](https://www.taoensso.com/break-versioning)

This is a **minor maintenance release** that should be a safe upgrade for folks on `v1.0.0`.

It introduces [new utils](https://github.com/taoensso/tempel/issues/15) to make it easier to de/serialize public parts of `KeyChain`s.

---

# `v1.0.0` (2025-11-05)

- **Dependency**: [on Clojars](https://clojars.org/com.taoensso/tempel/versions/1.0.0)
- **Versioning**: [Break Versioning](https://www.taoensso.com/break-versioning)

At long last- this is the first **stable v1** release of Tempel! 🎉

It is functionally identical to (and bidirectionally data compatible with) v1.0.0-RC1 (2024-02-26), but now marked as "production ready".

## Disclaimer

⚠️ **Important**: this software is provided *"as is"* and **without warranty of any kind**. You use it **at your own risk**!

While Tempel has been written and tested with care, the nature of the problem domain inevitably means that it can be **easy to misuse** and **sensitive to bugs**.

Misuse or bugs can be **especially harmful** - potentially leading to [security vulnerabilities](../../wiki/3-FAQ#how-secure-is-tempel) or even [permanent data loss](../../wiki/3-FAQ#is-there-a-risk-of-data-loss)!

Whenever you use cryptographic libraries/frameworks (including Tempel), please **test very carefully** and always **back up important data**!

Please report any unexpected issues! Possible security issues may be responsibly reported [here](https://github.com/taoensso/tempel/security), thank you! 🙏

## Since `v1.0.0-RC1` (2024-02-26)

- Use [contextual Truss exceptions](https://github.com/taoensso/truss#contextual-exceptions) for all errors
- Documentation and example improvements
- Update dependencies

---

# `v1.0.0-RC1` (2024-02-26)

> **Dep/s**: Tempel is [on Clojars](https://clojars.org/com.taoensso/tempel/versions/1.0.0-RC1).  
> **Versioning**: Tempel uses [Break Versioning](https://www.taoensso.com/break-versioning).

⚠️ This release is intended for **development/testing** with **ephemeral or low-value data**. Tempel `v1.0` final is expected around [May 2024](https://www.taoensso.com/roadmap).

Please report any problems and let me know if anything is unclear, inconvenient, etc. Thank you! 🙏

## New since `v1.0.0-beta1`

* 9001f1b [new] Add `encrypt-keychain`, `decrypt-keychain` aliases
* Misc documentation improvements, incl. new [demo video](https://www.youtube.com/watch?v=sULZVFhR848)

---

# `v1.0.0-beta1` (2024-02-01)

> 📦 [Available on Clojars](https://clojars.org/com.taoensso/tempel/versions/1.0.0-beta1), this project uses [Break Versioning](https://www.taoensso.com/break-versioning).

⚠️ **Please don't use this in production yet**, this release is intended for early testers and for those that would like to give feedback. Please report any unexpected problems and let me know if anything is unclear, inconvenient, etc. Now's the ideal time to get changes in. Thank you! 🙏

## Changes since `v1.0.0-alpha1`

* 1931c7d [mod] Rename {:return :as-map} -> {:return :map}

## New since `v1.0.0-alpha1`

* 1e1fdbd [new] [#1] [#2] Add ChaCha20-Poly1305 AEAD cipher (@iarenaza)

---

# `v1.0.0-alpha1` (2023-11-13)

> 📦 [Available on Clojars](https://clojars.org/com.taoensso/tempel/versions/1.0.0-alpha1), this project uses [Break Versioning](https://www.taoensso.com/break-versioning).

This is Tempel's first public pre-release.

⚠️ **Please don't use this in production yet**, this release is intended for early testers and for those that would like to give feedback. Please report any unexpected problems and let me know if anything is unclear, inconvenient, etc. Now's the ideal time to get changes in. Thank you! 🙏
