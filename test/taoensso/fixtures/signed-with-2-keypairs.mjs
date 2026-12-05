// Independent generator for `signed-with-2-keypairs*.edn` fixtures.
// Uses only Node.js (v24.7+) built-in crypto, no Tempel code. Implements the
// `:encrypted-signed-with-2-keypairs-v1` format from Tempel's
// `df/reference-data-formats`, with a sender's copy and a backup copy.
// `:encrypted-other-akm` is a negative fixture: its signature commits to
// key1 under another AKM, so no reader may accept it. Hybrid keys pair an
// ML-KEM-768 and X25519 keypair (`ml-kem-768-x25519`), or an ML-DSA-65 and
// Ed25519 keypair (`ml-dsa-65-ed25519`, both signing).
//
// Exports ML-KEM private keys in expanded form (which every JDK with ML-KEM
// reads) via OpenSSL 3.5+ CLI (`$OPENSSL`, else `openssl` on PATH).
//
// Run from this directory: OPENSSL=<openssl-3.5+> node signed-with-2-keypairs.mjs

import crypto from 'node:crypto';
import fs from 'node:fs';
import {execFileSync} from 'node:child_process';

const cat  = (...bas) => Buffer.concat(bas.filter(Boolean).map(b => Buffer.from(b)));
const utf8 = s => Buffer.from(s, 'utf8');

// Tempel wire encoding (encore `write-dynamic-uint`, etc.)
const dynUint = n => {
  if (n <= 252) return Buffer.from([(n + 128) & 0xff]);
  if (n <= 0xffff) { const b = Buffer.alloc(3); b[0] = 126; b.writeUInt16BE(n ^ 0x8000, 1); return b; }
  const b = Buffer.alloc(5); b[0] = 127; b.writeUInt32BE((n ^ 0x80000000) >>> 0, 1); return b;
};
const dyn  = ba => ba ? cat(dynUint(ba.length), ba) : dynUint(0);
const id   = n  => Buffer.from([n]);
const resv = dynUint(0);
const head = utf8('TPL');

// Wire ids, see Tempel's `df` namespace
const ENV  = {'1kp-hybrid': 3, '1kp-simple': 4, 'signed-with-2-keypairs': 11};
const KEY  = {x25519: 13, ed25519: 14, 'ml-kem-768': 15, 'ml-dsa-65': 16, 'ml-kem-1024': 17, 'ml-dsa-87': 18, 'ml-kem-768-x25519': 19, 'ml-dsa-65-ed25519': 20};
const ASYM = {x25519: 2, 'ml-kem-768': 3, 'ml-kem-1024': 4, 'ml-kem-768-x25519': 5};
const SIG  = {ed25519: 8, 'ml-dsa-65': 9, 'ml-dsa-87': 10, 'ml-dsa-65-ed25519': 11};
const SHA256 = 3, AES128 = 1, AES256 = 2;

// Tempel key derivation constants, see Tempel's `impl` namespace
const K01 = Buffer.from(new Int8Array([31, 69, -48, -116, 116, 122, -87, -112, -49, 16, 43, -76, 58, 117, 116, -113, 124, 53, -76, 113, 104, 28, 103, 36, 8, -11, -3, -34, -78, 63, 18, -5, -120, 17, -47, -101, 81, -90, -100, -24, -83, -53, 46, 78, -36, 75, 118, 122, -111, 27, -6, -83, -15, 107, -52, 20, -76, -77, 3, 124, 1, -70, -47, -46]).buffer);
const K12 = Buffer.from(new Int8Array([-20, 79, 35, 72, -46, -91, -11, -32, -26, -67, -102, 102, -77, 103, -74, 94, 26, -20, 1, 11, 66, -26, 74, 87, -68, -119, -68, -122, -92, 51, -87, 80, -12, -78, 109, -58, -9, 59, -41, -31, -81, -1, 36, -18, 5, -54, 25, 50, -75, 4, 45, -24, -109, 98, -73, -61, -18, 59, 96, -91, 77, -75, -32, -41]).buffer);
const K1H = Buffer.from(new Int8Array([-126, 3, -69, 42, -54, 125, -116, -30, 20, -64, -96, -16, 24, 80, 22, 112, -57, 25, -68, 25, 81, 113, 9, -105, -25, 40, 37, 95, 75, -11, 41, 30, -120, 98, -74, -106, -36, 96, 54, 126, 52, -26, 3, 97, -86, -101, -41, -36, 107, 9, 93, 119, 59, -32, -79, -100, -81, 41, 36, 69, 125, -14, -26, 26]).buffer);

const hmac  = (key, ...parts) => crypto.createHmac('sha256', key).update(cat(...parts)).digest();
const key1  = (key0, iv, akm) => hmac(key0, iv, akm, K01);
const key2  = (k1, iv) => hmac(k1, iv, K12);
const ehmac = (k1, iv, ba) => hmac(k1, iv, ba, K1H);

const aesGcm = (key, iv, pt, aad) => { // Key length selects AES-128/256
  const c = crypto.createCipheriv(`aes-${key.length * 8}-gcm`, key, iv.subarray(0, 12));
  if (aad) c.setAAD(aad);
  return cat(c.update(pt), c.final(), c.getAuthTag());
};

const LABEL = {receiver: 'Tempel signed-with-2-keypairs v1 receiver',
               sender:    'Tempel signed-with-2-keypairs v1 sender',
               backup:    'Tempel signed-with-2-keypairs v1 backup'};

// Hybrid keys are [PQ key, classical key]
const HYBRID = {'ml-kem-768-x25519': ['ml-kem-768', 'x25519'], 'ml-dsa-65-ed25519': ['ml-dsa-65', 'ed25519']};
const HYBRID_LABEL = {'ml-kem-768': utf8('Tempel ML-KEM-768-X25519 v1'), 'ml-dsa-65': utf8('Tempel ML-DSA-65-Ed25519 v1')};
const label = k => HYBRID_LABEL[k[0].asymmetricKeyType];
const keypair = algo => {
  if (!HYBRID[algo]) return crypto.generateKeyPairSync(algo);
  const kps = HYBRID[algo].map(a => crypto.generateKeyPairSync(a));
  return {publicKey: kps.map(kp => kp.publicKey), privateKey: kps.map(kp => kp.privateKey)};
};

const spki = k => k.export({type: 'spki', format: 'der'});
const RAW_LEN = {'ml-kem-768': 1184, 'ml-dsa-65': 1952, x25519: 32, ed25519: 32};
const raw  = k => spki(k).subarray(-RAW_LEN[k.asymmetricKeyType]); // Raw public key ends its SPKI
const pub  = k => Array.isArray(k) ? cat(...k.map(raw)) : spki(k); // Hybrid: raw PQ || raw classical
const fp   = k => crypto.createHash('sha512').update(Array.isArray(k) ? cat(label(k), pub(k)) : spki(k)).digest();

// ECIES X25519: HKDF-SHA-256 binding ephemeral SPKI, AES-256-GCM with zero IV and role AAD
const wrapX25519 = (pub, ba, role) => {
  const eph = crypto.generateKeyPairSync('x25519');
  const ss  = crypto.diffieHellman({privateKey: eph.privateKey, publicKey: pub});
  const lbl = utf8('Tempel ECIES X25519 v1');
  const kek = hmac(hmac(lbl, ss), lbl, spki(eph.publicKey), Buffer.from([1]));
  return cat(dyn(spki(eph.publicKey)), dyn(aesGcm(kek, Buffer.alloc(12), ba, utf8(LABEL[role]))));
};

// Hybrid: composite ML-KEM `id-MLKEM768-X25519-SHA3-256` (draft-ietf-lamps-pq-composite-kem-24)
const encapsulate = pub => {
  if (!Array.isArray(pub)) return crypto.encapsulate(pub);
  const {sharedKey, ciphertext} = crypto.encapsulate(pub[0]);
  const eph = crypto.generateKeyPairSync('x25519'), ct = raw(eph.publicKey);
  const ss  = crypto.diffieHellman({privateKey: eph.privateKey, publicKey: pub[1]});
  return {ciphertext: cat(ciphertext, ct), sharedKey: crypto.createHash('sha3-256')
    .update(cat(sharedKey, ss, ct, raw(pub[1]), Buffer.from('5c2e2f2f5e5c', 'hex'))).digest()};
};

// ML-KEM: RFC 9629 CMSORIforKEMOtherInfo with role UKM, HKDF-SHA-256, AES-256-KW
const wrapMlKem = (pub, ba, role) => {
  const {sharedKey, ciphertext} = encapsulate(pub);
  const ukm  = utf8(LABEL[role]), n = ukm.length;
  const info = cat(Buffer.from([0x30, n + 20, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2d,
                                0x02, 0x01, 0x20, 0xa0, n + 2, 0x04, n]), ukm);
  const kek  = hmac(hmac(Buffer.alloc(32), sharedKey), info, Buffer.from([1]));
  const kw   = crypto.createCipheriv('id-aes256-wrap', kek, Buffer.from('a6a6a6a6a6a6a6a6', 'hex'));
  return cat(ciphertext, kw.update(ba), kw.final());
};

const wrap = (algo, pub, ba, role) => (algo === 'x25519' ? wrapX25519 : wrapMlKem)(pub, ba, role);

// Backup copy of post-AKM key1 (`:encrypted-with-1-keypair-<type>-v1`, no AKM)
const backupCopy = (algo, pub, k1) => {
  if (algo === 'x25519') // Simple scheme
    return cat(head, id(ENV['1kp-simple']), dyn(null), id(KEY[algo]), dyn(null), id(ASYM[algo]),
               dyn(wrap(algo, pub, k1, 'backup')), resv);

  const iv = crypto.randomBytes(16), k0 = crypto.randomBytes(32), k1b = key1(k0, iv, null);
  const ba = cat(head, id(ENV['1kp-hybrid']), dyn(Buffer.from([1])), dyn(null), id(KEY[algo]), dyn(null),
                 id(SHA256), id(AES256), id(ASYM[algo]), dyn(iv), dyn(aesGcm(key2(k1b, iv), iv, k1)),
                 dyn(wrap(algo, pub, k0, 'backup')), dyn(null), resv);
  return cat(ba, dyn(ehmac(k1b, iv, ba)), resv);
};

const transcript = (...fields) => cat(...fields.flatMap(f => {
  const len = Buffer.alloc(4); len.writeUInt32BE(f ? f.length : 0); return [len, f];
}));

const sign = (algo, prv, ba) =>
  HYBRID[algo] ? cat(...prv.map(k => crypto.sign(null, cat(label(prv), ba), k))) : // ML-DSA-65 || Ed25519
  crypto.sign(null, algo === 'ed25519' ? ba : cat(utf8(`Tempel ${algo.toUpperCase()} v1`), ba), prv);

const fixture = (file, comment, kem, sig) => {
  const [bob, alice, aliceRead, backup] = [kem, sig, kem, kem].map(keypair);
  const cnt = utf8('Signed for Bob'), aad = utf8('Tempel fixture AAD'), akm = utf8('Tempel fixture AKM');
  const pq  = kem !== 'x25519';

  // Signs a commitment to key1 under `signedAkm`, encrypts under `akm`
  const seal = signedAkm => {
    const iv = crypto.randomBytes(16), k0 = crypto.randomBytes(pq ? 32 : 16);
    const k1 = key1(k0, iv, akm);

    const header = cat(head, id(ENV['signed-with-2-keypairs']),
      dyn(Buffer.from([0b100011])), // Flags: has-hmac, has-backup-key, has-sender-copy
      dyn(aad), id(KEY[kem]), dyn(utf8('bob-1')), id(SHA256), id(pq ? AES256 : AES128), id(ASYM[kem]), dyn(iv),
      dyn(wrap(kem, bob.publicKey, k0, 'receiver')),
      id(KEY[kem]), dyn(wrap(kem, aliceRead.publicKey, k0, 'sender')),
      dyn(backupCopy(kem, backup.publicKey, k1)));

    const sigBa = sign(sig, alice.privateKey,
      transcript(utf8('Tempel signed-with-2-keypairs v1'), utf8(sig),
        fp(alice.publicKey), fp(bob.publicKey), fp(aliceRead.publicKey), utf8('alice-1'),
        hmac(key1(k0, iv, signedAkm), utf8('Tempel signed-with-2-keypairs v1 key1')), header, cnt));

    const payload = cat(id(SIG[sig]), id(KEY[sig]), dyn(utf8('alice-1')),
      dyn(fp(bob.publicKey)), dyn(fp(aliceRead.publicKey)), dyn(sigBa), dyn(cnt), resv);

    const ba = cat(header, dyn(aesGcm(key2(k1, iv).subarray(0, k0.length), iv, payload, aad)), resv);
    return cat(ba, dyn(ehmac(k1, iv, ba)), resv);
  };

  const b64 = x => x.toString('base64');
  const der = k => { // Expanded ML-KEM private keys
    const ba = k.export({type: 'pkcs8', format: 'der'});
    return !k.asymmetricKeyType.startsWith('ml-kem') ? ba : execFileSync(process.env.OPENSSL || 'openssl',
      ['pkey', '-inform', 'DER', '-outform', 'DER', '-provparam', 'ml-kem.output_formats=priv-only'], {input: ba});
  };
  const prv = k => b64(Array.isArray(k) ? cat(...k.map(c => dyn(der(c)))) : der(k)); // Hybrid: [$ PQ][$ classical]
  fs.writeFileSync(file, `;; ${comment}\n{` + [
    [':receiver-private',    prv(bob.privateKey)],
    [':receiver-public',     b64(pub(bob.publicKey))],
    [':sender-public',       b64(pub(alice.publicKey))],
    [':sender-read-private', prv(aliceRead.privateKey)],
    [':sender-read-public',  b64(pub(aliceRead.publicKey))],
    [':backup-private',      prv(backup.privateKey)],
    [':encrypted',           b64(seal(akm))],
    [':encrypted-other-akm', b64(seal(utf8('Other AKM')))]].map(([k, v]) => `${k} "${v}"`).join('\n ') + '}\n');
};

const by = `Node.js ${process.version} (OpenSSL ${process.versions.openssl}), see signed-with-2-keypairs.mjs`;
fixture('signed-with-2-keypairs.edn',         `X25519 + Ed25519: ${by}`,           'x25519',      'ed25519');
fixture('signed-with-2-keypairs-pq.edn',      `ML-KEM-768 + ML-DSA-65: ${by}`,     'ml-kem-768',  'ml-dsa-65');
fixture('signed-with-2-keypairs-pq-1024.edn', `ML-KEM-1024 + ML-DSA-87: ${by}`,    'ml-kem-1024', 'ml-dsa-87');
fixture('signed-with-2-keypairs-pq-hybrid.edn', `ML-KEM-768-X25519 + ML-DSA-65-Ed25519: ${by}`, 'ml-kem-768-x25519', 'ml-dsa-65-ed25519');
