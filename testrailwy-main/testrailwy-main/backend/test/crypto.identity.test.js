/**
 * Identity recovery tests.
 *
 * Regression guard for the bug where a password-sealed backup restored only
 * the private halves and left the public SPKIs empty. Own-message signature
 * verification then failed after logout/login.
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";

import {
  generateIdentityKeys,
  derivePublicSpkiFromPkcs8,
  identityFingerprint,
  importPublicSpki,
  importPrivatePkcs8,
  importAesKey,
  aes256GcmSeal,
  aes256GcmOpen,
  randomBytes32,
  rsaOaepWrap,
  rsaOaepUnwrap,
  rsaPssSign,
  rsaPssVerify,
  fromB64,
  toB64,
  utf8,
} from "../../frontend/src/lib/crypto/core.js";
import { describePublicKey, sha256Hex } from "../src/lib/crypto/core.js";

describe("E2EE identity recovery", () => {
  it("re-derives public SPKIs + fingerprint from the private backup", async () => {
    const identity = await generateIdentityKeys();

    const derivedOaep = toB64(
      await derivePublicSpkiFromPkcs8(identity.oaepPkcs8B64, "oaep")
    );
    const derivedPss = toB64(
      await derivePublicSpkiFromPkcs8(identity.pssPkcs8B64, "pss")
    );

    assert.equal(derivedOaep, identity.oaepSpkiB64);
    assert.equal(derivedPss, identity.pssSpkiB64);

    const fingerprint = await identityFingerprint(derivedOaep, derivedPss);
    assert.equal(fingerprint, identity.fingerprint);

    // The server derives the same combined fingerprint from the published SPKIs.
    const enc = describePublicKey(Buffer.from(derivedOaep, "base64"));
    const sig = describePublicKey(Buffer.from(derivedPss, "base64"));
    const serverFingerprint = `sha256:${sha256Hex(
      Buffer.concat([Buffer.from(enc.spki), Buffer.from(sig.spki)])
    )}`;
    assert.equal(serverFingerprint, identity.fingerprint);

    // A swapped/corrupt fingerprint must not verify.
    const wrong = await identityFingerprint(derivedPss, derivedOaep);
    assert.notEqual(wrong, identity.fingerprint);
  });

  it("derived public halves can wrap/sign and the private halves recover/verify", async () => {
    const identity = await generateIdentityKeys();
    const oaepPublic = await importPublicSpki(
      toB64(await derivePublicSpkiFromPkcs8(identity.oaepPkcs8B64, "oaep")),
      "oaep"
    );
    const pssPublic = await importPublicSpki(
      toB64(await derivePublicSpkiFromPkcs8(identity.pssPkcs8B64, "pss")),
      "pss"
    );
    const oaepPrivate = await importPrivatePkcs8(identity.oaepPkcs8B64, "oaep");
    const pssPrivate = await importPrivatePkcs8(identity.pssPkcs8B64, "pss");

    const ck = new Uint8Array(32).fill(7);
    const wrapped = await rsaOaepWrap(oaepPublic, ck);
    const unwrapped = await rsaOaepUnwrap(oaepPrivate, wrapped);
    assert.deepEqual(Buffer.from(unwrapped), Buffer.from(ck));

    const message = utf8.encode("recovered identity signs correctly");
    const signature = await rsaPssSign(pssPrivate, message);
    assert.equal(await rsaPssVerify(pssPublic, signature, message), true);
    assert.equal(
      await rsaPssVerify(pssPublic, fromB64(toB64(signature)), utf8.encode("tampered")),
      false
    );
  });

  it("AES-GCM round-trips with absent, empty, string and byte AAD", async () => {
    const key = await importAesKey(randomBytes32(32));
    const plaintext = utf8.encode("رسالة سرية — secure world");
    for (const aad of [undefined, "", "ctx", new Uint8Array([1, 2, 3])]) {
      const frame = await aes256GcmSeal(key, plaintext, aad);
      const opened = await aes256GcmOpen(key, frame, aad);
      assert.deepEqual(Buffer.from(opened), Buffer.from(plaintext));
    }
  });

  it("omits additionalData entirely when there is no AAD (Chrome 152 regression)", async () => {
    const key = await importAesKey(randomBytes32(32));
    const subtle = globalThis.crypto.subtle;
    const originalEncrypt = subtle.encrypt;
    const originalDecrypt = subtle.decrypt;
    const seen = [];
    subtle.encrypt = function patchedEncrypt(params, ...rest) {
      seen.push(Object.prototype.hasOwnProperty.call(params, "additionalData"));
      return originalEncrypt.call(subtle, params, ...rest);
    };
    subtle.decrypt = function patchedDecrypt(params, ...rest) {
      seen.push(Object.prototype.hasOwnProperty.call(params, "additionalData"));
      return originalDecrypt.call(subtle, params, ...rest);
    };
    try {
      const frame = await aes256GcmSeal(key, utf8.encode("no aad"));
      await aes256GcmOpen(key, frame);
      const withEmpty = await aes256GcmSeal(key, utf8.encode("empty aad"), new Uint8Array(0));
      await aes256GcmOpen(key, withEmpty, "");
      const withAad = await aes256GcmSeal(key, utf8.encode("with aad"), "ctx");
      await aes256GcmOpen(key, withAad, "ctx");
    } finally {
      subtle.encrypt = originalEncrypt;
      subtle.decrypt = originalDecrypt;
    }
    assert.deepEqual(seen, [false, false, false, false, true, true]);
  });

  it("rejects a wrong AAD (GCM integrity stays bound)", async () => {
    const key = await importAesKey(randomBytes32(32));
    const frame = await aes256GcmSeal(key, utf8.encode("bound"), "right");
    await assert.rejects(aes256GcmOpen(key, frame, "wrong"));
  });
});
