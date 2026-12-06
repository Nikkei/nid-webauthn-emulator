import assert from "node:assert/strict";
import * as crypto from "node:crypto";
import { describe, test } from "node:test";
import { CoseKey } from "../../src";
import EncodeUtils from "../../src/libs/encode-utils";

describe("COSEKey Tests", () => {
  test("RSA Key test", () => {
    const keys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const coseKey1 = CoseKey.fromKeyObject(keys.publicKey, -257);
    const coseKey2 = CoseKey.fromDer(coseKey1.toDer(), -257);
    const coseKey3 = CoseKey.fromBytes(coseKey1.toBytes());
    const coseKey4 = CoseKey.fromJwk(coseKey1.toJwk());

    assert.equal(coseKey1.alg, -257);
    assert.equal(coseKey2.alg, -257);
    assert.ok(coseKey1.equals(coseKey2));
    assert.ok(coseKey1.equals(coseKey3));
    assert.ok(coseKey1.equals(coseKey4));
  });

  test("P256 Key test", () => {
    const keys = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
    const coseKey1 = CoseKey.fromKeyObject(keys.publicKey, -7);
    const coseKey2 = CoseKey.fromDer(coseKey1.toDer(), -7);
    const coseKey3 = CoseKey.fromBytes(coseKey1.toBytes());
    const coseKey4 = CoseKey.fromJwk(coseKey1.toJwk());

    assert.ok(coseKey1.equals(coseKey2));
    assert.ok(coseKey1.equals(coseKey3));
    assert.ok(coseKey1.equals(coseKey4));
  });

  test("requires an explicit algorithm for KeyObject and DER imports", () => {
    const { publicKey } = crypto.generateKeyPairSync("ed25519");
    const der = new Uint8Array(publicKey.export({ format: "der", type: "spki" }));
    // @ts-expect-error The algorithm argument is required.
    assert.throws(() => CoseKey.fromKeyObject(publicKey), TypeError);
    // @ts-expect-error The algorithm argument is required.
    assert.throws(() => CoseKey.fromDer(der), TypeError);
    for (const missing of [null, undefined]) {
      // @ts-expect-error The algorithm must be non-null.
      assert.throws(() => CoseKey.fromKeyObject(publicKey, missing), TypeError);
      // @ts-expect-error The algorithm must be non-null.
      assert.throws(() => CoseKey.fromDer(der, missing), TypeError);
    }
  });

  test("rejects incompatible algorithms in KeyObject and DER form", () => {
    const p256 = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey;
    const rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey;
    const rsaPss = crypto.generateKeyPairSync("rsa-pss", { modulusLength: 2048 }).publicKey;
    const ed25519 = crypto.generateKeyPairSync("ed25519").publicKey;
    for (const [key, algorithm] of [
      [p256, -259],
      [p256, -35],
      [p256, -8],
      [rsa, -7],
      [rsaPss, -259],
      [ed25519, -7],
    ] as const) {
      const der = new Uint8Array(key.export({ format: "der", type: "spki" }));
      assert.throws(() => CoseKey.fromKeyObject(key, algorithm), TypeError);
      assert.throws(() => CoseKey.fromDer(der, algorithm), TypeError);
    }
  });

  test("requires consistent JWK type, algorithm and curve", () => {
    const ec = crypto.generateKeyPairSync("ec", { namedCurve: "P-384" }).publicKey.export({ format: "jwk" });
    const ed = crypto.generateKeyPairSync("ed25519").publicKey.export({ format: "jwk" });
    const rsa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ format: "jwk" });
    assert.equal(CoseKey.fromJwk({ ...ec, alg: "ES384" }).alg, -35);
    assert.equal(CoseKey.fromJwk({ ...ed, alg: "EdDSA" }).alg, -8);
    for (const jwk of [
      { ...ec, alg: "ES512" },
      { ...ec, kty: "OKP" },
      { ...ed, alg: "ES256" },
      { ...ed, kty: "EC" },
      { ...rsa, crv: "P-384" },
      { ...rsa, alg: "ES384" },
    ])
      assert.throws(() => CoseKey.fromJwk(jwk));
  });

  test("rejects COSE keys with mismatched labels or coordinate lengths", () => {
    const ec = CoseKey.fromKeyObject(crypto.generateKeyPairSync("ec", { namedCurve: "P-384" }).publicKey, -35);
    const labels = EncodeUtils.decodeCbor<Record<number, unknown>>(ec.toBytes());
    for (const key of [
      { ...labels, [-1]: 1 },
      { ...labels, 1: 3 },
      { ...labels, [-2]: new Uint8Array(32) },
      { ...labels, 3: -8 },
      { ...labels, 1: 1, 3: -8 },
      { ...labels, 3: -259 },
    ])
      assert.throws(() => CoseKey.fromBytes(EncodeUtils.encodeCbor(key)), TypeError);
  });

  test("Ed25519 Key test", () => {
    const keys = crypto.generateKeyPairSync("ed25519");
    const coseKey1 = CoseKey.fromKeyObject(keys.publicKey, -8);
    const coseKey2 = CoseKey.fromDer(coseKey1.toDer(), -8);
    const coseKey3 = CoseKey.fromBytes(coseKey1.toBytes());
    const coseKey4 = CoseKey.fromJwk(coseKey1.toJwk());

    assert.ok(coseKey1.equals(coseKey2));
    assert.ok(coseKey1.equals(coseKey3));
    assert.ok(coseKey1.equals(coseKey4));
  });

  test("Unsupported key type test", () => {
    const keys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
    const unsupportedJwk = {
      ...CoseKey.fromKeyObject(keys.publicKey, -257).toJwk(),
      kty: "unsupported",
    };
    assert.throws(() => CoseKey.fromJwk(unsupportedJwk), { message: "Not supported key type" });

    const unsupportedBytes = EncodeUtils.encodeCbor({ 1: 123, 3: 456 });
    assert.throws(() => CoseKey.fromBytes(unsupportedBytes), { message: "Not supported key type" });
  });
});
