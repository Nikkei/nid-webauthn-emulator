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
