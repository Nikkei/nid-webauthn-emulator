import assert from "node:assert/strict";
import { describe, test } from "node:test";
import type { AuthenticatorOptions } from "../../src";
import EncodeUtils from "../../src/libs/encode-utils";
import { WebAuthnEmulator } from "../../src/webauthn/webauthn-emulator";
import {
  type AttestationObject,
  type PublicKeyCredentialSource,
  packAttestationObject,
  packAuthenticatorData,
  parsePublicKeyCredentialSourceFromJSON,
  RpId,
  toFido2CreateOptions,
  toFido2RequestOptions,
  toPublickeyCredentialSourceJSON,
  unpackAttestationObject,
  unpackAuthenticatorData,
} from "../../src/webauthn/webauthn-model";

test("round-trips unsigned 32-bit signature counters in a subarray", () => {
  for (const signCount of [0x7fffffff, 0x80000000, 0xffffffff]) {
    const packed = packAuthenticatorData({ flags: {}, rpIdHash: new Uint8Array(32), signCount });
    const buffer = new Uint8Array(packed.length + 8);
    buffer.set(packed, 8);
    assert.equal(unpackAuthenticatorData(buffer.subarray(8)).signCount, signCount);
  }
});

describe("RP ID validation", () => {
  for (const [rpId, origin] of [
    ["example.com", "https://example.com"],
    ["example.com", "https://login.example.com"],
    ["login.example.com", "https://nested.login.example.com"],
    ["example.co.jp", "https://login.example.co.jp"],
    ["localhost", "http://localhost:3000"],
    ["localhost", "http://app.localhost:3000"],
    ["EXAMPLE.COM", "https://LOGIN.EXAMPLE.COM:8443"],
    ["example.com.", "https://login.example.com."],
    ["bücher.de", "https://login.xn--bcher-kva.de"],
  ]) {
    test(`accepts ${origin} for ${rpId}`, () => {
      assert.equal(new RpId(rpId).validate(origin), true);
    });
  }

  for (const [rpId, origin] of [
    ["example.com", "https://other.com"],
    ["example.com", "https://notexample.com"],
    ["example.com", "https://example.com.evil.com"],
    ["login.example.com", "https://evil-login.example.com"],
    ["login.example.com", "https://other.example.com"],
    ["login.example.com", "https://example.com"],
    ["com", "https://example.com"],
    ["127.0.0.1", "http://127.0.0.1:3000"],
    ["[::1]", "http://[::1]:3000"],
    ["0.0.1", "http://127.0.0.1"],
    ["example.com", "https://[invalid]"],
    ["example.com", ""],
    ["", "https://example.com"],
    ["invalid host", "https://example.com"],
  ]) {
    test(`rejects ${origin} for ${rpId}`, () => {
      assert.equal(new RpId(rpId).validate(origin), false);
    });
  }

  test("accepts related hosts and their subdomains", () => {
    const rpId = new RpId("example.com");
    const relatedOrigins = ["https://login.other.com"];
    assert.equal(rpId.validate("https://login.other.com"), false);
    assert.equal(rpId.validate("https://login.other.com", relatedOrigins), true);
    assert.equal(rpId.validate("https://nested.login.other.com", relatedOrigins), true);
    assert.equal(rpId.validate("https://evil-login.other.com", relatedOrigins), false);
    assert.equal(rpId.validate("https://other.com", relatedOrigins), false);
  });

  test("preserves hostname-only matching for related origins", () => {
    assert.equal(new RpId("example.com").validate("http://other.com:3000", ["https://other.com"]), true);
  });

  test("ignores malformed related origins", () => {
    assert.equal(
      new RpId("example.com").validate("https://other.com", ["https://[invalid]", "https://other.com"]),
      true,
    );
  });

  test("does not distinguish multi-label public suffixes from registrable domains", () => {
    assert.equal(new RpId("co.jp").validate("https://example.co.jp"), true);
    assert.equal(new RpId("co.uk").validate("https://example.co.uk"), true);
  });
});

describe("WebAuthn Model Test", () => {
  const webauthnEmulator = new WebAuthnEmulator();
  test("Attestation Object pack and unpack", async () => {
    const createResponse = webauthnEmulator.create("https://test-rp.org", {
      publicKey: {
        rp: { name: "test-rp.org", id: "test-rp.org" },
        user: { id: EncodeUtils.strToUint8Array("test-user"), name: "user", displayName: "user" },
        challenge: EncodeUtils.strToUint8Array("challenge"),
        pubKeyCredParams: [{ alg: -7, type: "public-key" }],
      },
    });

    const testData = new Uint8Array(createResponse.response.attestationObject);
    const unpacked = unpackAttestationObject(testData);
    const rePacked = packAttestationObject(unpacked);
    const reUnpacked = unpackAttestationObject(rePacked);
    assert.deepEqual(rePacked, testData);
    assert.deepEqual(reUnpacked, unpacked);
  });

  test("Attestation Object pack and unpack optional1", async () => {
    const testData: AttestationObject = {
      fmt: "none",
      authData: {
        flags: {
          userPresent: false,
          userVerified: false,
          backupEligibility: false,
          backupState: false,
          extensionData: true,
          attestedCredentialData: false,
        },
        rpIdHash: new Uint8Array(32),
        signCount: 0,
        attestedCredentialData: undefined,
        extensions: { "hmac-secret": true },
      },
      attStmt: { test: "test123" },
    };

    const packed = packAttestationObject(testData);
    const unpacked = unpackAttestationObject(packed);
    assert.deepEqual(unpacked, testData);
  });

  test("Attestation Object pack and unpack with attested credential data and extensions", async () => {
    const createResponse = webauthnEmulator.create("https://test-rp.org", {
      publicKey: {
        rp: { name: "test-rp.org", id: "test-rp.org" },
        user: { id: EncodeUtils.strToUint8Array("test-user"), name: "user", displayName: "user" },
        challenge: EncodeUtils.strToUint8Array("challenge"),
        pubKeyCredParams: [{ alg: -7, type: "public-key" }],
      },
    });

    const testData = unpackAttestationObject(new Uint8Array(createResponse.response.attestationObject));
    testData.authData.flags.extensionData = true;
    testData.authData.extensions = { "hmac-secret": new Uint8Array(32).fill(9) };

    const packed = packAttestationObject(testData);
    const unpacked = unpackAttestationObject(packed);
    assert.deepEqual(unpacked, testData);

    assert.equal(unpacked.authData.flags.extensionData, true);
    assert.equal(unpacked.authData.flags.attestedCredentialData, true);
    assert.deepEqual(unpacked.authData.extensions, { "hmac-secret": new Uint8Array(32).fill(9) });
  });

  test("Undefined User Handle PublicKey serialize test", async () => {
    const testData: PublicKeyCredentialSource = {
      type: "public-key",
      id: new Uint8Array([116, 101, 115, 116, 45, 99]),
      privateKey: new Uint8Array([116, 101, 115, 116, 45, 99]),
      rpId: new RpId("test-rp.org"),
      userHandle: undefined,
      credRandom: undefined,
    };
    const json = toPublickeyCredentialSourceJSON(testData);
    const model = parsePublicKeyCredentialSourceFromJSON(json);
    assert.deepEqual(model, testData);
  });

  test("CredRandom PublicKey serialize test", async () => {
    const testData: PublicKeyCredentialSource = {
      type: "public-key",
      id: new Uint8Array([116, 101, 115, 116, 45, 99]),
      privateKey: new Uint8Array([116, 101, 115, 116, 45, 99]),
      rpId: new RpId("test-rp.org"),
      userHandle: new Uint8Array([1, 2, 3, 4]),
      credRandom: new Uint8Array(32).fill(1),
    };
    const json = toPublickeyCredentialSourceJSON(testData);
    const model = parsePublicKeyCredentialSourceFromJSON(json);
    assert.deepEqual(model, testData);
  });

  const createOptionCases: [AuthenticatorSelectionCriteria, AuthenticatorOptions][] = [
    [
      { residentKey: "required", userVerification: "required" },
      { rk: true, uv: true, up: true },
    ],
    [
      { residentKey: "preferred", userVerification: "preferred" },
      { rk: true, uv: true, up: true },
    ],
    [
      { residentKey: "discouraged", userVerification: "discouraged" },
      { rk: false, uv: false, up: true },
    ],
    [
      { requireResidentKey: true, userVerification: "preferred" },
      { rk: true, uv: true, up: true },
    ],
    [
      { residentKey: "discouraged", userVerification: "preferred" },
      { rk: false, uv: true, up: true },
    ],
    [
      { requireResidentKey: false, userVerification: "preferred" },
      { rk: false, uv: true, up: true },
    ],
  ];

  for (const [criteria, expected] of createOptionCases) {
    test(`toFido2CreateOptions test: ${JSON.stringify(criteria)}`, () => {
      assert.deepEqual(toFido2CreateOptions(criteria), expected);
    });
  }

  const userVerificationCases: [UserVerificationRequirement | undefined, boolean][] = [
    ["required", true],
    ["preferred", true],
    ["discouraged", false],
    [undefined, false],
  ];

  for (const [criteria, expected] of userVerificationCases) {
    test(`UserVerificationRequirement test: ${criteria}`, () => {
      assert.deepEqual(toFido2RequestOptions(criteria).uv, expected);
    });
  }
});
