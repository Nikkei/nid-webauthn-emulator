import assert from "node:assert/strict";
import { randomBytes, verify } from "node:crypto";
import { test } from "node:test";
import { CTAP_COMMAND, unpackGetAssertionResponse } from "../../src/authenticator/ctap-model";
import { decodeCbor, encodeCbor } from "../../src/libs/cbor";
import { UsbAuthenticator } from "../../src/usb/usb-authenticator";
import { type AttestedCredentialData, unpackAuthenticatorData } from "../../src/webauthn/webauthn-model";

const rpId = "example.test";
const otherRpId = "another.test";
const hash = randomBytes(32);

function request(command: CTAP_COMMAND, fields: Record<number, unknown>): Buffer {
  return Buffer.concat([Buffer.from([command]), encodeCbor(fields)]);
}

function register(device: UsbAuthenticator, name: string, registrationRpId = rpId) {
  const bytes = device.command(
    request(CTAP_COMMAND.authenticatorMakeCredential, {
      1: hash,
      2: { id: registrationRpId, name: "Test" },
      3: { id: Buffer.from(name), name, displayName: name },
      4: [{ type: "public-key", alg: -7 }],
      7: { rk: true, uv: true },
    }),
    1,
  );
  assert.equal(bytes[0], 0);
  const fields = decodeCbor<{ 2: Uint8Array<ArrayBuffer> }>(new Uint8Array(bytes.subarray(1)));
  const data = unpackAuthenticatorData(fields[2]);
  assert.ok(data.attestedCredentialData);
  assert.ok(data.flags.userPresent && data.flags.userVerified);
  return data.attestedCredentialData;
}

function verifyAssertion(bytes: Buffer, expected: AttestedCredentialData, clientDataHash: Buffer) {
  assert.equal(bytes[0], 0);
  const assertion = unpackGetAssertionResponse({ status: bytes[0], data: new Uint8Array(bytes.subarray(1)) });
  assert.deepEqual(assertion.credential?.id, expected.credentialId);
  const { flags, signCount } = unpackAuthenticatorData(assertion.authData);
  assert.ok(flags.userPresent && flags.userVerified);
  assert.equal(signCount, 1);
  const signedData = Buffer.concat([assertion.authData, clientDataHash]);
  assert.ok(verify("sha256", signedData, expected.credentialPublicKey.toKeyObject(), assertion.signature));
  return assertion;
}

test("USB discovers and signs only credentials for the requested RP", () => {
  const device = new UsbAuthenticator();
  const first = register(device, "one");
  const second = register(device, "two");
  const other = register(device, "one", otherRpId);
  const get = request(CTAP_COMMAND.authenticatorGetAssertion, { 1: rpId, 2: hash, 5: { uv: true } });
  const next = Buffer.from([CTAP_COMMAND.authenticatorGetNextAssertion]);
  const assertions = [device.command(get, 1)];
  assert.equal(device.command(next, 2)[0], 0x30);
  assertions.push(device.command(next, 1));
  assert.equal(device.command(next, 1)[0], 0x30);
  for (const [i, credential] of [second, first].entries()) {
    const assertion = verifyAssertion(assertions[i], credential, hash);
    assert.equal(assertion.numberOfCredentials, i === 0 ? 2 : undefined);
    assert.ok(assertion.user);
    assert.deepEqual(assertion.user.id, new TextEncoder().encode(i === 0 ? "two" : "one"));
  }
  const getOther = request(CTAP_COMMAND.authenticatorGetAssertion, { 1: otherRpId, 2: hash, 5: { uv: true } });
  assert.equal(verifyAssertion(device.command(getOther, 1), other, hash).numberOfCredentials, undefined);
  assert.equal(device.command(next, 1)[0], 0x30);
});

test("USB signs with the credential selected by the allowList", () => {
  const device = new UsbAuthenticator();
  const first = register(device, "one");
  register(device, "two");
  const challengeHash = randomBytes(32);
  const options = {
    2: challengeHash,
    3: [{ id: first.credentialId, type: "public-key" }],
    5: { uv: true },
  };
  const wrongRp = request(CTAP_COMMAND.authenticatorGetAssertion, { 1: otherRpId, ...options });
  assert.equal(device.command(wrongRp, 1)[0], 0x2e);
  const payload = request(CTAP_COMMAND.authenticatorGetAssertion, { 1: rpId, ...options });
  verifyAssertion(device.command(payload, 1), first, challengeHash);
});

test("USB exposes CTAP2 capabilities and rejects invalid requests", () => {
  const device = new UsbAuthenticator();
  const info = device.command(Buffer.from([4]), 1);
  assert.equal(info[0], 0);
  // Fixed wire vector including canonical CBOR ordering and omission of absent optional members.
  assert.equal(
    info.subarray(1).toString("hex"),
    "a40181684649444f5f325f30028003504e49442d415554482d3331343135393204a362726bf5627570f5627576f5",
  );
  assert.equal(device.command(request(2, { 1: rpId, 2: hash }), 1)[0], 0x2e);
  assert.equal(device.command(request(1, { 1: hash, 2: { id: "" } }), 1)[0], 0x02);
  assert.equal(device.command(Buffer.from([0x0a]), 1)[0], 1);
  assert.equal(device.command(Buffer.from([1, 0xff]), 1)[0], 0x12);
});
