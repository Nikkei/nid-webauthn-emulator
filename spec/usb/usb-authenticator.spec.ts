import assert from "node:assert/strict";
import { randomBytes, verify } from "node:crypto";
import { test } from "node:test";
import { CTAP_COMMAND } from "../../src/authenticator/ctap-model";
import { decodeCbor, encodeCbor } from "../../src/libs/cbor";
import { UsbAuthenticator } from "../../src/usb/usb-authenticator";
import { unpackAuthenticatorData } from "../../src/webauthn/webauthn-model";

const rpId = "example.test";
const hash = randomBytes(32);

function request(command: CTAP_COMMAND, fields: Record<number, unknown>): Buffer {
  return Buffer.concat([Buffer.from([command]), encodeCbor(fields)]);
}

function register(device: UsbAuthenticator, name: string) {
  const bytes = device.command(
    request(CTAP_COMMAND.authenticatorMakeCredential, {
      1: hash,
      2: { id: rpId, name: "Test" },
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

test("USB CTAP responses support discoverable credentials, enumeration and ES256 signature verification", () => {
  const device = new UsbAuthenticator(rpId);
  const first = register(device, "one");
  const second = register(device, "two");
  const get = request(CTAP_COMMAND.authenticatorGetAssertion, { 1: rpId, 2: hash, 5: { uv: true } });
  const next = Buffer.from([CTAP_COMMAND.authenticatorGetNextAssertion]);
  const assertions = [device.command(get, 1)];
  assert.equal(device.command(next, 2)[0], 0x30);
  assertions.push(device.command(next, 1));
  assert.equal(device.command(next, 1)[0], 0x30);
  for (const [i, credential] of [second, first].entries()) {
    assert.equal(assertions[i][0], 0);
    const fields = decodeCbor<{
      1: { id: Uint8Array };
      2: Uint8Array<ArrayBuffer>;
      3: Uint8Array;
      4: { id: Uint8Array };
      5?: number;
    }>(new Uint8Array(assertions[i].subarray(1)));
    assert.equal(fields[5], i === 0 ? 2 : undefined);
    assert.deepEqual(fields[1].id, credential.credentialId);
    assert.equal(Buffer.from(fields[4].id).toString(), i === 0 ? "two" : "one");
    assert.equal(unpackAuthenticatorData(fields[2]).signCount, 1);
    assert.ok(
      verify("sha256", Buffer.concat([fields[2], hash]), credential.credentialPublicKey.toKeyObject(), fields[3]),
    );
  }
});

test("USB exposes CTAP2 capabilities, isolates the RP and rejects unsupported commands", () => {
  const device = new UsbAuthenticator(rpId);
  const info = device.command(Buffer.from([4]), 1);
  assert.equal(info[0], 0);
  // Fixed wire vector including canonical CBOR ordering and omission of absent optional members.
  assert.equal(
    info.subarray(1).toString("hex"),
    "a40181684649444f5f325f30028003504e49442d415554482d3331343135393204a362726bf5627570f5627576f5",
  );
  assert.equal(device.command(request(2, { 1: "another.test", 2: hash }), 1)[0], 0x2e);
  assert.equal(device.command(request(1, { 1: hash, 2: { id: "another.test" } }), 1)[0], 0x27);
  assert.equal(device.command(Buffer.from([0x0a]), 1)[0], 1);
  assert.equal(device.command(Buffer.from([1, 0xff]), 1)[0], 0x12);
});
