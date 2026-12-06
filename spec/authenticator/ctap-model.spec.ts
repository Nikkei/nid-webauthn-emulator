import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { describe, test } from "node:test";
import {
  type AuthenticatorCredentialManagementRequest,
  type AuthenticatorGetAssertionRequest,
  type AuthenticatorGetAssertionResponse,
  type AuthenticatorGetInfoResponse,
  type AuthenticatorMakeCredentialRequest,
  type AuthenticatorMakeCredentialResponse,
  CREDENTIAL_MANAGEMENT_SUBCOMMAND,
  CTAP_COMMAND,
  CTAP_STATUS_CODE,
  type CTAPAuthenticatorRequest,
  type CTAPAuthenticatorResponse,
  packCredentialManagementRequest,
  packCredentialManagementResponse,
  packGetAssertionRequest,
  packGetAssertionResponse,
  packGetInfoResponse,
  packMakeCredentialRequest,
  packMakeCredentialResponse,
  unpackCredentialManagementRequest,
  unpackCredentialManagementResponse,
  unpackGetAssertionResponse,
  unpackGetInfoResponse,
  unpackMakeCredentialResponse,
  unpackRequest,
} from "../../src/authenticator/ctap-model";

import EncodeUtils from "../../src/libs/encode-utils";
import { CoseKey } from "../../src/webauthn/cose-key";

describe("CTAP Model Test", () => {
  test("MakeCredentialRequest CTAP Object pack and unpack", async () => {
    const testRequest: AuthenticatorMakeCredentialRequest = {
      clientDataHash: new Uint8Array([99, 104, 97, 108, 108, 101, 110, 103, 101]),
      rp: { name: "webauthn.io", id: "webauthn.io" },
      user: { id: new Uint8Array([116, 101, 115, 116, 45, 117, 115, 101, 114]), name: "user", displayName: "user" },
      pubKeyCredParams: [{ alg: -7, type: "public-key" }],
      excludeList: [{ id: new Uint8Array([116, 101, 115, 116, 45, 99]), type: "public-key" }],
      options: { rk: true, uv: true },
      pinAuth: new Uint8Array([112, 105, 110, 65, 117, 116, 104]),
      extensions: {},
      pinProtocol: 9,
    };

    const packed = packMakeCredentialRequest(testRequest);
    const unpacked = unpackRequest(packed);
    const rePacked = packMakeCredentialRequest(unpacked.request as AuthenticatorMakeCredentialRequest);

    assert.deepEqual(packed, rePacked);
    assert.deepEqual(unpacked.request, testRequest);
  });

  test("GetAssertionRequest CTAP Object pack and unpack", async () => {
    const testRequest: AuthenticatorGetAssertionRequest = {
      rpId: "webauthn.io",
      clientDataHash: new Uint8Array([99, 104, 97, 108, 108, 101, 110, 103, 101]),
      allowList: [{ id: new Uint8Array([116, 101, 115, 116, 45, 99]), type: "public-key" }],
      extensions: {},
      options: { up: true, uv: true },
      pinAuth: new Uint8Array([112, 105, 110, 65, 117, 116, 104]),
      pinProtocol: 9,
    };

    const packed = packGetAssertionRequest(testRequest);
    const unpacked = unpackRequest(packed);
    const rePacked = packGetAssertionRequest(unpacked.request as AuthenticatorGetAssertionRequest);

    assert.deepEqual(packed, rePacked);
    assert.deepEqual(unpacked.request, testRequest);
  });

  test("MakeCredentialResponse CTAP Object pack and unpack", async () => {
    const testResponse: AuthenticatorMakeCredentialResponse = {
      fmt: "none",
      attStmt: {},
      authData: new Uint8Array([97, 117, 116, 104, 68, 97, 116, 97]),
    };

    const packed = packMakeCredentialResponse(testResponse);
    const unpacked = unpackMakeCredentialResponse(packed);
    const rePacked = packMakeCredentialResponse(unpacked);

    assert.deepEqual(packed, rePacked);
    assert.deepEqual(unpacked, testResponse);
  });

  test("GetAssertionResponse CTAP Object pack and unpack", async () => {
    const testResponse: AuthenticatorGetAssertionResponse = {
      credential: undefined,
      authData: new Uint8Array([97, 117, 116, 104, 68, 97, 116, 97]),
      signature: new Uint8Array([115, 105, 103]),
      user: { id: new Uint8Array([116, 101, 115, 116, 45, 117, 115, 101, 114]), name: "user", displayName: "user" },
      numberOfCredentials: 1,
    };

    const packed = packGetAssertionResponse(testResponse);
    const unpacked = unpackGetAssertionResponse(packed);
    const rePacked = packGetAssertionResponse(unpacked);

    assert.deepEqual(packed, rePacked);
    assert.deepEqual(unpacked, testResponse);
  });

  test("GetInfoResponse CTAP Object pack and unpack", async () => {
    const testResponse: AuthenticatorGetInfoResponse = {
      versions: ["U2F_V2"],
      extensions: ["credProtect"],
      aaguid: new Uint8Array([97, 97, 103, 117, 105, 100]),
      options: { plat: false, rk: true, clientPin: true, up: true, uv: true },
      maxMsgSize: 1200,
      pinProtocols: [1, 2, 3],
    };

    const packed = packGetInfoResponse(testResponse);
    const unpacked = unpackGetInfoResponse(packed);
    const rePacked = packGetInfoResponse(unpacked);

    assert.deepEqual(packed, rePacked);
    assert.deepEqual(unpacked, testResponse);
  });

  test("Illegal data parse test _ failed to unpack", async () => {
    const response = {} as unknown as CTAPAuthenticatorResponse;
    const expected = "CTAP error: CTAP2_ERR_INVALID_CBOR (18)";

    assert.throws(() => unpackMakeCredentialResponse(response), { message: expected });
    assert.throws(() => unpackGetAssertionResponse(response), { message: expected });
    assert.throws(() => unpackGetInfoResponse(response), { message: expected });
  });

  test("Illegal cbor data parse test _ failed to unpack", async () => {
    const request: CTAPAuthenticatorRequest = {
      command: CTAP_COMMAND.authenticatorMakeCredential,
      data: new Uint8Array([1, 2, 3, 4, 5]),
    };
    assert.throws(() => unpackRequest(request), { message: "CTAP error: CTAP2_ERR_INVALID_CBOR (18)" });
  });

  test("unpackRequest default branch returns undefined request for unhandled command", () => {
    const req = { command: CTAP_COMMAND.authenticatorClientPIN } as const; // not explicitly handled in switch
    const unpacked = unpackRequest(req);
    assert.equal(unpacked.command, CTAP_COMMAND.authenticatorClientPIN);
    assert.equal(unpacked.request, undefined);
  });

  test("credential management request with undefined optional params round-trips", () => {
    const packed = packCredentialManagementRequest({
      subCommand: CREDENTIAL_MANAGEMENT_SUBCOMMAND.enumerateCredentialsBegin,
      // subCommandParams and pinUvAuth* omitted intentionally
    });
    const unpacked = unpackCredentialManagementRequest(packed);
    assert.equal(unpacked.subCommand, CREDENTIAL_MANAGEMENT_SUBCOMMAND.enumerateCredentialsBegin);
    assert.equal(unpacked.subCommandParams, undefined);
    assert.equal(unpacked.pinUvAuthParam, undefined);
    assert.equal(unpacked.pinUvAuthProtocol, undefined);
  });

  test("credential management response optional binary fields handled when absent/present", () => {
    // Absent case
    const packedAbsent = packCredentialManagementResponse({});
    assert.ok(packedAbsent.data);
    assert.ok(!EncodeUtils.decodeCbor<Map<number, unknown>>(packedAbsent.data, { mapType: "map" }).has(0x08));
    const absent = unpackCredentialManagementResponse(packedAbsent);
    assert.equal(absent.credentialID, undefined);
    assert.equal(absent.publicKey, undefined);
    assert.equal(absent.rpIDHash, undefined);
    assert.equal(absent.largeBlobKey, undefined);

    // Present case
    const bin = new Uint8Array([1, 2, 3]);
    const key = CoseKey.fromKeyObject(generateKeyPairSync("ed25519").publicKey, -8);
    const packedPresent = packCredentialManagementResponse({
      credentialID: bin,
      publicKey: key,
      rpIDHash: bin,
      largeBlobKey: bin,
    });
    const present = unpackCredentialManagementResponse(packedPresent);
    assert.notEqual(present.credentialID, undefined);
    assert.notEqual(present.publicKey, undefined);
    assert.notEqual(present.rpIDHash, undefined);
    assert.notEqual(present.largeBlobKey, undefined);
    if (present.credentialID && present.publicKey && present.rpIDHash && present.largeBlobKey) {
      assert.deepEqual(Array.from(present.credentialID), [1, 2, 3]);
      assert.deepEqual(present.publicKey.toBytes(), key.toBytes());
      assert.deepEqual(Array.from(present.rpIDHash), [1, 2, 3]);
      assert.deepEqual(Array.from(present.largeBlobKey), [1, 2, 3]);
    }
  });

  test("unpackCredentialManagementRequest throws on invalid CBOR", () => {
    const bad: CTAPAuthenticatorRequest = {
      command: CTAP_COMMAND.authenticatorCredentialManagement,
      data: new Uint8Array([1, 2, 3]),
    };
    assert.throws(() => unpackCredentialManagementRequest(bad), /CTAP2_ERR_INVALID_CBOR/);
  });

  test("rejects a DER byte string in credential management field 0x08", () => {
    const der = generateKeyPairSync("ed25519").publicKey.export({ format: "der", type: "spki" });
    assert.throws(
      () =>
        unpackCredentialManagementResponse({
          status: CTAP_STATUS_CODE.CTAP2_OK,
          data: EncodeUtils.encodeCbor({ 8: der }),
        }),
      /CTAP2_ERR_INVALID_CBOR/,
    );
  });

  test("unpackCredentialManagementResponse throws on invalid CBOR", () => {
    const bad: CTAPAuthenticatorResponse = {
      status: CTAP_STATUS_CODE.CTAP2_OK,
      data: new Uint8Array([1, 2, 3]),
    };
    assert.throws(() => unpackCredentialManagementResponse(bad), /CTAP2_ERR_INVALID_CBOR/);
  });

  test("unpackRequest CM includes pinUvAuthParam when present", () => {
    const pin = new Uint8Array([7, 7]);
    const packed = packCredentialManagementRequest({
      subCommand: CREDENTIAL_MANAGEMENT_SUBCOMMAND.enumerateCredentialsBegin,
      subCommandParams: { rpId: "example.com" },
      pinUvAuthParam: pin,
    });
    const unpacked = unpackRequest(packed);
    const req = unpacked.request;
    const isMgmt = (x: unknown): x is AuthenticatorCredentialManagementRequest =>
      typeof x === "object" && x !== null && "subCommand" in (x as Record<string, unknown>);
    assert.equal(isMgmt(req), true);
    if (isMgmt(req)) {
      assert.deepEqual(Array.from(req.pinUvAuthParam ?? new Uint8Array()), [7, 7]);
    }
  });

  test("unpackCredentialManagementRequest includes pinUvAuthParam when present", () => {
    const pin = new Uint8Array([9, 9]);
    const packed = packCredentialManagementRequest({
      subCommand: CREDENTIAL_MANAGEMENT_SUBCOMMAND.enumerateCredentialsBegin,
      subCommandParams: { rpId: "example.com" },
      pinUvAuthParam: pin,
    });
    const req = unpackCredentialManagementRequest(packed);
    assert.deepEqual(Array.from(req.pinUvAuthParam ?? new Uint8Array()), [9, 9]);
  });
});
