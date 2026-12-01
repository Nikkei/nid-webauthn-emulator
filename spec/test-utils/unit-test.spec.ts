import assert from "node:assert/strict";
import { after, afterEach, before, describe, test } from "node:test";

import EncodeUtils from "../../src/libs/encode-utils";
import { createPasskeysEmulator } from "../../src/test-utils/unit-test";
import {
  parseCreationOptionsFromJSON,
  parseRequestOptionsFromJSON,
  type RequestPublicKeyCredential,
} from "../../src/webauthn/webauthn-model-json";

type GlobalTestOverrides = typeof globalThis & {
  location?: Location;
  btoa?: (data: string) => string;
  atob?: (data: string) => string;
};

const globalScope = globalThis as GlobalTestOverrides;
const originalLocation = globalScope.location;
const originalBtoa = globalScope.btoa;
const originalAtob = globalScope.atob;

before(() => {
  if (!globalScope.btoa) {
    globalScope.btoa = (data: string) => Buffer.from(data, "binary").toString("base64");
  }
  if (!globalScope.atob) {
    globalScope.atob = (base64: string) => Buffer.from(base64, "base64").toString("binary");
  }
});

afterEach(() => {
  globalScope.location = originalLocation;
});

after(() => {
  globalScope.location = originalLocation;
  globalScope.btoa = originalBtoa;
  globalScope.atob = originalAtob;
});

describe("createPasskeysEmulator", () => {
  test("keeps credentials isolated between default authenticators", () => {
    const first = createPasskeysEmulator();
    const second = createPasskeysEmulator();
    first.addPasskey("user");
    assert.equal(first.instance.authenticator.params.credentialsRepository?.loadCredentials().length, 1);
    assert.deepEqual(second.instance.authenticator.params.credentialsRepository?.loadCredentials(), []);
  });
  test("signal methods enforce the configured origin before changing credentials", async () => {
    const { methods, addPasskey, instance } = createPasskeysEmulator({
      origin: "https://login.example.com",
      rpId: "example.com",
    });
    const created = addPasskey("user");
    const signals = methods.publicKeyCredentials;
    await assert.rejects(signals.signalUnknownCredential({ rpId: "other.example", credentialId: created.id }), {
      name: "SecurityError",
    });
    assert.equal(instance.authenticator.params.credentialsRepository?.loadCredentials().length, 1);
    await signals.signalUnknownCredential({ rpId: "example.com", credentialId: created.id });
    assert.equal(instance.authenticator.params.credentialsRepository?.loadCredentials().length, 0);
  });

  test("exposes default passkeys-like interfaces", async () => {
    const emulator = createPasskeysEmulator();

    assert.equal(await emulator.methods.publicKeyCredentials.isConditionalMediationAvailable?.(), true);
    const capabilities = await emulator.methods.publicKeyCredentials.getClientCapabilities();
    assert.deepEqual(capabilities, {
      conditionalCreate: true,
      conditionalGet: true,
      "extension:credProps": true,
      "extension:prf": true,
      hybridTransport: false,
      passkeyPlatformAuthenticator: true,
      relatedOrigins: false,
      signalAllAcceptedCredentials: true,
      signalCurrentUserDetails: true,
      signalUnknownCredential: true,
      userVerifyingPlatformAuthenticator: true,
    });
    assert.deepEqual(Object.keys(capabilities), Object.keys(capabilities).sort());
    assert.equal(await emulator.methods.publicKeyCredentials.isUserVerifyingPlatformAuthenticatorAvailable(), true);
    assert.equal(emulator.methods.publicKeyCredentials.parseCreationOptionsFromJSON, parseCreationOptionsFromJSON);
    assert.equal(emulator.methods.publicKeyCredentials.parseRequestOptionsFromJSON, parseRequestOptionsFromJSON);
    capabilities.conditionalGet = false;
    assert.equal((await emulator.methods.publicKeyCredentials.getClientCapabilities()).conditionalGet, true);
  });

  test("addPasskey stores credentials for custom rpId and allows authentication", async () => {
    globalScope.location = { origin: "https://example.com" } as unknown as Location;

    const emulator = createPasskeysEmulator({ origin: "https://example.com", rpId: "example.com" });
    emulator.addPasskey("user-123");

    const repository = emulator.instance.authenticator.params.credentialsRepository;
    const credentials = repository?.loadCredentials() ?? [];
    assert.equal(credentials.length, 1);
    assert.equal(credentials[0].publicKeyCredentialSource.rpId.value, "example.com");

    const credentialId = EncodeUtils.encodeBase64Url(credentials[0].publicKeyCredentialSource.id);
    const requestOptions = emulator.methods.publicKeyCredentials.parseRequestOptionsFromJSON({
      challenge: EncodeUtils.encodeBase64Url(Buffer.from("challenge")),
      rpId: "example.com",
      allowCredentials: [{ type: "public-key", id: credentialId }],
    });

    const assertion = (await emulator.methods.credentialsContainer.get({
      publicKey: requestOptions,
    })) as RequestPublicKeyCredential;

    assert.equal(assertion.id, credentialId);
    const userHandle = assertion.response.userHandle;
    assert.equal(
      EncodeUtils.encodeBase64Url(new Uint8Array(userHandle ?? new ArrayBuffer(0))),
      EncodeUtils.encodeBase64Url(Buffer.from("user-123")),
    );
  });

  test("creationException bubbles up as DOMException", async () => {
    globalScope.location = { origin: "http://localhost" } as unknown as Location;

    const emulator = createPasskeysEmulator({ creationException: "AbortError" });
    const creationOptions = emulator.methods.publicKeyCredentials.parseCreationOptionsFromJSON({
      challenge: EncodeUtils.encodeBase64Url(Buffer.from("challenge")),
      rp: { name: "Test RP", id: "localhost" },
      user: {
        id: EncodeUtils.encodeBase64Url(Buffer.from("creation-user")),
        name: "creation-user",
        displayName: "",
      },
      pubKeyCredParams: [{ alg: -7, type: "public-key" }],
    });
    const createCall = emulator.methods.credentialsContainer.create({ publicKey: creationOptions });

    await assert.rejects(createCall, DOMException as unknown as ErrorConstructor);
    await assert.rejects(createCall, { name: "AbortError" });
  });

  test("requestException is thrown when fetching assertions", async () => {
    globalScope.location = { origin: "http://localhost" } as unknown as Location;

    const emulator = createPasskeysEmulator({ requestException: "InvalidStateError" });
    emulator.addPasskey("auth-user");

    const repository = emulator.instance.authenticator.params.credentialsRepository;
    const credentials = repository?.loadCredentials() ?? [];
    assert.equal(credentials.length, 1);
    const credentialId = EncodeUtils.encodeBase64Url(credentials[0].publicKeyCredentialSource.id);

    const requestOptions = emulator.methods.publicKeyCredentials.parseRequestOptionsFromJSON({
      challenge: EncodeUtils.encodeBase64Url(Buffer.from("request")),
      rpId: "localhost",
      allowCredentials: [{ type: "public-key", id: credentialId }],
    });
    const parsedId = EncodeUtils.encodeBase64Url(
      new Uint8Array((requestOptions.allowCredentials?.[0].id as ArrayBuffer) ?? new ArrayBuffer(0)),
    );
    assert.equal(parsedId, credentialId);

    try {
      await emulator.methods.credentialsContainer.get({ publicKey: requestOptions });
      throw new Error("Expected DOMException");
    } catch (error) {
      assert.ok(error instanceof DOMException);
      assert.equal((error as DOMException).name, "InvalidStateError");
    }
  });

  test("disables conditional mediation when autofill flag is false", async () => {
    const emulator = createPasskeysEmulator({ autofill: false });

    assert.equal(await emulator.methods.publicKeyCredentials.isConditionalMediationAvailable?.(), false);
    assert.equal((await emulator.methods.publicKeyCredentials.getClientCapabilities()).conditionalGet, false);
  });
});
