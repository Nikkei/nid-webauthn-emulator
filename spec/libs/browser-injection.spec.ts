import assert from "node:assert/strict";
import { describe, test } from "node:test";
import { AuthenticatorEmulator, BrowserInjection } from "../../src";
import EncodeUtils from "../../src/libs/encode-utils";
import { HookWebAuthnApis } from "../../src/test-utils/browser-injection";
import { WebAuthnEmulator } from "../../src/webauthn/webauthn-emulator";
import { unpackAuthenticatorData } from "../../src/webauthn/webauthn-model";

describe("Browser Injection Test", () => {
  test("Browser Injection Test", async () => {
    const window = { navigator: { credentials: { create: undefined, get: undefined } } };
    const PublicKeyCredential = {
      isConditionalMediationAvailable: async () => false,
      signalUnknownCredential: undefined,
      getClientCapabilities: async (): Promise<PublicKeyCredentialClientCapabilities> => ({
        "extension:largeBlob": true,
        hybridTransport: true,
      }),
    };

    // biome-ignore lint/security/noGlobalEval: This is a test code.
    eval(HookWebAuthnApis);

    assert.ok(await PublicKeyCredential.isConditionalMediationAvailable());
    assert.notEqual(window.navigator.credentials.create, undefined);
    assert.notEqual(window.navigator.credentials.get, undefined);
    assert.notEqual(PublicKeyCredential.signalUnknownCredential, undefined);
    const capabilities = await PublicKeyCredential.getClientCapabilities();
    assert.equal(capabilities.conditionalGet, true);
    assert.equal(capabilities.conditionalCreate, true);
    assert.equal(capabilities.hybridTransport, false);
    assert.equal(capabilities["extension:credProps"], true);
    assert.equal(capabilities["extension:prf"], true);
    assert.equal(capabilities["extension:largeBlob"], undefined);
    assert.equal(capabilities.signalUnknownCredential, false);
    assert.equal(capabilities.signalAllAcceptedCredentials, false);
    assert.equal(capabilities.signalCurrentUserDetails, false);
    assert.deepEqual(Object.keys(capabilities), Object.keys(capabilities).sort());
    PublicKeyCredential.isConditionalMediationAvailable = async () => false;
    assert.equal((await PublicKeyCredential.getClientCapabilities()).conditionalGet, false);
  });

  test("reports signal capabilities when their bridges are available", async () => {
    const window = {
      navigator: { credentials: { create: undefined, get: undefined } },
      [BrowserInjection.WebAuthnEmulatorSignalUnknownCredential]: async () => undefined,
      [BrowserInjection.WebAuthnEmulatorSignalAllAcceptedCredentials]: async () => undefined,
      [BrowserInjection.WebAuthnEmulatorSignalCurrentUserDetails]: async () => undefined,
    };
    const PublicKeyCredential = {} as Pick<typeof globalThis.PublicKeyCredential, "getClientCapabilities">;
    // biome-ignore lint/security/noGlobalEval: This is a test code.
    eval(HookWebAuthnApis);
    assert.ok(window[BrowserInjection.WebAuthnEmulatorSignalUnknownCredential]);
    const capabilities = await PublicKeyCredential.getClientCapabilities();
    assert.equal(capabilities.signalUnknownCredential, true);
    assert.equal(capabilities.signalAllAcceptedCredentials, true);
    assert.equal(capabilities.signalCurrentUserDetails, true);
  });

  test("all signal bridges validate the current calling origin before dispatch", async () => {
    const forwarded: string[] = [];
    const record = async ({ rpId }: { rpId: string }) => {
      forwarded.push(rpId);
    };
    const window = {
      origin: "https://login.example.com:8443",
      navigator: { credentials: {} },
      [BrowserInjection.WebAuthnEmulatorSignalUnknownCredential]: record,
      [BrowserInjection.WebAuthnEmulatorSignalAllAcceptedCredentials]: record,
      [BrowserInjection.WebAuthnEmulatorSignalCurrentUserDetails]: record,
    };
    const PublicKeyCredential = {} as typeof globalThis.PublicKeyCredential;
    // biome-ignore lint/security/noGlobalEval: Exercise the injected browser script.
    eval(HookWebAuthnApis);
    const send = [
      (rpId: string) => PublicKeyCredential.signalUnknownCredential({ rpId, credentialId: "AQ" }),
      (rpId: string) =>
        PublicKeyCredential.signalAllAcceptedCredentials({ rpId, userId: "AQ", allAcceptedCredentialIds: [] }),
      (rpId: string) =>
        PublicKeyCredential.signalCurrentUserDetails({ rpId, userId: "AQ", name: "u", displayName: "U" }),
    ];
    for (const signal of send) {
      await signal("example.com");
      await signal("login.example.com");
      for (const invalid of ["other.example", "in.example.com", "com", "https://example.com", ""]) {
        await assert.rejects(signal(invalid), { name: "SecurityError" });
      }
    }
    await assert.rejects(
      PublicKeyCredential.signalAllAcceptedCredentials({
        rpId: "example.com",
        userId: "AQ",
        allAcceptedCredentialIds: ["Ag", "!"],
      }),
      TypeError,
    );
    window.origin = "null";
    await assert.rejects(send[0]("example.com"), { name: "SecurityError" });
    assert.deepEqual(forwarded, [
      "example.com",
      "login.example.com",
      "example.com",
      "login.example.com",
      "example.com",
      "login.example.com",
    ]);
  });

  // The hooked create/get run in-page, so every helper they reach must be exported.
  test("hooked create and get round-trip prf through the emulator", async () => {
    const origin = "https://test-rp.org";
    const emulator = new WebAuthnEmulator(new AuthenticatorEmulator({ hmacSecret: "hmac-secret-mc" }));

    const window: {
      navigator: {
        credentials: {
          create?: (options: { publicKey: unknown }) => Promise<PublicKeyCredential>;
          get?: (options: { publicKey: unknown }) => Promise<PublicKeyCredential>;
        };
      };
      webAuthnEmulatorCreate: (
        optionsJSON: PublicKeyCredentialCreationOptionsJSON,
      ) => Promise<RegistrationResponseJSON>;
      webAuthnEmulatorGet: (optionsJSON: PublicKeyCredentialRequestOptionsJSON) => Promise<AuthenticationResponseJSON>;
    } = {
      navigator: { credentials: { create: undefined, get: undefined } },
      webAuthnEmulatorCreate: async (optionsJSON) => emulator.createJSON(origin, optionsJSON),
      webAuthnEmulatorGet: async (optionsJSON) => emulator.getJSON(origin, optionsJSON),
    };
    const PublicKeyCredential = { isConditionalMediationAvailable: async () => false };

    // biome-ignore lint/security/noGlobalEval: This is a test code.
    eval(HookWebAuthnApis);
    assert.ok(await PublicKeyCredential.isConditionalMediationAvailable());

    const first = EncodeUtils.strToUint8Array("prf-input-first");
    const create = window.navigator.credentials.create;
    assert.ok(create);
    const creationOptions = {
      mediation: "conditional",
      publicKey: {
        rp: { id: "test-rp.org", name: "rp" },
        user: { id: EncodeUtils.strToUint8Array("user"), name: "user", displayName: "user" },
        challenge: EncodeUtils.strToUint8Array("challenge"),
        pubKeyCredParams: [{ alg: -7, type: "public-key" }],
        extensions: { prf: { eval: { first } } },
      },
    };
    const created = await create(creationOptions);
    const flags = unpackAuthenticatorData(
      new Uint8Array((created.response as AuthenticatorAttestationResponse).getAuthenticatorData()),
    ).flags;
    assert.equal(flags.userPresent, true);
    assert.equal(flags.userVerified, true);
    const createdPrf = created.getClientExtensionResults().prf?.results?.first;
    assert.ok(createdPrf instanceof ArrayBuffer);
    assert.equal(createdPrf.byteLength, 32);

    const get = window.navigator.credentials.get;
    assert.ok(get);
    const asserted = await get({
      publicKey: {
        rpId: "test-rp.org",
        challenge: EncodeUtils.strToUint8Array("challenge-2"),
        extensions: { prf: { eval: { first } } },
      },
    });
    const assertedPrf = asserted.getClientExtensionResults().prf?.results?.first;
    assert.ok(assertedPrf instanceof ArrayBuffer);
    assert.deepEqual(new Uint8Array(assertedPrf), new Uint8Array(createdPrf));
  });
});
