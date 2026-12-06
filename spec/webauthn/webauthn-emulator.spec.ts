import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, test } from "node:test";
import WebAuthnEmulator, {
  AuthenticationEmulatorError,
  AuthenticatorEmulator,
  type AuthenticatorGetAssertionRequest,
  type AuthenticatorMakeCredentialRequest,
  type CreatePublicKeyCredential,
  CTAP_COMMAND,
  CTAP_STATUS_CODE,
  type CTAPAuthenticatorRequest,
  type CTAPAuthenticatorResponse,
  type PasskeysCredentialsRepository,
  packCredentialManagementResponse,
  parseCreationOptionsFromJSON,
  parseRequestOptionsFromJSON,
  type RequestPublicKeyCredential,
  serializeCredential,
  toPublicKeyCredentialDescriptorJSON,
  unpackAuthenticatorData,
  type VerifiedCredential,
  verifyAuthentication,
  verifyRegistration,
} from "../../src";
import {
  type AuthenticatorCredentialManagementRequest,
  CREDENTIAL_MANAGEMENT_SUBCOMMAND,
} from "../../src/authenticator/ctap-model";
import EncodeUtils from "../../src/libs/encode-utils";
import { PasskeysCredentialsFileRepository } from "../../src/repository/credentials-file-repository";
import { PasskeysCredentialsMemoryRepository } from "../../src/repository/credentials-memory-repository";
import { TEST_RP_ORIGIN, WebAuthnTestServer } from "./webauthn-test-server";

describe("Credential backup flags", () => {
  const origin = "https://backup.example.com";
  const rpId = "backup.example.com";
  const challenge = "YmFja3Vw";
  const expectations = { expectedOrigin: origin, expectedRPID: rpId, expectedChallenge: challenge };

  function register(authenticator: AuthenticatorEmulator, userId = "dXNlcg") {
    const response = new WebAuthnEmulator(authenticator).createJSON(origin, {
      rp: { id: rpId, name: "Backup flags" },
      user: { id: userId, name: "user", displayName: "User" },
      challenge,
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    });
    return verifyRegistration({ response, ...expectations }).credential;
  }

  function authenticate(authenticator: AuthenticatorEmulator, credential: VerifiedCredential) {
    const response = new WebAuthnEmulator(authenticator).getJSON(origin, {
      rpId,
      challenge,
      allowCredentials: [{ type: "public-key", id: credential.id }],
    });
    return verifyAuthentication({ response, credential, ...expectations });
  }

  for (const stateless of [false, true]) {
    for (const flags of [
      {},
      { backupEligibility: false, backupState: false },
      { backupState: false },
      { backupEligibility: true },
      { backupEligibility: true, backupState: false },
      { backupEligibility: true, backupState: true },
    ]) {
      test(`preserves backup flags across instances: stateless=${stateless}, flags=${JSON.stringify(flags)}`, () => {
        const repository = new PasskeysCredentialsMemoryRepository();
        const credential = register(
          new AuthenticatorEmulator({ stateless, credentialsRepository: repository, ...flags }),
        );
        assert.equal(credential.backupEligible, flags.backupEligibility ?? !stateless);
        assert.equal(credential.backupState, flags.backupState ?? !stateless);

        const authenticator = new AuthenticatorEmulator({
          stateless,
          credentialsRepository: repository,
          backupEligibility: true,
          backupState: !credential.backupState,
        });
        const result = authenticate(authenticator, credential);
        assert.equal(result.backupEligible, credential.backupEligible);
        assert.equal(result.backupState, credential.backupState);
      });
    }
  }

  test("changes BS for one credential while preserving BE and other credentials", () => {
    const repository = new PasskeysCredentialsMemoryRepository();
    const authenticator = new AuthenticatorEmulator({
      credentialsRepository: repository,
      backupEligibility: true,
      backupState: false,
    });
    const credential = register(authenticator);
    const other = register(authenticator, "b3RoZXI");

    for (const backupState of [true, false]) {
      const stored = repository
        .loadCredentials()
        .find((item) => EncodeUtils.encodeBase64Url(item.publicKeyCredentialSource.id) === credential.id);
      assert.ok(stored);
      stored.authenticatorData.flags.backupState = backupState;
      repository.saveCredential(stored);

      const reader = new AuthenticatorEmulator({
        credentialsRepository: repository,
        backupEligibility: false,
        backupState: false,
      });
      const result = authenticate(reader, credential);
      assert.equal(result.backupEligible, true);
      assert.equal(result.backupState, backupState);
      assert.equal(authenticate(reader, other).backupState, false);
      assert.equal(authenticate(reader, credential).backupState, backupState);
    }
  });

  test("rejects BS=true with BE=false in configuration and stored credentials", () => {
    assert.throws(() => new AuthenticatorEmulator({ backupEligibility: false, backupState: true }), TypeError);
    assert.throws(() => new AuthenticatorEmulator({ stateless: true, backupState: true }), TypeError);
    const repository = new PasskeysCredentialsMemoryRepository();
    const authenticator = new AuthenticatorEmulator({
      credentialsRepository: repository,
      backupEligibility: false,
      backupState: false,
    });
    const credential = register(authenticator);
    const stored = repository.loadCredentials()[0];
    stored.authenticatorData.flags.backupState = true;
    repository.saveCredential(stored);
    assert.throws(() => authenticate(authenticator, credential), TypeError);

    authenticator.params = { ...authenticator.params, backupState: true };
    assert.throws(() => register(authenticator), TypeError);
  });

  test("rejects legacy stateless credential IDs without an RP binding", () => {
    // Generated by the pre-BE/BS emulator; its encrypted payload contains only the private key.
    const id =
      "14rCnO9iDM9yMXziv2wfZ0K5MDdb1E0QDG3v3w_M9YcQbkiC43ic4ZurLCSXe0C1UnL9jFpLq5dMBoESGaAGvgioPglMQEezLzE9jrnWrpvXuV5C5lADBQgOTrZcwlP9RE1jeQ7bJGod2ip_BZXLIAjAC1j63W1YeeHyjWszCLpe6mMz0QPL4gGuYsxCsV4pAIvDA6y5V2cxRCZs2JUb-agxha_-DIpo";
    const emulator = new WebAuthnEmulator(
      new AuthenticatorEmulator({ stateless: true, backupEligibility: true, backupState: true }),
    );
    assert.throws(() => emulator.getJSON(origin, { rpId, challenge, allowCredentials: [{ type: "public-key", id }] }), {
      name: "NotAllowedError",
    });
  });
});

describe("WebAuthnEmulator Registration Passkeys Test", () => {
  const user = { username: "test", id: "test" };
  test("preserves the bytes of a user handle supplied as an ArrayBuffer view", async () => {
    const server = new WebAuthnTestServer();
    const options = parseCreationOptionsFromJSON(await server.getRegistrationOptions(user));
    const bytes = Uint8Array.of(0, 0, 1, 2, 3, 4, 0, 0);
    for (const id of [new DataView(bytes.buffer, 2, 4), new Uint16Array(bytes.buffer, 2, 2)]) {
      const emulator = new WebAuthnEmulator();
      const created = emulator.create(server.origin, { publicKey: { ...options, user: { ...options.user, id } } });
      const assertion = emulator.get(server.origin, {
        publicKey: { challenge: options.challenge, allowCredentials: [{ type: "public-key", id: created.rawId }] },
      });
      assert.deepEqual(assertion.response.userHandle, bytes.slice(2, 6).buffer);
    }
  });

  test("Create Passkeys test _ OK", async () => {
    const emulator = new WebAuthnEmulator();
    const testServer = new WebAuthnTestServer();

    const options = await testServer.getRegistrationOptions(user);
    const credential1 = emulator.createJSON(TEST_RP_ORIGIN, options);
    await testServer.getRegistrationVerification(user, credential1);

    const credential2 = emulator.createJSON(TEST_RP_ORIGIN, options);
    await testServer.getRegistrationVerification(user, credential2);

    // Last Credentials only
    const credentialRecords = emulator.authenticator.params.credentialsRepository?.loadCredentials() ?? [];
    assert.equal(credentialRecords.length, 1);
    assert.equal(EncodeUtils.encodeBase64Url(credentialRecords[0].publicKeyCredentialSource.id), credential2.id);
  });

  test("Create Passkeys with an illegal origin _ failed to response", async () => {
    const illegalOrigin = `${TEST_RP_ORIGIN}_illegal`;
    const emulator = new WebAuthnEmulator();
    const testServer = new WebAuthnTestServer();

    const options = await testServer.getRegistrationOptions(user);
    const call = () => emulator.createJSON(illegalOrigin, options);
    assert.throws(call, DOMException as unknown as ErrorConstructor);
    try {
      call();
      throw new Error("Expected DOMException");
    } catch (e: unknown) {
      assert.ok(e instanceof DOMException);
      assert.equal((e as DOMException).name, "SecurityError");
    }
  });

  test("Create Passkeys with no public key credential parameters _ failed to response", async () => {
    const emulator = new WebAuthnEmulator();
    const call = () => emulator.create(TEST_RP_ORIGIN, {});
    assert.throws(call, TypeError);
  });

  test("Found in the exclude List _ CTAP Error", async () => {
    const emulator = new WebAuthnEmulator();
    const testServer = new WebAuthnTestServer();
    const options = await testServer.getRegistrationOptions(user);
    const credential = emulator.createJSON(TEST_RP_ORIGIN, options);
    await testServer.getRegistrationVerification(user, credential);
    const options2 = await testServer.getRegistrationOptions(user);
    const call = () => emulator.createJSON(TEST_RP_ORIGIN, options2);
    assert.throws(call, DOMException as unknown as ErrorConstructor);
    try {
      call();
      throw new Error("Expected DOMException");
    } catch (e: unknown) {
      assert.ok(e instanceof DOMException);
      assert.equal((e as DOMException).name, "NotAllowedError");
    }
  });

  test("honors RP algorithm order and uses ES256 and RS256 for an empty list", async () => {
    const server = new WebAuthnTestServer();
    const options = await server.getRegistrationOptions(user);
    const create = (algs: number[], authenticator = new AuthenticatorEmulator()) =>
      new WebAuthnEmulator(authenticator).createJSON(server.origin, {
        ...options,
        pubKeyCredParams: algs.map((alg) => ({ type: "public-key", alg })),
      }).response.publicKeyAlgorithm;
    assert.equal(create([99, -8, -7]), -8);
    assert.equal(create([]), -7);
    assert.equal(create([], new AuthenticatorEmulator({ algorithmIdentifiers: ["RS256"] })), -257);
    assert.throws(() => create([], new AuthenticatorEmulator({ algorithmIdentifiers: ["EdDSA"] })), {
      name: "NotSupportedError",
    });
  });

  test("Invalid algorithm _ CTAP Error", async () => {
    const emulator = new WebAuthnEmulator();
    const testServer = new WebAuthnTestServer();
    const options = await testServer.getRegistrationOptions(user);
    const illegalOptions = { ...options, pubKeyCredParams: [{ type: "public-key", alg: 99 } as const] };
    const call = () => emulator.createJSON(TEST_RP_ORIGIN, illegalOptions);
    assert.throws(call, DOMException as unknown as ErrorConstructor);
    try {
      call();
      throw new Error("Expected DOMException");
    } catch (e: unknown) {
      assert.ok(e instanceof DOMException);
      assert.equal((e as DOMException).name, "NotSupportedError");
    }
  });

  test("User registration operation failed _ CTAP Error", async () => {
    const authenticator = new AuthenticatorEmulator({
      userMakeCredentialInteraction: () => undefined,
    });
    const emulator = new WebAuthnEmulator(authenticator);
    const testServer = new WebAuthnTestServer();
    const options = await testServer.getRegistrationOptions(user);
    const call = () => emulator.createJSON(TEST_RP_ORIGIN, options);
    assert.throws(call, DOMException as unknown as ErrorConstructor);
    try {
      call();
      throw new Error("Expected DOMException");
    } catch (e: unknown) {
      assert.ok(e instanceof DOMException);
      assert.equal((e as DOMException).name, "NotAllowedError");
    }
  });

  test("Create Passkeys without RP ID _ OK", async () => {
    const emulator = new WebAuthnEmulator();
    const testServer = new WebAuthnTestServer();

    const options = await testServer.getRegistrationOptions(user);
    const customOptions: PublicKeyCredentialCreationOptionsJSON = {
      ...options,
      rp: { name: "test" },
    };
    const credential1 = emulator.createJSON(TEST_RP_ORIGIN, customOptions);
    await testServer.getRegistrationVerification(user, credential1);
  });
});

describe("WebAuthnEmulator Authentication Passkeys Test", () => {
  const user = { username: "test", id: "test" };
  const createCredential = async (
    authenticator?: AuthenticatorEmulator,
  ): Promise<[WebAuthnEmulator, WebAuthnTestServer]> => {
    const testServer1 = new WebAuthnTestServer();
    const testServer2 = new WebAuthnTestServer("https://test-rp2.com", "test-rp2.com");
    const emulator = new WebAuthnEmulator(authenticator);

    const options1 = await testServer1.getRegistrationOptions(user);
    const credential1 = emulator.createJSON(testServer1.origin, options1);
    await testServer1.getRegistrationVerification(user, credential1);

    const options2 = await testServer2.getRegistrationOptions(user);
    const customOptions2: PublicKeyCredentialCreationOptionsJSON = {
      ...options2,
      authenticatorSelection: { residentKey: "discouraged" },
    };
    const credential2 = emulator.createJSON(testServer2.origin, customOptions2);
    await testServer2.getRegistrationVerification(user, credential2);

    return [emulator, testServer1];
  };

  test("registration and authentication report the configured UP and UV flags", async () => {
    const server = new WebAuthnTestServer();
    const registration = await server.getRegistrationOptions(user);
    for (const userPresent of [true, false]) {
      for (const userVerified of [true, false]) {
        const emulator = new WebAuthnEmulator(
          new AuthenticatorEmulator({ verifications: { userPresent, userVerified } }),
        );
        const created = emulator.createJSON(server.origin, registration);
        const assertion = emulator.getJSON(server.origin, {
          challenge: registration.challenge,
          allowCredentials: [{ type: "public-key", id: created.id }],
        });
        for (const response of [created, assertion]) {
          const { flags } = unpackAuthenticatorData(EncodeUtils.decodeBase64Url(response.response.authenticatorData));
          assert.equal(flags.userPresent, userPresent);
          assert.equal(flags.userVerified, userVerified);
        }
      }
    }
  });

  for (const supportsUV of [false, true]) {
    test(`required UV fails before changing credentials or counters (UV capability=${supportsUV})`, async () => {
      const repository = new PasskeysCredentialsMemoryRepository();
      const emulator = new WebAuthnEmulator(
        new AuthenticatorEmulator({
          credentialsRepository: repository,
          verifications: { userPresent: true, userVerified: supportsUV },
          userMakeCredentialInteraction: () => ({ options: { up: true, uv: false } }),
          userGetAssertionInteraction: () => ({ options: { up: true, uv: false } }),
        }),
      );
      const server = new WebAuthnTestServer();
      const registration = await server.getRegistrationOptions(user);
      const created = emulator.createJSON(server.origin, {
        ...registration,
        authenticatorSelection: { userVerification: "discouraged" },
      });
      const request = {
        challenge: registration.challenge,
        allowCredentials: [{ id: created.id, type: "public-key" as const }],
      };
      assert.throws(
        () =>
          emulator.createJSON(server.origin, {
            ...registration,
            authenticatorSelection: { userVerification: "required" },
          }),
        { name: supportsUV ? "NotAllowedError" : "ConstraintError" },
      );
      assert.throws(() => emulator.getJSON(server.origin, { ...request, userVerification: "required" }), {
        name: "NotAllowedError",
      });
      const stored = repository.loadCredentials();
      assert.equal(stored.length, 1);
      assert.equal(EncodeUtils.encodeBase64Url(stored[0].publicKeyCredentialSource.id), created.id);
      assert.equal(stored[0].authenticatorData.signCount, 0);
    });
  }

  test("checks the UV flag in successful responses from a custom authenticator", async () => {
    class UnverifiedAuthenticator extends AuthenticatorEmulator {
      override authenticatorMakeCredential(request: AuthenticatorMakeCredentialRequest) {
        const response = super.authenticatorMakeCredential(request);
        response.authData[32] &= ~0x04;
        return response;
      }

      override authenticatorGetAssertion(request: AuthenticatorGetAssertionRequest) {
        const response = super.authenticatorGetAssertion(request);
        response.authData[32] &= ~0x04;
        return response;
      }
    }
    const emulator = new WebAuthnEmulator(new UnverifiedAuthenticator({ hmacSecret: "hmac-secret-mc" }));
    const server = new WebAuthnTestServer();
    const registration = await server.getRegistrationOptions(user);
    const created = emulator.createJSON(server.origin, { ...registration, extensions: { prf: {} } });
    const extensions = { prf: { eval: { first: "AQ" } } };
    assert.throws(
      () =>
        emulator.getJSON(server.origin, {
          challenge: registration.challenge,
          userVerification: "discouraged",
          allowCredentials: [{ type: "public-key", id: created.id }],
          extensions,
        }),
      { name: "NotAllowedError" },
    );
    assert.throws(
      () =>
        emulator.getJSON(server.origin, {
          challenge: registration.challenge,
          userVerification: "required",
          allowCredentials: [{ type: "public-key", id: created.id }],
        }),
      { name: "NotAllowedError", message: "Authenticator did not verify the user" },
    );
    assert.throws(
      () =>
        emulator.createJSON(server.origin, {
          ...registration,
          authenticatorSelection: { userVerification: "required" },
        }),
      { name: "NotAllowedError", message: "Authenticator did not verify the user" },
    );
  });

  test("Create and Authenticate Passkeys test _ OK", async () => {
    const [emulator, testServer] = await createCredential();
    const options = await testServer.getAuthenticationOptions();
    const credential = emulator.getJSON(TEST_RP_ORIGIN, options);
    await testServer.getAuthenticationVerification(credential);
  });

  test("EdDSA Algorithm Passkeys test _ OK", async () => {
    const authenticator = new AuthenticatorEmulator({ algorithmIdentifiers: ["EdDSA"] });
    const [emulator, testServer] = await createCredential(authenticator);
    const options = await testServer.getAuthenticationOptions();
    const credential = emulator.getJSON(TEST_RP_ORIGIN, options);
    await testServer.getAuthenticationVerification(credential);
  });

  test("RS256 Algorithm Passkeys test _ OK", async () => {
    const authenticator = new AuthenticatorEmulator({ algorithmIdentifiers: ["RS256"] });
    const [emulator, testServer] = await createCredential(authenticator);
    const options = await testServer.getAuthenticationOptions();
    const credential = emulator.getJSON(TEST_RP_ORIGIN, options);
    await testServer.getAuthenticationVerification(credential);
  });

  test("SignCounter Increment test _ OK", async () => {
    const authenticator = new AuthenticatorEmulator({ signCounterIncrement: 13 });
    const [emulator, testServer] = await createCredential(authenticator);
    const options1 = await testServer.getAuthenticationOptions();
    const credential1 = emulator.getJSON(TEST_RP_ORIGIN, options1);

    const authData = unpackAuthenticatorData(EncodeUtils.decodeBase64Url(credential1.response.authenticatorData));
    assert.equal(authData.signCount, 13);

    const options2 = await testServer.getAuthenticationOptions();
    const credential2 = emulator.getJSON(TEST_RP_ORIGIN, options2);
    const authData2 = unpackAuthenticatorData(EncodeUtils.decodeBase64Url(credential2.response.authenticatorData));
    assert.equal(authData2.signCount, 26);
  });

  test("Authenticate Passkeys with an illegal origin _ failed to response", async () => {
    const [emulator, testServer] = await createCredential();
    const illegalOrigin = `${TEST_RP_ORIGIN}_illegal`;
    const options = await testServer.getAuthenticationOptions();
    const call = () => emulator.getJSON(illegalOrigin, options);
    assert.throws(call, DOMException as unknown as ErrorConstructor);
    try {
      call();
      throw new Error("Expected DOMException");
    } catch (e: unknown) {
      assert.ok(e instanceof DOMException);
      assert.equal((e as DOMException).name, "SecurityError");
    }
  });

  test("Request Passkeys with no public key credential parameters _ failed to response", async () => {
    const emulator = new WebAuthnEmulator();
    const call = () => emulator.get(TEST_RP_ORIGIN, {} as CredentialRequestOptions);
    assert.throws(call, TypeError);
  });

  test("Not found in allow list _ CTAP Error", async () => {
    const [emulator, testServer] = await createCredential();
    const options = await testServer.getAuthenticationOptions();
    const call = () =>
      emulator.getJSON(TEST_RP_ORIGIN, {
        ...options,
        allowCredentials: [{ id: "AAAAAA", type: "public-key" }],
      });
    assert.throws(call, DOMException as unknown as ErrorConstructor);
    try {
      call();
      throw new Error("Expected DOMException");
    } catch (e: unknown) {
      assert.ok(e instanceof DOMException);
      assert.equal((e as DOMException).name, "NotAllowedError");
    }
  });

  test("User authentication operation failed _ CTAP Error", async () => {
    const authenticator = new AuthenticatorEmulator({
      userGetAssertionInteraction: () => undefined,
    });
    const [emulator, testServer] = await createCredential(authenticator);
    const options = await testServer.getAuthenticationOptions();
    const call = () => emulator.getJSON(TEST_RP_ORIGIN, options);
    assert.throws(call, DOMException as unknown as ErrorConstructor);
    try {
      call();
      throw new Error("Expected DOMException");
    } catch (e: unknown) {
      assert.ok(e instanceof DOMException);
      assert.equal((e as DOMException).name, "NotAllowedError");
    }
  });

  test("Only one credential is allowed and RP ID is undefined _ credential is undefined and OK", async () => {
    const [emulator, testServer] = await createCredential();
    const options = await testServer.getAuthenticationOptions();
    const credential = (emulator.authenticator.params.credentialsRepository?.loadCredentials() ?? [])[0];
    emulator.getJSON(TEST_RP_ORIGIN, {
      ...options,
      rpId: undefined,

      allowCredentials: [toPublicKeyCredentialDescriptorJSON(credential.publicKeyCredentialDescriptor)],
    } as PublicKeyCredentialRequestOptionsJSON);
  });

  test("stateless registration rejects required resident keys and falls back for preferred keys", async () => {
    const emulator = new WebAuthnEmulator(new AuthenticatorEmulator({ stateless: true }));
    const server = new WebAuthnTestServer();
    const options = await server.getRegistrationOptions(user);
    const register = (authenticatorSelection: AuthenticatorSelectionCriteria) =>
      emulator.createJSON(server.origin, { ...options, authenticatorSelection });
    assert.equal(emulator.getAuthenticatorInfo().options.rk, false);
    assert.throws(() => register({ residentKey: "required" }), { name: "ConstraintError" });
    assert.throws(() => register({ requireResidentKey: true }), { name: "ConstraintError" });
    const created = register({ residentKey: "preferred", requireResidentKey: true });
    assert.deepEqual(created.clientExtensionResults.credProps, { rk: false });
    await server.getRegistrationVerification(user, created);
    const assertion = emulator.getJSON(server.origin, await server.getAuthenticationOptions());
    await server.getAuthenticationVerification(assertion);
  });

  for (const alg of [-257, -258, -259, -36]) {
    test(`stateless ${alg} fits in a credential ID and verifies across authenticator instances`, async () => {
      const config = {
        stateless: true,
        hmacSecret: "hmac-secret-mc" as const,
        backupEligibility: true,
        backupState: true,
      };
      const server = new WebAuthnTestServer();
      const options = await server.getRegistrationOptions(user);
      const extensions = { prf: { eval: { first: "AQID" } } };
      const registration = new WebAuthnEmulator(new AuthenticatorEmulator(config)).createJSON(server.origin, {
        ...options,
        pubKeyCredParams: [{ type: "public-key", alg }],
        extensions,
      });
      assert.ok(Buffer.from(registration.id, "base64url").length <= 1023);
      assert.equal(registration.response.publicKeyAlgorithm, alg);
      await server.getRegistrationVerification(user, registration);
      const reader = new WebAuthnEmulator(new AuthenticatorEmulator(config));
      const assertion = reader.getJSON(server.origin, { ...(await server.getAuthenticationOptions()), extensions });
      await server.getAuthenticationVerification(assertion);
      assert.ok(registration.clientExtensionResults.prf?.results);
      assert.deepEqual(assertion.clientExtensionResults.prf?.results, registration.clientExtensionResults.prf.results);
    });
  }

  test("uses the stored COSE algorithm despite unrelated repository metadata", async () => {
    class RepositoryWithMetadata extends PasskeysCredentialsMemoryRepository {
      override loadCredentials() {
        return super.loadCredentials().map((credential) => ({ ...credential, algorithm: undefined }));
      }
    }
    const emulator = new WebAuthnEmulator(
      new AuthenticatorEmulator({ credentialsRepository: new RepositoryWithMetadata() }),
    );
    const server = new WebAuthnTestServer();
    const options = await server.getRegistrationOptions(user);
    options.pubKeyCredParams = [{ type: "public-key", alg: -259 }];
    const registration = emulator.createJSON(server.origin, options);
    await server.getRegistrationVerification(user, registration);
    const assertion = emulator.getJSON(server.origin, await server.getAuthenticationOptions());
    await server.getAuthenticationVerification(assertion);
  });

  test("authenticates a stored RS256 credential without algorithm metadata", async () => {
    const repository = new PasskeysCredentialsMemoryRepository();
    const emulator = new WebAuthnEmulator(new AuthenticatorEmulator({ credentialsRepository: repository }));
    const server = new WebAuthnTestServer();
    const options = await server.getRegistrationOptions(user);
    options.pubKeyCredParams = [{ type: "public-key", alg: -257 }];
    const registration = emulator.createJSON(server.origin, options);
    await server.getRegistrationVerification(user, registration);
    const [credential] = repository.loadCredentials();
    assert.equal(credential.authenticatorData.attestedCredentialData?.credentialPublicKey.alg, -257);
    assert.ok(!Object.hasOwn(JSON.parse(serializeCredential(credential)).publicKeyCredentialSource, "algorithm"));
    const assertion = emulator.getJSON(server.origin, await server.getAuthenticationOptions());
    await server.getAuthenticationVerification(assertion);
  });

  test("Stateless Authenticator Test _ OK", async () => {
    const authenticator = new AuthenticatorEmulator({ stateless: true });
    const [emulator, testServer] = await createCredential(authenticator);
    const options = await testServer.getAuthenticationOptions();
    const credential = emulator.getJSON(TEST_RP_ORIGIN, options);
    await testServer.getAuthenticationVerification(credential);

    const credentialRecords = emulator.authenticator.params.credentialsRepository?.loadCredentials() ?? [];
    const authData = unpackAuthenticatorData(EncodeUtils.decodeBase64Url(credential.response.authenticatorData));
    assert.equal(credentialRecords.length, 0);
    assert.equal(authData.signCount, 0);
  });

  test("stateless authentication selects only credentials registered for the requested RP", async () => {
    const emulator = new WebAuthnEmulator(new AuthenticatorEmulator({ stateless: true }));
    const server = new WebAuthnTestServer();
    const otherServer = new WebAuthnTestServer("https://other.example", "other.example");
    const registered = emulator.createJSON(server.origin, await server.getRegistrationOptions(user));
    await server.getRegistrationVerification(user, registered);
    const other = emulator.createJSON(otherServer.origin, await otherServer.getRegistrationOptions(user));
    const foreign = { type: "public-key", id: other.id } as const;
    const options = await server.getAuthenticationOptions();
    assert.throws(() => emulator.getJSON(server.origin, { ...options, allowCredentials: [foreign] }), {
      name: "NotAllowedError",
    });

    const response = emulator.getJSON(server.origin, {
      ...options,
      allowCredentials: [{ type: "public-key", id: registered.id }, foreign],
    });
    assert.equal(response.id, registered.id);
    await server.getAuthenticationVerification(response);
  });
});

describe("WebAuthnEmulator getAuthenticatorInfo Test", () => {
  test("Get Authenticator Information _ OK", () => {
    const emulator = new WebAuthnEmulator();
    const info = emulator.getAuthenticatorInfo();
    assert.deepEqual(info, {
      version: "FIDO_2_0",
      aaguid: "TklELUFVVEgtMzE0MTU5Mg",
      options: { rk: true, uv: true },
    });
  });
});

describe("WebAuthnEmulator signalUnknownCredential Test", () => {
  test("Signal Unknown Credential _ OK", async () => {
    class IdOnlyDeleteAuthenticator extends AuthenticatorEmulator {
      override authenticatorCredentialManagement(request: AuthenticatorCredentialManagementRequest) {
        if (request.subCommand === CREDENTIAL_MANAGEMENT_SUBCOMMAND.deleteCredential) {
          return super.authenticatorCredentialManagement({
            ...request,
            subCommandParams: { credentialId: request.subCommandParams?.credentialId },
          });
        }
        return super.authenticatorCredentialManagement(request);
      }
    }
    const user = { username: "test-signal", id: "test-signal" };
    const repository = new PasskeysCredentialsMemoryRepository();
    const authenticator = new IdOnlyDeleteAuthenticator({
      credentialsRepository: repository,
    });
    const emulator = new WebAuthnEmulator(authenticator);
    const testServer = new WebAuthnTestServer();

    // Create a credential
    const options = await testServer.getRegistrationOptions(user);
    const credential = emulator.createJSON(TEST_RP_ORIGIN, options);
    await testServer.getRegistrationVerification(user, credential);

    // Verify the credential exists
    const credentialsBefore = repository.loadCredentials();
    assert.equal(credentialsBefore.length, 1);

    emulator.signalUnknownCredential({ rpId: "other.example", credentialId: credential.id });
    assert.deepEqual(repository.loadCredentials(), credentialsBefore);

    // Signal unknown credential
    const signal = { rpId: TEST_RP_ORIGIN.replace("https://", ""), credentialId: credential.id };
    emulator.signalUnknownCredential(signal);
    emulator.signalUnknownCredential(signal);

    // Verify the credential was deleted
    const credentialsAfter = repository.loadCredentials();
    assert.equal(credentialsAfter.length, 0);
  });
});

describe("WebAuthnEmulator signalAllAcceptedCredentials Test", () => {
  test("rejects the entire notification on an invalid user or credential ID", async () => {
    const repository = new PasskeysCredentialsMemoryRepository();
    const emulator = new WebAuthnEmulator(new AuthenticatorEmulator({ credentialsRepository: repository }));
    const server = new WebAuthnTestServer();
    const registration = await server.getRegistrationOptions({ username: "signal", id: "signal" });
    emulator.createJSON(server.origin, registration);
    const before = repository.loadCredentials();
    assert.equal(before.length, 1);
    const userId = EncodeUtils.encodeBase64Url(before[0].user.id);
    for (const invalid of ["bad!", "AQ==", "A", "A+", "AQ\n", "AR"]) {
      for (const signal of [
        { userId, allAcceptedCredentialIds: ["Ag", invalid] },
        { userId: invalid, allAcceptedCredentialIds: [] },
      ]) {
        assert.throws(() => emulator.signalAllAcceptedCredentials({ rpId: server.rpID, ...signal }), TypeError);
        assert.deepEqual(repository.loadCredentials(), before);
      }
    }
  });

  test("Signal All Accepted Credentials _ OK", async () => {
    // Create users
    const user = { username: "user1", id: "user1-id" };

    // Create a new emulator with a clean repository
    const repository = new PasskeysCredentialsMemoryRepository();
    const authenticator = new AuthenticatorEmulator({
      credentialsRepository: repository,
    });
    const emulator = new WebAuthnEmulator(authenticator);
    const testServer = new WebAuthnTestServer();
    const options = await testServer.getRegistrationOptions(user);

    // Create credential1 for user
    const credential1 = emulator.createJSON(TEST_RP_ORIGIN, options);
    const backupCredential1 = repository.loadCredentials()[0];

    // Create credential2 for user (credential1 is overwritten)
    const credential2 = emulator.createJSON(TEST_RP_ORIGIN, options);

    // restore credential1
    repository.saveCredential(backupCredential1);

    // Verify all credentials exist
    const credentialsBefore = repository.loadCredentials();
    assert.equal(credentialsBefore.length, 2);

    // Get the user1 credentials
    const user1Credentials = credentialsBefore.filter((cred) => cred.user.name === user.username);

    // Get the actual user ID from the credential
    const actualUserId = EncodeUtils.encodeBase64Url(user1Credentials[0].user.id);

    // Get the IDs of all credentials
    const allCredentialIds = credentialsBefore.map((cred) =>
      EncodeUtils.encodeBase64Url(cred.publicKeyCredentialSource.id),
    );

    // Signal that only the first credential is accepted for user1
    emulator.signalAllAcceptedCredentials({
      rpId: TEST_RP_ORIGIN.replace("https://", ""),
      userId: actualUserId,
      allAcceptedCredentialIds: [credential1.id],
    });

    // Verify that one credential was deleted
    const credentialsAfter = repository.loadCredentials();
    assert.equal(credentialsAfter.length, 1);

    // Check that credential1 and credential3 still exist
    const remainingIds = credentialsAfter.map((cred) => EncodeUtils.encodeBase64Url(cred.publicKeyCredentialSource.id));
    assert.ok(remainingIds.includes(credential1.id));
    assert.ok(!remainingIds.includes(credential2.id));

    // Verify one credential was deleted
    assert.equal(remainingIds.length, 1);
    assert.equal(allCredentialIds.length, 2);
    const deletedIds = allCredentialIds.filter((id) => !remainingIds.includes(id));
    assert.equal(deletedIds.length, 1);
  });

  test("Signal All Accepted Credentials with empty list _ Delete all user credentials", async () => {
    // Create user
    const user = { username: "user-test", id: "user-test-id" };

    // Create a new emulator with a clean repository
    const repository = new PasskeysCredentialsMemoryRepository();
    const authenticator = new AuthenticatorEmulator({
      credentialsRepository: repository,
    });
    const emulator = new WebAuthnEmulator(authenticator);
    const testServer = new WebAuthnTestServer();

    // Create a credential for the user
    const options = await testServer.getRegistrationOptions(user);
    const credential1 = emulator.createJSON(TEST_RP_ORIGIN, options);
    await testServer.getRegistrationVerification(user, credential1);

    // Verify credentials exist
    const credentialsBefore = repository.loadCredentials();
    assert.equal(credentialsBefore.length, 1);

    // Get the actual user ID from the credential
    const actualUserId = EncodeUtils.encodeBase64Url(credentialsBefore[0].user.id);

    // Signal empty accepted credentials list
    emulator.signalAllAcceptedCredentials({
      rpId: TEST_RP_ORIGIN.replace("https://", ""),
      userId: actualUserId,
      allAcceptedCredentialIds: [],
    });

    // Verify all user credentials were deleted
    const userCredentialsAfter = repository
      .loadCredentials()
      .filter((cred) => EncodeUtils.encodeBase64Url(cred.user.id) === actualUserId);

    assert.equal(userCredentialsAfter.length, 0);
  });
});

describe("WebAuthnEmulator relatedOrigins Test", () => {
  test("Get with relatedOrigins _ OK with origin not matching rpId", async () => {
    const user = { username: "test-related", id: "test-related" };
    const emulator = new WebAuthnEmulator();

    // Origin is different from the RP ID
    const testServer = new WebAuthnTestServer("https://test-rp.com", "test-rp2.com");

    const relatedOrigins = ["https://test-rp-a.com", "https://test-rp-b.com", "https://test-rp.com"];

    // Register a credential
    const regOptions = await testServer.getRegistrationOptions(user);
    const credential = emulator.createJSON(testServer.origin, regOptions, relatedOrigins);
    await testServer.getRegistrationVerification(user, credential);

    // Create authentication options
    const authOptions = await testServer.getAuthenticationOptions();

    // Standard RP ID validation only
    const invalidCall = () => emulator.getJSON(testServer.origin, authOptions);
    assert.throws(invalidCall, DOMException as unknown as ErrorConstructor);
    try {
      invalidCall();
      throw new Error("Expected DOMException");
    } catch (e: unknown) {
      assert.ok(e instanceof DOMException);
      assert.equal((e as DOMException).name, "SecurityError");
    }

    // Related origins validation
    const authResponse = emulator.getJSON(testServer.origin, authOptions, relatedOrigins);
    assert.notEqual(authResponse, undefined);
    assert.equal(authResponse.id, credential.id);
  });
});

describe("WebAuthnEmulator signalCurrentUserDetails Test", () => {
  test("Signal Current User Details _ OK", async () => {
    // Create user
    const user = { username: "user-details", id: "user-details-id" };

    // Create a new emulator with a clean repository
    const repository = new PasskeysCredentialsMemoryRepository();
    const authenticator = new AuthenticatorEmulator({
      credentialsRepository: repository,
    });
    const emulator = new WebAuthnEmulator(authenticator);
    const testServer = new WebAuthnTestServer();

    // Create a credential
    const options = await testServer.getRegistrationOptions(user);
    const credential = emulator.createJSON(TEST_RP_ORIGIN, options);
    await testServer.getRegistrationVerification(user, credential);

    // Verify the credential exists with original user details
    const credentialsBefore = repository.loadCredentials();
    assert.equal(credentialsBefore.length, 1);
    assert.equal(credentialsBefore[0].user.name, user.username);
    // Note: We don't check displayName as it's not consistently set by the test server

    // Get the actual user ID from the credential
    const actualUserId = EncodeUtils.encodeBase64Url(credentialsBefore[0].user.id);

    // Update user details using the actual user ID from the credential
    const updatedName = "Updated User Name";
    const updatedDisplayName = "Updated Display Name";

    emulator.signalCurrentUserDetails({
      rpId: TEST_RP_ORIGIN.replace("https://", ""),
      userId: actualUserId,
      name: updatedName,
      displayName: updatedDisplayName,
    });

    // Verify the user details were updated
    const credentialsAfter = repository.loadCredentials();
    assert.equal(credentialsAfter.length, 1);
    assert.equal(credentialsAfter[0].user.name, updatedName);
    assert.equal(credentialsAfter[0].user.displayName, updatedDisplayName);

    // Verify the credential ID and user ID remain unchanged
    assert.equal(EncodeUtils.encodeBase64Url(credentialsAfter[0].publicKeyCredentialSource.id), credential.id);
    assert.equal(EncodeUtils.encodeBase64Url(credentialsAfter[0].user.id), actualUserId);
  });

  test("Signal Current User Details with non-existent user _ Error", async () => {
    // Create a new emulator with a clean repository
    const repository = new PasskeysCredentialsMemoryRepository();
    const authenticator = new AuthenticatorEmulator({
      credentialsRepository: repository,
    });
    const emulator = new WebAuthnEmulator(authenticator);

    // Try to update non-existent user
    const nonExistentUserId = "non-existent-user-id";

    assert.throws(() => {
      emulator.signalCurrentUserDetails({
        rpId: TEST_RP_ORIGIN.replace("https://", ""),
        userId: EncodeUtils.encodeBase64Url(EncodeUtils.strToUint8Array(nonExistentUserId)),
        name: "New Name",
        displayName: "New Display Name",
      });
    }); // Should throw CTAP2_ERR_NO_CREDENTIALS
  });
});

describe("WebAuthnEmulator getClientExtensionResults.rk coverage", () => {
  test("rk=true when discoverable credential (user present)", async () => {
    const emulator = new WebAuthnEmulator(new AuthenticatorEmulator());
    const testServer = new WebAuthnTestServer();

    const user = { username: "ext-user", id: "ext-user" };
    const regOptions = await testServer.getRegistrationOptions(user);
    const regResp = emulator.createJSON(TEST_RP_ORIGIN, regOptions);
    await testServer.getRegistrationVerification(user, regResp);

    const reqOptions = await testServer.getAuthenticationOptions();
    const parsed = parseRequestOptionsFromJSON(reqOptions);
    const cred = emulator.get(TEST_RP_ORIGIN, { publicKey: parsed });

    const ext = cred.getClientExtensionResults();
    assert.ok("credProps" in ext && ext.credProps);
    if ("credProps" in ext && ext.credProps) {
      assert.equal(ext.credProps.rk, true);
    }
  });

  test("rk=false with stateless + single allowCredential (no user)", async () => {
    const emulator = new WebAuthnEmulator(new AuthenticatorEmulator({ stateless: true }));
    const testServer = new WebAuthnTestServer();

    const user = { username: "ext-user2", id: "ext-user2" };
    const regOptions = await testServer.getRegistrationOptions(user);
    const regResp = emulator.createJSON(TEST_RP_ORIGIN, regOptions);
    await testServer.getRegistrationVerification(user, regResp);

    const reqOptions = await testServer.getAuthenticationOptions();
    const singleAllow: PublicKeyCredentialRequestOptionsJSON = {
      ...reqOptions,
      allowCredentials: [{ type: "public-key", id: regResp.id }],
    };

    const parsed = parseRequestOptionsFromJSON(singleAllow);
    const cred = emulator.get(TEST_RP_ORIGIN, { publicKey: parsed });
    const ext = cred.getClientExtensionResults();
    assert.ok("credProps" in ext && ext.credProps);
    if ("credProps" in ext && ext.credProps) {
      assert.equal(ext.credProps.rk, false);
    }
  });

  test("signalAllAcceptedCredentials skips credentials when userId mismatches", async () => {
    // repository-backed authenticator with isolated repository
    const emulator = new WebAuthnEmulator(
      new AuthenticatorEmulator({ credentialsRepository: new PasskeysCredentialsMemoryRepository() }),
    );
    const testServer = new WebAuthnTestServer();

    const user = { username: "ext-user3", id: "ext-user3" };
    const regOptions = await testServer.getRegistrationOptions(user);
    const regResp = emulator.createJSON(TEST_RP_ORIGIN, regOptions);
    const repository = emulator.authenticator.params.credentialsRepository as PasskeysCredentialsRepository;
    await testServer.getRegistrationVerification(user, regResp);

    // credentials exist
    const before = repository.loadCredentials();
    assert.equal(before.length, 1);
    const existingId = before.map((c) => EncodeUtils.encodeBase64Url(c.publicKeyCredentialSource.id))[0];
    const wrongUserId = EncodeUtils.encodeBase64Url(Buffer.from("different-user"));
    emulator.signalAllAcceptedCredentials({
      rpId: TEST_RP_ORIGIN.replace("https://", ""),
      userId: wrongUserId,
      allAcceptedCredentialIds: [], // even though empty, mismatch should skip deletion
    });

    const after = repository.loadCredentials();
    const remainingIds = after.map((c) => EncodeUtils.encodeBase64Url(c.publicKeyCredentialSource.id));
    assert.ok(remainingIds.includes(existingId)); // original credential remains
    assert.equal(after.length, 1); // unchanged
  });

  test("signalAllAcceptedCredentials handles undefined totalCredentials (defaults to 0)", async () => {
    class BeginNoTotalAuthenticator extends AuthenticatorEmulator {
      override command(request: CTAPAuthenticatorRequest): CTAPAuthenticatorResponse {
        if (request.command === CTAP_COMMAND.authenticatorCredentialManagement) {
          return packCredentialManagementResponse({});
        }
        return super.command(request);
      }
    }

    const emulator = new WebAuthnEmulator(new BeginNoTotalAuthenticator());
    assert.doesNotThrow(() =>
      emulator.signalAllAcceptedCredentials({
        rpId: TEST_RP_ORIGIN.replace("https://", ""),
        userId: "any-user",
        allAcceptedCredentialIds: [],
      }),
    );
  });
});

describe("WebAuthnEmulator DOMException mapping coverage", () => {
  test("signalCurrentUserDetails with invalid parameter → DataError", () => {
    const emulator = new WebAuthnEmulator(new AuthenticatorEmulator());
    const userId = EncodeUtils.encodeBase64Url(EncodeUtils.strToUint8Array("uid"));

    const call = () =>
      (emulator as unknown as { signalCurrentUserDetails: (o: unknown) => void }).signalCurrentUserDetails({
        // Force rpId to be undefined to trigger CTAP1_ERR_INVALID_PARAMETER inside authenticator
        rpId: undefined,
        userId,
        name: "n",
        displayName: "d",
      });

    assert.throws(call, DOMException as unknown as ErrorConstructor);
    try {
      call();
      throw new Error("Expected DOMException");
    } catch (e: unknown) {
      assert.ok(e instanceof DOMException);
      assert.equal((e as DOMException).name, "DataError");
    }
  });

  test("getAuthenticatorInfo with invalid CBOR → DataError", () => {
    class BadCborAuthenticator extends AuthenticatorEmulator {
      override command(): CTAPAuthenticatorResponse {
        return { status: CTAP_STATUS_CODE.CTAP2_OK, data: new Uint8Array([0xff]) } as CTAPAuthenticatorResponse;
      }
    }
    const emulator = new WebAuthnEmulator(new BadCborAuthenticator());

    const call = () => emulator.getAuthenticatorInfo();
    assert.throws(call, DOMException as unknown as ErrorConstructor);
    try {
      call();
      throw new Error("Expected DOMException");
    } catch (e: unknown) {
      assert.ok(e instanceof DOMException);
      assert.equal((e as DOMException).name, "DataError");
    }
  });

  test("getAuthenticatorInfo with invalid command → UnknownError", () => {
    class InvalidCommandAuthenticator extends AuthenticatorEmulator {
      override command(): CTAPAuthenticatorResponse {
        throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP1_ERR_INVALID_COMMAND);
      }
    }
    const emulator = new WebAuthnEmulator(new InvalidCommandAuthenticator());

    const call = () => emulator.getAuthenticatorInfo();
    assert.throws(call, DOMException as unknown as ErrorConstructor);
    try {
      call();
      throw new Error("Expected DOMException");
    } catch (e: unknown) {
      assert.ok(e instanceof DOMException);
      assert.equal((e as DOMException).name, "UnknownError");
    }
  });
});

describe("WebAuthnEmulator unknown credential notifications", () => {
  const signal = { rpId: "example.com", credentialId: "bWlzc2luZw" };
  for (const stateless of [false, true]) {
    test(`ignores absent credentials (stateless=${stateless})`, () => {
      const emulator = new WebAuthnEmulator(new AuthenticatorEmulator({ stateless }));
      assert.doesNotThrow(() => emulator.signalUnknownCredential(signal));
    });
  }

  test("ignores a NO_CREDENTIALS response and propagates unexpected errors", () => {
    class NoCredentialsAuthenticator extends AuthenticatorEmulator {
      status = CTAP_STATUS_CODE.CTAP2_ERR_NO_CREDENTIALS;
      override command(): CTAPAuthenticatorResponse {
        return { status: this.status };
      }
    }
    const authenticator = new NoCredentialsAuthenticator();
    const emulator = new WebAuthnEmulator(authenticator);
    assert.doesNotThrow(() => emulator.signalUnknownCredential(signal));
    authenticator.status = CTAP_STATUS_CODE.CTAP2_ERR_INVALID_CBOR;
    assert.throws(() => emulator.signalUnknownCredential(signal), { name: "DataError" });
  });
});

describe("WebAuthnEmulator invalid CBOR mapping on create/get", () => {
  test("create path invalid CBOR → DataError", () => {
    class BadCreateCborAuthenticator extends AuthenticatorEmulator {
      override command(request: CTAPAuthenticatorRequest): CTAPAuthenticatorResponse {
        if (request.command === CTAP_COMMAND.authenticatorMakeCredential) {
          return { status: CTAP_STATUS_CODE.CTAP2_OK, data: new Uint8Array([0xff]) } as CTAPAuthenticatorResponse;
        }
        return super.command(request);
      }
    }
    const emulator = new WebAuthnEmulator(new BadCreateCborAuthenticator());
    const user = { username: "bad-cbor", id: "bad-cbor" };
    const server = new WebAuthnTestServer();
    return server.getRegistrationOptions(user).then((opts) => {
      const call = () => emulator.createJSON(TEST_RP_ORIGIN, opts);
      assert.throws(call, DOMException as unknown as ErrorConstructor);
      try {
        call();
        throw new Error("Expected DOMException");
      } catch (e: unknown) {
        assert.ok(e instanceof DOMException);
        assert.equal((e as DOMException).name, "DataError");
      }
    });
  });

  test("get path invalid CBOR → DataError", () => {
    class BadGetCborAuthenticator extends AuthenticatorEmulator {
      override command(request: CTAPAuthenticatorRequest): CTAPAuthenticatorResponse {
        if (request.command === CTAP_COMMAND.authenticatorGetAssertion) {
          return { status: CTAP_STATUS_CODE.CTAP2_OK, data: new Uint8Array([0xff]) } as CTAPAuthenticatorResponse;
        }
        return super.command(request);
      }
    }

    const emulator = new WebAuthnEmulator(new BadGetCborAuthenticator());
    const server = new WebAuthnTestServer();
    const user = { username: "bad-cbor2", id: "bad-cbor2" };
    return server.getRegistrationOptions(user).then((reg) => {
      const regResp = emulator.createJSON(TEST_RP_ORIGIN, reg);
      return server.getRegistrationVerification(user, regResp).then(async () => {
        const req = await server.getAuthenticationOptions();
        const call = () => emulator.getJSON(TEST_RP_ORIGIN, req);
        assert.throws(call, DOMException as unknown as ErrorConstructor);
        try {
          call();
          throw new Error("Expected DOMException");
        } catch (e: unknown) {
          assert.ok(e instanceof DOMException);
          assert.equal((e as DOMException).name, "DataError");
        }
      });
    });
  });
});

describe("handleAuthenticatorCall other error path", () => {
  test("getAuthenticatorInfo rethrows non-CTAP errors as-is", () => {
    class ThrowingAuthenticator extends AuthenticatorEmulator {
      override command(): CTAPAuthenticatorResponse {
        throw new Error("Non-CTAP failure");
      }
    }
    const emulator = new WebAuthnEmulator(new ThrowingAuthenticator());

    try {
      emulator.getAuthenticatorInfo();
      throw new Error("Expected Error to be thrown");
    } catch (e: unknown) {
      // Should not be mapped to DOMException; should be the original error
      assert.ok(!(e instanceof DOMException));
      assert.ok(e instanceof Error);
      assert.equal((e as Error).message, "Non-CTAP failure");
    }
  });
});

describe("WebAuthnEmulator PRF extension", () => {
  const rpOrigin = "https://test-rp.org";
  const rpId = "test-rp.org";
  const user = { id: EncodeUtils.strToUint8Array("prf-user"), name: "user", displayName: "User" };
  const challenge = EncodeUtils.strToUint8Array("prf-challenge");
  const pubKeyCredParams = [{ type: "public-key" as const, alg: -7 }];
  const inputA = EncodeUtils.strToUint8Array("prf-input-a");
  const inputB = EncodeUtils.strToUint8Array("prf-input-b");

  function prfEmulator(
    hmacSecret: "none" | "hmac-secret" | "hmac-secret-mc",
    repository?: PasskeysCredentialsRepository,
  ): WebAuthnEmulator {
    const credentialsRepository = repository ?? new PasskeysCredentialsMemoryRepository();
    return new WebAuthnEmulator(new AuthenticatorEmulator({ hmacSecret, credentialsRepository }));
  }

  function createCredential(
    emulator: WebAuthnEmulator,
    extensions: AuthenticationExtensionsClientInputs,
    credUser: PublicKeyCredentialUserEntity = user,
  ): CreatePublicKeyCredential {
    return emulator.create(rpOrigin, {
      publicKey: { rp: { id: rpId, name: rpId }, user: credUser, challenge, pubKeyCredParams, extensions },
    });
  }

  function assertCredential(
    emulator: WebAuthnEmulator,
    credentialId: BufferSource,
    extensions: AuthenticationExtensionsClientInputs,
  ): RequestPublicKeyCredential {
    return emulator.get(rpOrigin, {
      publicKey: { rpId, challenge, allowCredentials: [{ type: "public-key", id: credentialId }], extensions },
    });
  }

  function prfResults(credential: PublicKeyCredential): AuthenticationExtensionsPRFValues {
    const results = credential.getClientExtensionResults().prf?.results;
    assert.ok(results);
    assert.ok(results.first instanceof ArrayBuffer);
    assert.equal(results.first.byteLength, 32);
    if (results.second) {
      assert.ok(results.second instanceof ArrayBuffer);
      assert.equal(results.second.byteLength, 32);
    }
    return results;
  }

  test("PRF evaluation requests UV on registration and assertion even when discouraged", () => {
    const emulator = new WebAuthnEmulator(
      new AuthenticatorEmulator({
        hmacSecret: "hmac-secret-mc",
        userMakeCredentialInteraction: (_user, options) => ({ options: { up: true, uv: options?.uv === true } }),
        userGetAssertionInteraction: (_user, options) => ({ options: { up: true, uv: options?.uv === true } }),
      }),
    );
    const values = { first: inputA };
    const created = emulator.create(rpOrigin, {
      publicKey: {
        rp: { id: rpId, name: rpId },
        user,
        challenge,
        pubKeyCredParams,
        authenticatorSelection: { userVerification: "discouraged" },
        extensions: { prf: { eval: values } },
      },
    });
    const asserted = emulator.get(rpOrigin, {
      publicKey: {
        rpId,
        challenge,
        allowCredentials: [{ type: "public-key", id: created.rawId }],
        userVerification: "discouraged",
        extensions: { prf: { evalByCredential: { [created.id]: values } } },
      },
    });
    assert.equal(
      unpackAuthenticatorData(new Uint8Array(created.response.getAuthenticatorData())).flags.userVerified,
      true,
    );
    assert.equal(unpackAuthenticatorData(new Uint8Array(asserted.response.authenticatorData)).flags.userVerified, true);
    assert.deepEqual(prfResults(created), prfResults(asserted));
  });

  test("unavailable UV prevents evaluation but still permits PRF enrollment and assertions without an applicable input", () => {
    const emulator = new WebAuthnEmulator(
      new AuthenticatorEmulator({
        hmacSecret: "hmac-secret-mc",
        verifications: { userPresent: true, userVerified: false },
      }),
    );
    const repository = emulator.authenticator.params.credentialsRepository;
    const evalInputs = { prf: { eval: { first: inputA } } };
    assert.throws(() => createCredential(emulator, evalInputs), { name: "ConstraintError" });
    assert.equal(repository?.loadCredentials().length, 0);
    const created = createCredential(emulator, { prf: {} });
    assert.equal(created.getClientExtensionResults().prf?.enabled, true);
    assert.throws(() => assertCredential(emulator, created.rawId, evalInputs), { name: "NotAllowedError" });
    assert.equal(repository?.loadCredentials()[0].authenticatorData.signCount, 0);
    const unknown = Uint8Array.of(1);
    const asserted = emulator.get(rpOrigin, {
      publicKey: {
        rpId,
        challenge,
        allowCredentials: [unknown, created.rawId].map((id) => ({ type: "public-key", id })),
        extensions: { prf: { evalByCredential: { AQ: { first: inputA } } } },
      },
    });
    assert.equal(asserted.id, created.id);
    assert.equal(asserted.getClientExtensionResults().prf?.results, undefined);
  });

  test("hmac-secret-mc emulator create and get results match", () => {
    const emulator = prfEmulator("hmac-secret-mc");
    const credential = createCredential(emulator, { prf: { eval: { first: inputA, second: inputB } } });
    assert.equal(credential.getClientExtensionResults().prf?.enabled, true);
    const createResults = prfResults(credential);
    assert.ok(createResults.second);

    const credentialId = credential.rawId;
    const assertion = assertCredential(emulator, credentialId, { prf: { eval: { first: inputA, second: inputB } } });
    assert.deepEqual(prfResults(assertion), createResults);
  });

  test("assertCredential produces the same output with and without hmac-secret-mc", () => {
    const repository = new PasskeysCredentialsMemoryRepository();
    const credential = createCredential(prfEmulator("hmac-secret-mc", repository), {
      prf: { eval: { first: inputA } },
    });
    const createResults = prfResults(credential);
    const credentialId = credential.rawId;

    const evalInputs = { prf: { eval: { first: inputA, second: inputB } } };
    const withMc = prfResults(assertCredential(prfEmulator("hmac-secret-mc", repository), credentialId, evalInputs));
    const withoutMc = prfResults(assertCredential(prfEmulator("hmac-secret", repository), credentialId, evalInputs));

    assert.ok(withMc.second);
    assert.deepEqual(withMc.first, createResults.first);
    assert.deepEqual(withMc, withoutMc);
  });

  test("hmac-secret only returns results during get", () => {
    const emulator = prfEmulator("hmac-secret");
    const credential = createCredential(emulator, { prf: {} });
    const createResults = credential.getClientExtensionResults();
    assert.equal(createResults.prf?.enabled, true);
    assert.equal(createResults.prf?.results, undefined);

    const credentialId = credential.rawId;
    const assertResults = prfResults(
      assertCredential(emulator, credentialId, { prf: { eval: { first: inputA, second: inputB } } }),
    );
    assert.ok(assertResults.second);
  });

  test("hmac-secret create with eval returns no key results", () => {
    const emulator = prfEmulator("hmac-secret");
    const credential = createCredential(emulator, { prf: { eval: { first: inputA } } });
    const createResults = credential.getClientExtensionResults();
    assert.equal(createResults.prf?.enabled, true);
    assert.equal(createResults.prf?.results, undefined);

    prfResults(assertCredential(emulator, credential.rawId, { prf: { eval: { first: inputA } } }));
  });

  test("two eval inputs produce two distinct outputs", () => {
    const emulator = prfEmulator("hmac-secret");
    const credentialId = createCredential(emulator, { prf: {} }).rawId;
    const assertResults = prfResults(
      assertCredential(emulator, credentialId, { prf: { eval: { first: inputA, second: inputB } } }),
    );
    assert.ok(assertResults.second);
    assert.notDeepEqual(assertResults.first, assertResults.second);
  });

  test("no PRF result with no hmac-secret extension", () => {
    const emulator = prfEmulator("none");
    const credential = createCredential(emulator, { prf: {} });
    assert.equal(credential.getClientExtensionResults().prf?.enabled, false);

    const credentialId = credential.rawId;
    const assertion = assertCredential(emulator, credentialId, { prf: { eval: { first: inputA } } });
    assert.equal(assertion.getClientExtensionResults().prf, undefined);
  });

  test("PRF resolves for a discoverable credential without an allow list", () => {
    const emulator = prfEmulator("hmac-secret-mc");
    const createResults = prfResults(createCredential(emulator, { prf: { eval: { first: inputA, second: inputB } } }));

    // no allowCredentials
    const assertion = emulator.get(rpOrigin, {
      publicKey: { rpId, challenge, extensions: { prf: { eval: { first: inputA, second: inputB } } } },
    });
    assert.deepEqual(prfResults(assertion), createResults);
  });

  test("evalByCredential returns each credential's result", () => {
    const emulator = prfEmulator("hmac-secret-mc");
    const userA = { id: EncodeUtils.strToUint8Array("prf-user-a"), name: "a", displayName: "A" };
    const userB = { id: EncodeUtils.strToUint8Array("prf-user-b"), name: "b", displayName: "B" };

    const credentialA = createCredential(emulator, { prf: { eval: { first: inputA } } }, userA);
    const credentialB = createCredential(emulator, { prf: { eval: { first: inputB } } }, userB);
    const resultsA = prfResults(credentialA);
    const resultsB = prfResults(credentialB);
    const idAB64 = EncodeUtils.encodeBase64Url(credentialA.rawId);
    const idBB64 = EncodeUtils.encodeBase64Url(credentialB.rawId);

    const assertedA = assertCredential(emulator, credentialA.rawId, {
      prf: { evalByCredential: { [idAB64]: { first: inputA } } },
    });
    const assertedB = assertCredential(emulator, credentialB.rawId, {
      prf: { evalByCredential: { [idBB64]: { first: inputB } } },
    });
    assert.deepEqual(prfResults(assertedA), resultsA);
    assert.deepEqual(prfResults(assertedB), resultsB);

    const both = emulator.get(rpOrigin, {
      publicKey: {
        rpId,
        challenge,
        allowCredentials: [credentialA, credentialB].map(({ rawId }) => ({ type: "public-key", id: rawId })),
        extensions: {
          prf: {
            evalByCredential: {
              [idAB64]: { first: inputA },
              [idBB64]: { first: inputB },
            },
          },
        },
      },
    });
    assert.deepEqual(prfResults(both), both.id === idAB64 ? resultsA : resultsB);
  });

  test("empty PRF inputs work for both selected and unknown credentials", () => {
    const emulator = prfEmulator("hmac-secret-mc");
    const empty = new Uint8Array(0);
    const created = createCredential(emulator, { prf: { eval: { first: empty, second: empty } } });
    const result = prfResults(created);
    assert.deepEqual(result.second, result.first);
    const fallback = { first: inputA };
    const expected = prfResults(assertCredential(emulator, created.rawId, { prf: { eval: fallback } }));
    assert.notDeepEqual(expected.first, result.first);
    const unknown = Uint8Array.of(42);
    const assertion = emulator.get(rpOrigin, {
      publicKey: {
        rpId,
        challenge,
        allowCredentials: [unknown, created.rawId].map((id) => ({ type: "public-key", id })),
        extensions: {
          prf: { evalByCredential: { [EncodeUtils.encodeBase64Url(unknown)]: { first: empty } }, eval: fallback },
        },
      },
    });
    assert.equal(assertion.id, created.id);
    assert.deepEqual(prfResults(assertion), expected);
    assert.deepEqual(
      prfResults(assertCredential(emulator, created.rawId, { prf: { eval: { first: empty } } })).first,
      result.first,
    );
  });

  test("multiple allowed credentials use the selected credential's inputs or the default", () => {
    const emulator = prfEmulator("hmac-secret-mc");
    const specific = { first: inputB, second: inputA };
    const fallback = { first: inputA };
    const created = createCredential(emulator, { prf: { eval: specific } });
    const unknown = { type: "public-key", id: Uint8Array.of(42) } as const;
    const allowCredentials = [unknown, { type: "public-key" as const, id: created.rawId }];
    const get = (prf: AuthenticationExtensionsPRFInputs) =>
      emulator.get(rpOrigin, {
        publicKey: { rpId, challenge, allowCredentials, extensions: { prf } },
      });
    const selected = get({ eval: fallback, evalByCredential: { [created.id]: specific } });
    assert.equal(selected.id, created.id);
    assert.deepEqual(prfResults(selected), prfResults(created));
    assert.deepEqual(prfResults(get({ evalByCredential: { [created.id]: specific } })), prfResults(created));

    const otherId = EncodeUtils.encodeBase64Url(unknown.id);
    const expected = assertCredential(emulator, created.rawId, { prf: { eval: fallback } });
    assert.deepEqual(
      prfResults(get({ eval: fallback, evalByCredential: { [otherId]: specific } })),
      prfResults(expected),
    );
    assert.equal(get({ evalByCredential: { [otherId]: specific } }).getClientExtensionResults().prf, undefined);
  });

  test("PRF candidate selection retries only a returned no-credentials status", () => {
    class StatusAuthenticator extends AuthenticatorEmulator {
      assertionCount = 0;
      firstStatus = CTAP_STATUS_CODE.CTAP2_ERR_NO_CREDENTIALS;

      override command(request: CTAPAuthenticatorRequest): CTAPAuthenticatorResponse {
        if (request.command === CTAP_COMMAND.authenticatorGetAssertion && ++this.assertionCount === 1) {
          return { status: this.firstStatus };
        }
        return super.command(request);
      }
    }

    const authenticator = new StatusAuthenticator({ hmacSecret: "hmac-secret-mc" });
    const emulator = new WebAuthnEmulator(authenticator);
    const values = { first: inputA };
    const created = createCredential(emulator, { prf: { eval: values } });
    const get = () =>
      emulator.get(rpOrigin, {
        publicKey: {
          rpId,
          challenge,
          allowCredentials: [Uint8Array.of(42), created.rawId].map((id) => ({ type: "public-key", id })),
          extensions: { prf: { evalByCredential: { [created.id]: values } } },
        },
      });
    assert.deepEqual(prfResults(get()), prfResults(created));
    assert.equal(authenticator.assertionCount, 2);

    authenticator.assertionCount = 0;
    authenticator.firstStatus = CTAP_STATUS_CODE.CTAP2_ERR_OPERATION_DENIED;
    assert.throws(get, { name: "NotAllowedError" });
    assert.equal(authenticator.assertionCount, 1);
  });

  test("evalByCredential without allowCredentials throws NotSupportedError", () => {
    const emulator = prfEmulator("hmac-secret");
    assert.throws(
      () =>
        emulator.get(rpOrigin, {
          publicKey: { rpId, challenge, extensions: { prf: { evalByCredential: { AAAA: { first: inputA } } } } },
        }),
      { name: "NotSupportedError" },
    );
  });

  test("evalByCredential during creation throws NotSupportedError", () => {
    const emulator = prfEmulator("hmac-secret-mc");
    assert.throws(() => createCredential(emulator, { prf: { evalByCredential: { AAAA: { first: inputA } } } }), {
      name: "NotSupportedError",
    });
  });

  test("evalByCredential with a key not in allowCredentials throws SyntaxError", () => {
    const emulator = prfEmulator("hmac-secret-mc");
    const credential = createCredential(emulator, { prf: { eval: { first: inputA } } });
    const foreignKey = EncodeUtils.encodeBase64Url(EncodeUtils.strToUint8Array("not-a-listed-credential"));
    for (const badKey of ["", "!not base64!", foreignKey]) {
      assert.throws(
        () =>
          assertCredential(emulator, credential.rawId, { prf: { evalByCredential: { [badKey]: { first: inputA } } } }),
        { name: "SyntaxError" },
      );
    }
  });

  test("empty evalByCredential does not require allowCredentials", () => {
    const emulator = prfEmulator("hmac-secret-mc");
    createCredential(emulator, { prf: { eval: { first: inputA } } });
    assert.doesNotThrow(() =>
      emulator.get(rpOrigin, { publicKey: { rpId, challenge, extensions: { prf: { evalByCredential: {} } } } }),
    );
  });

  test("credRandom persists to a file repository across emulator instances", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "prf-file-credentials-"));
    try {
      const created = prfEmulator("hmac-secret-mc", new PasskeysCredentialsFileRepository(dir));
      const credential = createCredential(created, { prf: { eval: { first: inputA, second: inputB } } });
      const createResults = prfResults(credential);
      const credentialId = credential.rawId;

      const loaded = prfEmulator("hmac-secret-mc", new PasskeysCredentialsFileRepository(dir));
      const assertResults = prfResults(
        assertCredential(loaded, credentialId, { prf: { eval: { first: inputA, second: inputB } } }),
      );
      assert.deepEqual(assertResults, createResults);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  test("hmac-secret-mc PRF works with WebAuthnTestServer", async () => {
    const emulator = prfEmulator("hmac-secret-mc");
    const testServer = new WebAuthnTestServer();
    const prfUser = { username: "prf", id: "prf" };

    const regOptions = await testServer.getRegistrationOptions(prfUser);
    const credential = emulator.create(testServer.origin, {
      publicKey: {
        ...parseCreationOptionsFromJSON(regOptions),
        extensions: { prf: { eval: { first: inputA, second: inputB } } },
      },
    });
    await testServer.getRegistrationVerification(prfUser, credential.toJSON());
    const createResults = prfResults(credential);

    const authOptions = await testServer.getAuthenticationOptions();
    const assertion = emulator.get(testServer.origin, {
      publicKey: {
        ...parseRequestOptionsFromJSON(authOptions),
        extensions: { prf: { eval: { first: inputA, second: inputB } } },
      },
    });
    // Verifies the signature over authenticatorData, which now carries the hmac-secret extension.
    await testServer.getAuthenticationVerification(assertion.toJSON());
    assert.deepEqual(prfResults(assertion), createResults);
  });

  test("createJSON and getJSON round-trip PRF eval", () => {
    const emulator = prfEmulator("hmac-secret-mc");
    const createOptions: PublicKeyCredentialCreationOptionsJSON = {
      rp: { id: rpId, name: rpId },
      user: { id: EncodeUtils.encodeBase64Url(user.id), name: user.name, displayName: user.displayName },
      challenge: EncodeUtils.encodeBase64Url(challenge),
      pubKeyCredParams,
      extensions: {
        prf: { eval: { first: EncodeUtils.encodeBase64Url(inputA), second: EncodeUtils.encodeBase64Url(inputB) } },
      },
    };
    const credential = emulator.createJSON(rpOrigin, createOptions);
    const createResults = credential.clientExtensionResults.prf?.results;
    assert.ok(createResults);
    assert.ok(createResults.first);
    assert.ok(createResults.second);

    const requestOptions: PublicKeyCredentialRequestOptionsJSON = {
      rpId,
      challenge: EncodeUtils.encodeBase64Url(challenge),
      allowCredentials: [{ type: "public-key", id: credential.id }],
      extensions: {
        prf: { eval: { first: EncodeUtils.encodeBase64Url(inputA), second: EncodeUtils.encodeBase64Url(inputB) } },
      },
    };
    const assertion = emulator.getJSON(rpOrigin, requestOptions);
    assert.deepEqual(assertion.clientExtensionResults.prf?.results, createResults);
  });

  test("createJSON and getJSON round-trip PRF evalByCredential", () => {
    const emulator = prfEmulator("hmac-secret-mc");
    const createOptions: PublicKeyCredentialCreationOptionsJSON = {
      rp: { id: rpId, name: rpId },
      user: { id: EncodeUtils.encodeBase64Url(user.id), name: user.name, displayName: user.displayName },
      challenge: EncodeUtils.encodeBase64Url(challenge),
      pubKeyCredParams,
      extensions: { prf: { eval: { first: EncodeUtils.encodeBase64Url(inputA) } } },
    };
    const credential = emulator.createJSON(rpOrigin, createOptions);
    const createResults = credential.clientExtensionResults.prf?.results;
    assert.ok(createResults);
    const credentialIdB64 = credential.id;

    const requestOptions: PublicKeyCredentialRequestOptionsJSON = {
      rpId,
      challenge: EncodeUtils.encodeBase64Url(challenge),
      allowCredentials: [{ type: "public-key", id: credentialIdB64 }],
      extensions: {
        prf: { evalByCredential: { [credentialIdB64]: { first: EncodeUtils.encodeBase64Url(inputA) } } },
      },
    };
    const assertion = emulator.getJSON(rpOrigin, requestOptions);
    assert.deepEqual(assertion.clientExtensionResults.prf?.results, createResults);
  });
});
