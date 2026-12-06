import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  createPrivateKey,
  generateKeyPairSync,
  randomBytes,
  sign,
} from "node:crypto";
import EncodeUtils from "../libs/encode-utils";
import { PasskeysCredentialsMemoryRepository } from "../repository/credentials-memory-repository";
import type {
  PasskeyDiscoverableCredential,
  PasskeysCredentialsRepository,
} from "../repository/credentials-repository";
import { CoseKey, credentialKeyParameters, type SupportedAlgorithm, signatureDigests } from "../webauthn/cose-key";
import {
  type AuthenticatorData,
  type PublicKeyCredentialSource,
  packAuthenticatorData,
  RpId,
} from "../webauthn/webauthn-model";
import {
  AuthenticationEmulatorError,
  type AuthenticatorCredentialManagementRequest,
  type AuthenticatorCredentialManagementResponse,
  type AuthenticatorGetAssertionRequest,
  type AuthenticatorGetAssertionResponse,
  type AuthenticatorGetInfoResponse,
  type AuthenticatorMakeCredentialRequest,
  type AuthenticatorMakeCredentialResponse,
  type AuthenticatorOptions,
  CREDENTIAL_MANAGEMENT_SUBCOMMAND,
  CTAP_COMMAND,
  CTAP_STATUS_CODE,
  type CTAPAuthenticatorRequest,
  type CTAPAuthenticatorResponse,
  packCredentialManagementResponse,
  packGetAssertionResponse,
  packGetInfoResponse,
  packMakeCredentialResponse,
  unpackCredentialManagementRequest,
  unpackRequest,
} from "./ctap-model";
import { type CompactRsaPrivateKey, compactRsaPrivateKey, restoreRsaPrivateKey } from "./stateless-rsa-key";

type InteractionResponse = {
  options: { uv: boolean; up: boolean };
};

type BackupFlags = Pick<AuthenticatorData["flags"], "backupEligibility" | "backupState">;

export const COSEAlgorithmIdentifier = {
  ES256: -7,
  ES384: -35,
  ES512: -36,
  RS384: -258,
  RS512: -259,
  RS256: -257,
  EdDSA: -8,
} as const;

export type PasskeyCredential = {
  readonly publicKeyCredentialDescriptor: PublicKeyCredentialDescriptor;
  readonly publicKeyCredentialSource: PublicKeyCredentialSource;
  readonly authenticatorData: AuthenticatorData;
  readonly user: PublicKeyCredentialUserEntity | undefined;
};

type AssertionCredential = { credential: PasskeyCredential; algorithm: SupportedAlgorithm | undefined };

export type HmacSecretMode = "none" | "hmac-secret" | "hmac-secret-mc";

type HmacSecretExtension = { "hmac-secret": Uint8Array<ArrayBuffer> | boolean };
type HmacSecretResult = { credRandom: Uint8Array<ArrayBuffer>; extension: HmacSecretExtension };

const HMAC_SECRET_SALT_LENGTH = 32;
const CRED_RANDOM_LENGTH = 32;
const GCM_IV_LENGTH = 12;
const GCM_TAG_LENGTH = 16;

export type AuthenticatorParameters = {
  readonly aaguid: Uint8Array<ArrayBuffer>;
  readonly transports: AuthenticatorTransport[];
  readonly algorithmIdentifiers: readonly (keyof typeof COSEAlgorithmIdentifier)[];
  readonly signCounterIncrement: number;
  readonly verifications: { readonly userPresent: boolean; readonly userVerified: boolean };
  readonly userMakeCredentialInteraction: (
    user: PublicKeyCredentialUserEntity,
    options?: Partial<AuthenticatorOptions>,
  ) => InteractionResponse | undefined;
  readonly userGetAssertionInteraction: (
    user: PublicKeyCredentialUserEntity | undefined,
    options?: Partial<AuthenticatorOptions>,
  ) => InteractionResponse | undefined;
  readonly credentialsRepository: PasskeysCredentialsRepository | undefined;
  readonly stateless: boolean;
  readonly hmacSecret: HmacSecretMode;
  readonly backupEligibility: boolean;
  readonly backupState: boolean;
};

export type MakeCredentialInteraction = (user: PublicKeyCredentialUserEntity, uv: boolean) => boolean;

/**
 * Authenticator emulator
 */
export class AuthenticatorEmulator {
  private static readonly ENCRYPT_KEY = EncodeUtils.strToUint8Array("NID-AUTH-31415926535897932384626");

  /** Authenticator Attestation Global Unique Identifier (16byte)  */
  private static readonly DEFAULT_AAGUID = EncodeUtils.strToUint8Array("NID-AUTH-3141592");
  private static readonly DEFAULT_TRANSPORTS: AuthenticatorTransport[] = ["usb"] as const;
  private static readonly DEFAULT_ALGORITHM_IDENTIFIERS = [
    "ES256",
    "RS256",
    "EdDSA",
    "ES384",
    "ES512",
    "RS384",
    "RS512",
  ] as const;
  private static readonly DEFAULT_SIGN_COUNTER_INCREMENT = 1;
  private static readonly DEFAULT_VERIFICATIONS = { userPresent: true, userVerified: true };
  private static readonly DEFAULT_MAKE_CREDENTIAL_INTERACTION = (user: PublicKeyCredentialUserEntity) => ({
    user: user,
    options: { uv: true, up: true },
  });
  private static readonly DEFAULT_GET_ASSERTION_INTERACTION = (user?: PublicKeyCredentialUserEntity) => ({
    user: user,
    options: { uv: true, up: true },
  });

  private static readonly DEFAULT_STATELESS = false;
  private static readonly DEFAULT_HMAC_SECRET: HmacSecretMode = "none";
  public params: AuthenticatorParameters;

  constructor(params: Partial<AuthenticatorParameters> = {}) {
    this.params = {
      aaguid: params.aaguid ?? AuthenticatorEmulator.DEFAULT_AAGUID,
      transports: params.transports ?? AuthenticatorEmulator.DEFAULT_TRANSPORTS,
      algorithmIdentifiers: params.algorithmIdentifiers ?? AuthenticatorEmulator.DEFAULT_ALGORITHM_IDENTIFIERS,
      signCounterIncrement: params.stateless
        ? 0
        : (params.signCounterIncrement ?? AuthenticatorEmulator.DEFAULT_SIGN_COUNTER_INCREMENT),
      verifications: params.verifications ?? AuthenticatorEmulator.DEFAULT_VERIFICATIONS,
      userMakeCredentialInteraction:
        params.userMakeCredentialInteraction ?? AuthenticatorEmulator.DEFAULT_MAKE_CREDENTIAL_INTERACTION,
      userGetAssertionInteraction:
        params.userGetAssertionInteraction ?? AuthenticatorEmulator.DEFAULT_GET_ASSERTION_INTERACTION,
      credentialsRepository: params.stateless
        ? undefined
        : (params.credentialsRepository ?? new PasskeysCredentialsMemoryRepository()),
      stateless: params.stateless ?? AuthenticatorEmulator.DEFAULT_STATELESS,
      hmacSecret: params.hmacSecret ?? AuthenticatorEmulator.DEFAULT_HMAC_SECRET,
      ...getBackupFlags({
        backupEligibility: params.backupEligibility ?? !params.stateless,
        backupState: params.backupState ?? !params.stateless,
      }),
    };
  }

  /** @see https://fidoalliance.org/specs/fido-v2.0-ps-20190130/fido-client-to-authenticator-protocol-v2.0-ps-20190130.html#authenticator-api */
  public command(request: CTAPAuthenticatorRequest): CTAPAuthenticatorResponse {
    const unpackedRequest = unpackRequest(request);
    if (unpackedRequest.command === CTAP_COMMAND.authenticatorMakeCredential) {
      const makeCredentialRequest = unpackedRequest.request as AuthenticatorMakeCredentialRequest;
      const makeCredentialResponse = this.authenticatorMakeCredential(makeCredentialRequest);
      return packMakeCredentialResponse(makeCredentialResponse);
    }

    if (unpackedRequest.command === CTAP_COMMAND.authenticatorGetAssertion) {
      const getAssertionRequest = unpackedRequest.request as AuthenticatorGetAssertionRequest;
      const getAssertionResponse = this.authenticatorGetAssertion(getAssertionRequest);
      return packGetAssertionResponse(getAssertionResponse);
    }

    if (unpackedRequest.command === CTAP_COMMAND.authenticatorGetInfo) {
      return packGetInfoResponse(this.authenticatorGetInfo());
    }

    if (unpackedRequest.command === CTAP_COMMAND.authenticatorCredentialManagement) {
      const credentialManagementRequest = unpackCredentialManagementRequest(request);
      const credentialManagementResponse = this.authenticatorCredentialManagement(credentialManagementRequest);
      return packCredentialManagementResponse(credentialManagementResponse);
    }

    throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP1_ERR_INVALID_COMMAND);
  }

  /**
   * @see https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-errata-20220621.html#authenticatorCredentialManagement
   */
  public authenticatorCredentialManagement(
    request: AuthenticatorCredentialManagementRequest,
  ): AuthenticatorCredentialManagementResponse {
    const repository = this.params.credentialsRepository;
    if (!repository) {
      throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_NOT_ALLOWED);
    }

    switch (request.subCommand) {
      case CREDENTIAL_MANAGEMENT_SUBCOMMAND.deleteCredential:
        return this.authenticatorDeleteCredential(request);
      case CREDENTIAL_MANAGEMENT_SUBCOMMAND.enumerateCredentialsBegin:
        return this.authenticatorEnumerateCredentialsBegin(request);
      case CREDENTIAL_MANAGEMENT_SUBCOMMAND.enumerateCredentialsGetNextCredential:
        return this.authenticatorEnumerateCredentialsGetNextCredential();
      case CREDENTIAL_MANAGEMENT_SUBCOMMAND.updateUserInformation:
        return this.authenticatorUpdateUserInformation(request);
      default:
        throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP1_ERR_INVALID_COMMAND);
    }
  }

  private verificationFlags(
    interaction: InteractionResponse | undefined,
    requireUv = false,
  ): AuthenticatorParameters["verifications"] {
    if (!interaction) throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_OPERATION_DENIED);
    const userVerified = this.params.verifications.userVerified && interaction.options.uv;
    if (requireUv && !userVerified) throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_OPERATION_DENIED);
    return {
      userPresent: this.params.verifications.userPresent && interaction.options.up,
      userVerified,
    };
  }

  // Store the current enumeration state
  private enumerationState: {
    rpId: string;
    credentials: PasskeyDiscoverableCredential[];
    currentIndex: number;
  } | null = null;

  private authenticatorEnumerateCredentialsBegin(
    request: AuthenticatorCredentialManagementRequest,
  ): AuthenticatorCredentialManagementResponse {
    const repository = this.params.credentialsRepository;
    if (!repository) {
      throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_NOT_ALLOWED);
    }

    const rpId = request.subCommandParams?.rpId;
    if (!rpId) {
      throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP1_ERR_INVALID_PARAMETER);
    }

    // Get all credentials for the RP
    const allCredentials = repository.loadCredentials();
    const rpCredentials = allCredentials.filter((cred) => cred.publicKeyCredentialSource.rpId.value === rpId);

    // Store the enumeration state
    this.enumerationState = {
      rpId,
      credentials: rpCredentials,
      currentIndex: 0,
    };

    return {
      totalCredentials: rpCredentials.length,
    };
  }

  private authenticatorEnumerateCredentialsGetNextCredential(): AuthenticatorCredentialManagementResponse {
    if (!this.enumerationState || this.enumerationState.currentIndex >= this.enumerationState.credentials.length) {
      throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_NO_CREDENTIALS);
    }

    const credential = this.enumerationState.credentials[this.enumerationState.currentIndex++];

    return {
      user: credential.user,
      credentialID: EncodeUtils.bufferSourceToUint8Array(credential.publicKeyCredentialDescriptor.id),
      publicKey: credential.authenticatorData.attestedCredentialData?.credentialPublicKey,
    };
  }

  private authenticatorUpdateUserInformation(
    request: AuthenticatorCredentialManagementRequest,
  ): AuthenticatorCredentialManagementResponse {
    const repository = this.params.credentialsRepository;
    if (!repository) {
      throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_NOT_ALLOWED);
    }

    const rpId = request.subCommandParams?.rpId;
    const user = request.subCommandParams?.user;

    if (!rpId || !user) {
      throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP1_ERR_INVALID_PARAMETER);
    }

    // Find all credentials for this user and RP
    const allCredentials = repository.loadCredentials();
    const userCredentials = allCredentials.filter(
      (cred) =>
        cred.publicKeyCredentialSource.rpId.value === rpId &&
        EncodeUtils.encodeBase64Url(cred.user.id) === EncodeUtils.encodeBase64Url(user.id),
    );

    if (userCredentials.length === 0) {
      throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_NO_CREDENTIALS);
    }

    // Update user information for all matching credentials
    for (const credential of userCredentials) {
      const updatedCredential: PasskeyDiscoverableCredential = {
        ...credential,
        user: {
          ...user,
          id: user.id, // Keep the same ID
        },
      };

      repository.deleteCredential(credential);
      repository.saveCredential(updatedCredential);
    }

    return {};
  }

  private authenticatorDeleteCredential(
    request: AuthenticatorCredentialManagementRequest,
  ): AuthenticatorCredentialManagementResponse {
    const repository = this.params.credentialsRepository;
    if (!repository) {
      throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_NOT_ALLOWED);
    }

    const { credentialId, rpId } = request.subCommandParams ?? {};
    if (!credentialId) {
      throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP1_ERR_INVALID_PARAMETER);
    }

    const credentials = repository.loadCredentials();
    const credential = credentials.find(
      (cred) =>
        (rpId === undefined || cred.publicKeyCredentialSource.rpId.value === rpId) &&
        EncodeUtils.encodeBase64Url(cred.publicKeyCredentialSource.id) === EncodeUtils.encodeBase64Url(credentialId),
    );

    if (!credential) {
      throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_NO_CREDENTIALS);
    }

    repository.deleteCredential(credential);

    return {
      existingResidentCredentialsCount: repository.loadCredentials().length,
    };
  }

  /** @see https://fidoalliance.org/specs/fido-v2.0-ps-20190130/fido-client-to-authenticator-protocol-v2.0-ps-20190130.html#authenticatorGetInfo */
  public authenticatorGetInfo(): AuthenticatorGetInfoResponse {
    const extensions: string[] = [];
    if (this.params.hmacSecret !== "none") {
      extensions.push("hmac-secret");
    }
    if (this.params.hmacSecret === "hmac-secret-mc") {
      extensions.push("hmac-secret-mc");
    }

    return {
      versions: ["FIDO_2_0"],
      extensions: extensions.length > 0 ? extensions : undefined,
      aaguid: this.params.aaguid,
      options: {
        rk: Boolean(this.params.credentialsRepository),
        uv: this.params.verifications.userVerified,
        up: this.params.verifications.userPresent,
      },
    };
  }

  /**
   * @see https://www.w3.org/TR/webauthn/#sctn-op-make-cred
   * @see https://fidoalliance.org/specs/fido-v2.0-ps-20190130/fido-client-to-authenticator-protocol-v2.0-ps-20190130.html#authenticatorMakeCredential
   **/
  public authenticatorMakeCredential(request: AuthenticatorMakeCredentialRequest): AuthenticatorMakeCredentialResponse {
    const rpId = new RpId(request.rp.id);
    const repository = this.params.credentialsRepository;

    if (request.options?.rk && !repository) {
      throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_UNSUPPORTED_OPTION);
    }

    // Exclude list
    if (request.excludeList && request.excludeList.length > 0 && repository) {
      const existingCredentials = getCredentials(rpId, request.excludeList, repository);
      if (existingCredentials.length > 0) {
        throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_CREDENTIAL_EXCLUDED);
      }
    }

    // Algorithm selection
    const supported: readonly number[] = this.params.algorithmIdentifiers.map((name) => COSEAlgorithmIdentifier[name]);
    const preferred = request.pubKeyCredParams.find(
      ({ type, alg }) => type === "public-key" && supported.includes(alg),
    );
    if (!preferred) throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_UNSUPPORTED_ALGORITHM);

    // User operation
    const flags = this.verificationFlags(
      this.params.userMakeCredentialInteraction(request.user, request.options),
      request.options?.uv,
    );

    // Create credential
    const hmacSecret = request.extensions
      ? makeCredentialHmacSecret(this.params.hmacSecret, request.extensions, flags.userVerified)
      : undefined;
    const extensions: Record<string, unknown> = { ...hmacSecret?.extension };
    const credential = makeCredential(
      this.params.aaguid,
      rpId,
      preferred.alg as SupportedAlgorithm,
      this.params.transports,
      flags,
      this.params,
      request.user,
      repository ? undefined : AuthenticatorEmulator.ENCRYPT_KEY,
      hmacSecret?.credRandom,
      extensions,
    );
    if (repository) {
      const discoverableCredential: PasskeyDiscoverableCredential = {
        ...credential,
        user: request.user,
      };
      saveCredential(discoverableCredential, repository);
    }

    return {
      fmt: "none",
      authData: packAuthenticatorData(credential.authenticatorData),
      attStmt: {},
    };
  }

  /**
   * @see https://www.w3.org/TR/webauthn/#sctn-op-get-assertion
   * @see https://fidoalliance.org/specs/fido-v2.0-ps-20190130/fido-client-to-authenticator-protocol-v2.0-ps-20190130.html#authenticatorGetAssertion
   **/
  public authenticatorGetAssertion(request: AuthenticatorGetAssertionRequest): AuthenticatorGetAssertionResponse {
    const rpId = new RpId(request.rpId);
    const repository = this.params.credentialsRepository;
    const allowList = request.allowList ?? [];

    // Allow list
    const credentials = repository
      ? getCredentials(rpId, allowList, repository).map<AssertionCredential>((credential) => ({
          credential,
          algorithm: credential.authenticatorData.attestedCredentialData?.credentialPublicKey.alg,
        }))
      : getCredentialsStateless(rpId, allowList, AuthenticatorEmulator.ENCRYPT_KEY);
    if (credentials.length === 0) throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_NO_CREDENTIALS);
    const { credential, algorithm } = credentials[credentials.length - 1];
    if (repository && algorithm === undefined) {
      throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_UNSUPPORTED_ALGORITHM);
    }

    // User operation
    const flags = this.verificationFlags(
      this.params.userGetAssertionInteraction(credential.user, request.options),
      request.options?.uv,
    );

    // Get assertion
    const newSignCount = !repository ? 0 : credential.authenticatorData.signCount + this.params.signCounterIncrement;
    const hmacSecret = request.extensions
      ? getAssertionHmacSecret(
          this.params.hmacSecret,
          request.extensions,
          credential.publicKeyCredentialSource.credRandom,
          flags.userVerified,
        )
      : undefined;
    const extensions: Record<string, unknown> = { ...hmacSecret };
    const { authData, signature } = getAssertion(
      rpId.hash,
      request.clientDataHash,
      newSignCount,
      credential,
      algorithm,
      flags,
      extensions,
    );

    // Update sign count
    if (repository && credential.user) {
      const updatedCredential: PasskeyDiscoverableCredential = {
        ...credential,
        authenticatorData: {
          ...credential.authenticatorData,
          signCount: newSignCount,
        },
        user: credential.user,
      };
      saveCredential(updatedCredential, repository);
    }

    return {
      credential: request.allowList?.length === 1 ? undefined : credential.publicKeyCredentialDescriptor,
      authData,
      signature,
      user: credential.user,
      numberOfCredentials: credentials.length,
    };
  }
}

function getCredentialsStateless(
  rpId: RpId,
  allowCredentials: PublicKeyCredentialDescriptor[],
  key: Uint8Array<ArrayBuffer>,
): AssertionCredential[] {
  const rpIdHash = rpId.hash;
  return allowCredentials.flatMap((descriptor) => {
    const id = EncodeUtils.bufferSourceToUint8Array(descriptor.id);
    const payload = unwrapStatelessCredential(key, id, rpIdHash);
    if (!payload) return [];
    const { privateKey, algorithm, credRandom, backupEligibility, backupState } = EncodeUtils.decodeCbor<{
      privateKey: Uint8Array<ArrayBuffer> | CompactRsaPrivateKey;
      algorithm?: SupportedAlgorithm;
      credRandom?: Uint8Array<ArrayBuffer>;
      backupEligibility?: boolean;
      backupState?: boolean;
    }>(payload);
    const publicKeyCredentialSource: PublicKeyCredentialSource = {
      type: "public-key",
      id,
      privateKey: privateKey instanceof Uint8Array ? privateKey : restoreRsaPrivateKey(privateKey),
      rpId: rpId,
      credRandom,
    };
    const authData: AuthenticatorData = {
      rpIdHash,
      flags: {
        ...getBackupFlags({ backupEligibility, backupState }),
        userPresent: true,
        userVerified: true,
        attestedCredentialData: false,
        extensionData: false,
      },
      signCount: 0,
    };

    return {
      algorithm,
      credential: {
        publicKeyCredentialDescriptor: descriptor,
        publicKeyCredentialSource,
        authenticatorData: authData,
        user: undefined,
      },
    };
  });
}

function getCredentials(
  rpId: RpId,
  credentialsFilter: PublicKeyCredentialDescriptor[],
  repository: PasskeysCredentialsRepository,
): PasskeyDiscoverableCredential[] {
  const allowIds = new Set(credentialsFilter.map((descriptor) => EncodeUtils.encodeBase64Url(descriptor.id)));
  const credentials = repository.loadCredentials();
  return credentials.filter((credential) => {
    if (rpId.value !== credential.publicKeyCredentialSource.rpId.value) return false;
    if (credentialsFilter.length > 0) {
      const rawId = credential.publicKeyCredentialDescriptor.id;
      if (!allowIds?.has(EncodeUtils.encodeBase64Url(rawId))) return false;
    }
    return true;
  });
}

function saveCredential(credential: PasskeyDiscoverableCredential, repository: PasskeysCredentialsRepository): void {
  const credentials = repository.loadCredentials();
  const index = credentials.findIndex((c) => {
    if (c.publicKeyCredentialSource.rpId.value !== credential.publicKeyCredentialSource.rpId.value) return false;
    return EncodeUtils.encodeBase64Url(c.user.id) === EncodeUtils.encodeBase64Url(credential.user.id);
  });
  if (index >= 0) {
    repository.deleteCredential(credentials[index]);
  }
  repository.saveCredential(credential);
}

function getBackupFlags(flags: BackupFlags) {
  const backupEligibility = flags.backupEligibility ?? false;
  const backupState = flags.backupState ?? false;
  if (backupState && !backupEligibility) {
    throw new TypeError("backupState requires backupEligibility");
  }
  return { backupEligibility, backupState };
}

function getAssertion(
  rpIdHash: Uint8Array<ArrayBuffer>,
  clientDataHash: Uint8Array<ArrayBuffer>,
  newSignCounter: number,
  credential: PasskeyCredential,
  algorithm: SupportedAlgorithm | undefined,
  verificationFlags: AuthenticatorParameters["verifications"],
  extensions: object | undefined,
): { authData: Uint8Array<ArrayBuffer>; signature: Uint8Array<ArrayBuffer> } {
  const authenticatorData = {
    rpIdHash,
    flags: {
      ...verificationFlags,
      ...getBackupFlags(credential.authenticatorData.flags),
      attestedCredentialData: false,
      extensionData: Boolean(extensions),
    },
    signCount: newSignCounter,
    extensions,
  };

  const payload: number[] = [];
  payload.push(...packAuthenticatorData(authenticatorData));
  payload.push(...clientDataHash);

  const privateKey = createPrivateKey({
    format: "der",
    type: "pkcs8",
    key: credential.publicKeyCredentialSource.privateKey as Buffer,
  });

  // Older stateless IDs omit the algorithm. They used Node's default digest except for P-384.
  const legacyDigest = privateKey.asymmetricKeyDetails?.namedCurve === "secp384r1" ? "sha384" : null;
  const digest = algorithm === undefined ? legacyDigest : signatureDigests[algorithm];
  if (digest === undefined) throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_UNSUPPORTED_ALGORITHM);
  const signature = EncodeUtils.bufferSourceToUint8Array(
    new Uint8Array(sign(digest, new Uint8Array(payload), privateKey)),
  );
  return { authData: packAuthenticatorData(authenticatorData), signature };
}

function computeHmacSecrets(
  credRandom: Uint8Array<ArrayBuffer>,
  salts: unknown,
  userVerified: boolean,
): Uint8Array<ArrayBuffer> {
  if (
    !(salts instanceof Uint8Array) ||
    (salts.length !== HMAC_SECRET_SALT_LENGTH && salts.length !== 2 * HMAC_SECRET_SALT_LENGTH)
  ) {
    throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP1_ERR_INVALID_PARAMETER);
  }
  // Preserve verified outputs for existing credentials. The derivation label is distinct from any 32-byte salt.
  const key = userVerified
    ? credRandom
    : createHmac("sha256", credRandom).update("CTAP2 hmac-secret without UV").digest();
  const outputs = new Uint8Array(salts.length);
  for (let offset = 0; offset < salts.length; offset += HMAC_SECRET_SALT_LENGTH) {
    const salt = salts.subarray(offset, offset + HMAC_SECRET_SALT_LENGTH);
    outputs.set(createHmac("sha256", key).update(salt).digest(), offset);
  }
  return outputs;
}

function makeCredentialHmacSecret(
  mode: HmacSecretMode,
  extensions: object,
  userVerified: boolean,
): HmacSecretResult | undefined {
  const requested = extensions as Record<string, unknown>;
  const enabled = requested["hmac-secret"] === true;
  const salts = requested["hmac-secret-mc"];

  if (!enabled || mode === "none") {
    return undefined;
  }

  const credRandom = new Uint8Array(randomBytes(CRED_RANDOM_LENGTH));
  if (salts === undefined || mode !== "hmac-secret-mc") {
    return { credRandom, extension: { "hmac-secret": true } };
  }
  return { credRandom, extension: { "hmac-secret": computeHmacSecrets(credRandom, salts, userVerified) } };
}

function getAssertionHmacSecret(
  mode: HmacSecretMode,
  extensions: object,
  credRandom: Uint8Array<ArrayBuffer> | undefined,
  userVerified: boolean,
): HmacSecretExtension | undefined {
  const requested = extensions as Record<string, unknown>;
  const salts = requested["hmac-secret"];

  if (salts === undefined || mode === "none") {
    return undefined;
  }
  if (!credRandom) {
    return undefined;
  }
  return { "hmac-secret": computeHmacSecrets(credRandom, salts, userVerified) };
}

function makeCredential(
  aaguid: Uint8Array<ArrayBuffer>,
  rpId: RpId,
  alg: SupportedAlgorithm,
  transports: AuthenticatorTransport[],
  verificationFlags: AuthenticatorParameters["verifications"],
  backupFlags: BackupFlags,
  user: PublicKeyCredentialUserEntity | undefined,
  statelessKey: Uint8Array<ArrayBuffer> | undefined,
  credRandom: Uint8Array<ArrayBuffer> | undefined,
  extensions: object | undefined,
): PasskeyCredential {
  const backup = getBackupFlags(backupFlags);
  const parameters = credentialKeyParameters[alg];
  const generateKeyPair = () => {
    switch (parameters.type) {
      case "rsa":
        return generateKeyPairSync("rsa", { modulusLength: 2048 });
      case "ed25519":
        return generateKeyPairSync("ed25519");
      case "ec":
        return generateKeyPairSync("ec", { namedCurve: parameters.curve.name });
    }
  };

  const keyPair = generateKeyPair();
  const privateKey = new Uint8Array(keyPair.privateKey.export({ format: "der", type: "pkcs8" }));
  const credentialId = statelessKey
    ? wrapStatelessCredential(
        statelessKey,
        EncodeUtils.encodeCbor({
          algorithm: alg,
          privateKey: parameters.type === "rsa" ? compactRsaPrivateKey(keyPair.privateKey) : privateKey,
          ...backup,
          ...(credRandom ? { credRandom } : {}),
        }),
        rpId.hash,
      )
    : new Uint8Array(randomBytes(32));

  const publicKeyCredentialSource: PublicKeyCredentialSource = {
    type: "public-key",
    id: credentialId,
    privateKey,
    rpId: rpId,
    userHandle: user && !statelessKey ? EncodeUtils.bufferSourceToUint8Array(user.id) : undefined,
    credRandom,
  };

  const publicKeyCredentialDescriptor: PublicKeyCredentialDescriptor = {
    type: "public-key",
    id: credentialId,
    transports,
  };

  const authenticatorData: AuthenticatorData = {
    rpIdHash: rpId.hash,
    flags: {
      ...backup,
      ...verificationFlags,
      attestedCredentialData: true,
      extensionData: Boolean(extensions),
    },
    signCount: 0,
    attestedCredentialData: {
      aaguid,
      credentialId,
      credentialPublicKey: CoseKey.fromKeyObject(keyPair.publicKey, alg),
    },
    extensions,
  };
  return {
    publicKeyCredentialDescriptor,
    publicKeyCredentialSource,
    authenticatorData,
    user,
  };
}

function wrapStatelessCredential(
  key: Uint8Array<ArrayBuffer>,
  payload: Uint8Array<ArrayBuffer>,
  rpIdHash: Uint8Array<ArrayBuffer>,
): Uint8Array<ArrayBuffer> {
  const iv = randomBytes(GCM_IV_LENGTH);
  const cipher = createCipheriv("aes-256-gcm", key, iv, { authTagLength: GCM_TAG_LENGTH });
  cipher.setAAD(rpIdHash);
  return Buffer.concat([iv, cipher.update(payload), cipher.final(), cipher.getAuthTag()]);
}

function unwrapStatelessCredential(
  key: Uint8Array<ArrayBuffer>,
  id: Uint8Array<ArrayBuffer>,
  rpIdHash: Uint8Array<ArrayBuffer>,
): Uint8Array<ArrayBuffer> | undefined {
  if (id.length <= GCM_IV_LENGTH + GCM_TAG_LENGTH) return undefined;
  const iv = id.subarray(0, GCM_IV_LENGTH);
  const ciphertext = id.subarray(GCM_IV_LENGTH, -GCM_TAG_LENGTH);
  const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: GCM_TAG_LENGTH });
  decipher.setAAD(rpIdHash);
  decipher.setAuthTag(id.subarray(-GCM_TAG_LENGTH));
  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    // A credential that cannot be authenticated for this RP is not an allow-list match.
    return undefined;
  }
}
