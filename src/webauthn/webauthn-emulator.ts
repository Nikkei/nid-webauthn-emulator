import { createHash } from "node:crypto";
import { AuthenticatorEmulator } from "../authenticator/authenticator-emulator";
import {
  AuthenticationEmulatorError,
  type AuthenticatorGetAssertionRequest,
  CREDENTIAL_MANAGEMENT_SUBCOMMAND,
  CTAP_COMMAND,
  CTAP_STATUS_CODE,
  type CTAPAuthenticatorRequest,
  packCredentialManagementRequest,
  packGetAssertionRequest,
  packMakeCredentialRequest,
  unpackCredentialManagementResponse,
  unpackGetAssertionResponse,
  unpackGetInfoResponse,
  unpackMakeCredentialResponse,
} from "../authenticator/ctap-model";
import EncodeUtils from "../libs/encode-utils";
import { DEFAULT_REGISTRATION_ALGORITHMS } from "./registration-algorithms";
import { validatedAcceptedCredentials } from "./signal-validation";
import {
  type AttestationObject,
  type AttestedCredentialData,
  type AuthenticatorData,
  type CollectedClientData,
  packAttestationObject,
  packAuthenticatorData,
  RpId,
  toFido2CreateOptions,
  toFido2RequestOptions,
  unpackAuthenticatorData,
} from "./webauthn-model";
import {
  type CreatePublicKeyCredential,
  decodeBase64Url,
  parseCreationOptionsFromJSON,
  parseRequestOptionsFromJSON,
  type RequestPublicKeyCredential,
  toAuthenticationResponseJSON,
  toRegistrationResponseJSON,
} from "./webauthn-model-json";

export type AuthenticatorInfo = {
  version: string;
  aaguid: string;
  options: {
    rk?: boolean;
    uv?: boolean;
  };
};

const PRF_OUTPUT_LENGTH = 32;
const PRF_SALT_PREFIX = EncodeUtils.strToUint8Array("WebAuthn PRF");

export class WebAuthnEmulatorError extends Error {}

/**
 * WebAuthn emulator
 */
export class WebAuthnEmulator {
  constructor(public authenticator: AuthenticatorEmulator = new AuthenticatorEmulator()) {}

  private sendCommand(request: CTAPAuthenticatorRequest) {
    const response = this.authenticator.command(request);
    if (response.status !== CTAP_STATUS_CODE.CTAP2_OK) throw new AuthenticationEmulatorError(response.status);
    return response;
  }

  private mapAuthenticatorErrorToDOMException(error: AuthenticationEmulatorError): DOMException {
    let name: string;
    switch (error.status) {
      case CTAP_STATUS_CODE.CTAP2_ERR_CREDENTIAL_EXCLUDED:
        name = "NotAllowedError";
        break;
      case CTAP_STATUS_CODE.CTAP2_ERR_UNSUPPORTED_ALGORITHM:
        name = "NotSupportedError";
        break;
      case CTAP_STATUS_CODE.CTAP2_ERR_UNSUPPORTED_OPTION:
        name = "ConstraintError";
        break;
      case CTAP_STATUS_CODE.CTAP2_ERR_OPERATION_DENIED:
      case CTAP_STATUS_CODE.CTAP2_ERR_NOT_ALLOWED:
      case CTAP_STATUS_CODE.CTAP2_ERR_NO_CREDENTIALS:
        name = "NotAllowedError";
        break;
      case CTAP_STATUS_CODE.CTAP1_ERR_INVALID_PARAMETER:
      case CTAP_STATUS_CODE.CTAP2_ERR_INVALID_CBOR:
        name = "DataError";
        break;
      default:
        name = "UnknownError";
        break;
    }
    return new DOMException(error.message, name);
  }

  private handleAuthenticatorCall<T>(fn: () => T): T {
    try {
      return fn();
    } catch (error) {
      if (error instanceof AuthenticationEmulatorError) {
        throw this.mapAuthenticatorErrorToDOMException(error);
      }
      throw error;
    }
  }

  public getJSON(
    origin: string,
    optionsJSON: PublicKeyCredentialRequestOptionsJSON,
    relatedOrigins: string[] = [],
  ): AuthenticationResponseJSON {
    const options = parseRequestOptionsFromJSON(optionsJSON);
    const response = this.get(origin, { publicKey: options }, relatedOrigins);
    return response.toJSON();
  }

  public createJSON(
    origin: string,
    optionsJSON: PublicKeyCredentialCreationOptionsJSON,
    relatedOrigins: string[] = [],
  ): RegistrationResponseJSON {
    const options = parseCreationOptionsFromJSON(optionsJSON);
    const response = this.create(origin, { publicKey: options }, relatedOrigins);
    return response.toJSON();
  }

  private getCtapInfo() {
    return this.handleAuthenticatorCall(() =>
      unpackGetInfoResponse(this.sendCommand({ command: CTAP_COMMAND.authenticatorGetInfo })),
    );
  }

  public getAuthenticatorInfo(): AuthenticatorInfo {
    const authenticatorInfo = this.getCtapInfo();
    return {
      version: authenticatorInfo.versions.join(", "),
      aaguid: EncodeUtils.encodeBase64Url(authenticatorInfo.aaguid),
      options: {
        rk: authenticatorInfo.options?.rk,
        uv: authenticatorInfo.options?.uv,
      },
    };
  }

  public signalUnknownCredential(options: UnknownCredentialOptions): void {
    const credentialId = Buffer.from(decodeBase64Url(options.credentialId));
    try {
      const match = this.credentialsForRp(options.rpId).find(
        (credential) => credential.credentialID && credentialId.equals(credential.credentialID),
      );
      if (match?.credentialID) this.deleteCredentialForRp(options.rpId, match.credentialID);
    } catch (error) {
      if (!(error instanceof AuthenticationEmulatorError)) throw error;
      if (
        error.status === CTAP_STATUS_CODE.CTAP2_ERR_NO_CREDENTIALS ||
        (error.status === CTAP_STATUS_CODE.CTAP2_ERR_NOT_ALLOWED && this.authenticator.params.stateless)
      )
        return;
      throw this.mapAuthenticatorErrorToDOMException(error);
    }
  }

  /**
   * Signal all accepted credentials for a user
   * @see https://developer.mozilla.org/en-US/docs/Web/API/PublicKeyCredential/signalAllAcceptedCredentials_static
   */
  public signalAllAcceptedCredentials(options: AllAcceptedCredentialsOptions): void {
    const { rpId, userId, allAcceptedCredentialIds } = validatedAcceptedCredentials(options);
    const acceptedCredentialIds = new Set(allAcceptedCredentialIds);
    this.handleAuthenticatorCall(() => {
      for (const { user, credentialID } of this.credentialsForRp(rpId)) {
        if (!credentialID || !user || EncodeUtils.encodeBase64Url(user.id) !== userId) continue;
        if (!acceptedCredentialIds.has(EncodeUtils.encodeBase64Url(credentialID))) {
          this.deleteCredentialForRp(rpId, credentialID);
        }
      }
    });
  }

  private credentialsForRp(rpId: string) {
    if (!rpId) throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP1_ERR_INVALID_PARAMETER);
    const first = unpackCredentialManagementResponse(
      this.sendCommand(
        packCredentialManagementRequest({
          subCommand: CREDENTIAL_MANAGEMENT_SUBCOMMAND.enumerateCredentialsBegin,
          subCommandParams: { rpId },
        }),
      ),
    );
    const credentials = first.credentialID ? [first] : [];
    const total = first.totalCredentials ?? credentials.length;
    while (credentials.length < total) {
      credentials.push(
        unpackCredentialManagementResponse(
          this.sendCommand(
            packCredentialManagementRequest({
              subCommand: CREDENTIAL_MANAGEMENT_SUBCOMMAND.enumerateCredentialsGetNextCredential,
            }),
          ),
        ),
      );
    }
    return credentials;
  }

  private deleteCredentialForRp(rpId: string, credentialId: Uint8Array<ArrayBuffer>): void {
    this.sendCommand(
      packCredentialManagementRequest({
        subCommand: CREDENTIAL_MANAGEMENT_SUBCOMMAND.deleteCredential,
        subCommandParams: { rpId, credentialId },
      }),
    );
  }

  /**
   * Signal current user details
   * @see https://developer.mozilla.org/en-US/docs/Web/API/PublicKeyCredential/signalCurrentUserDetails_static
   */
  public signalCurrentUserDetails(options: CurrentUserDetailsOptions): void {
    const userId = decodeBase64Url(options.userId);

    // Create user object with updated information
    const user: PublicKeyCredentialUserEntity = {
      id: userId,
      name: options.name,
      displayName: options.displayName,
    };

    // Update user information using the credential management API
    this.handleAuthenticatorCall(() =>
      this.sendCommand(
        packCredentialManagementRequest({
          subCommand: CREDENTIAL_MANAGEMENT_SUBCOMMAND.updateUserInformation,
          subCommandParams: {
            rpId: options.rpId,
            user: user,
          },
        }),
      ),
    );
  }

  private getAssertion(
    request: AuthenticatorGetAssertionRequest,
    supportsHmacSecret: boolean,
    prf?: AuthenticationExtensionsPRFInputs,
  ) {
    const issue = (
      allowList: PublicKeyCredentialDescriptor[] | undefined,
      values?: AuthenticationExtensionsPRFValues,
    ) => {
      const salts = values && supportsHmacSecret ? prfValuesToSalts(values) : undefined;
      const command = packGetAssertionRequest({
        ...request,
        allowList,
        options: salts ? { ...request.options, uv: true } : request.options,
        extensions: salts ? { "hmac-secret": salts } : {},
      });
      const response = unpackGetAssertionResponse(this.sendCommand(command));
      return { ...response, credential: response.credential ?? (allowList?.length === 1 ? allowList[0] : undefined) };
    };
    const byCredential = prf?.evalByCredential;
    if (!byCredential || Object.keys(byCredential).length === 0) return issue(request.allowList, prf?.eval);
    const allowed = request.allowList;
    if (!allowed?.length) throw new DOMException("prf.evalByCredential requires allowCredentials", "NotSupportedError");
    const allowedIds = new Set(allowed.map(({ id }) => EncodeUtils.encodeBase64Url(id)));
    if (Object.keys(byCredential).some((key) => !key || !allowedIds.has(key))) {
      throw new DOMException("prf.evalByCredential contains a credential id not in allowCredentials", "SyntaxError");
    }
    // A CTAP request carries one set of salts. Try each allowed credential with its own inputs.
    for (const descriptor of allowed) {
      const id = EncodeUtils.encodeBase64Url(descriptor.id);
      const values = Object.hasOwn(byCredential, id) ? byCredential[id] : prf.eval;
      try {
        return issue([descriptor], values);
      } catch (error) {
        if (
          !(error instanceof AuthenticationEmulatorError && error.status === CTAP_STATUS_CODE.CTAP2_ERR_NO_CREDENTIALS)
        ) {
          throw error;
        }
      }
    }
    throw new AuthenticationEmulatorError(CTAP_STATUS_CODE.CTAP2_ERR_NO_CREDENTIALS);
  }

  /** @see https://developer.mozilla.org/en-US/docs/Web/API/CredentialsContainer/get */
  public get(
    origin: string,
    options: CredentialRequestOptions,
    relatedOrigins: string[] = [],
  ): RequestPublicKeyCredential {
    const publicKey = options.publicKey;
    if (!publicKey) throw new TypeError("PublicKeyCredentialRequestOptions are required");

    const rpId = new RpId(publicKey.rpId ?? new URL(origin).hostname);
    if (!rpId.validate(origin, relatedOrigins))
      throw new DOMException(`Invalid rpId: RP_ID=${rpId.value}, ORIGIN=${origin}`, "SecurityError");

    const clientData: CollectedClientData = {
      type: "webauthn.get",
      challenge: EncodeUtils.encodeBase64Url(publicKey.challenge),
      origin,
      crossOrigin: false,
    };

    const info = this.getCtapInfo();
    const userVerification = selectUserVerification(publicKey.userVerification, info.options?.uv, "NotAllowedError");
    const authenticatorResponse = this.handleAuthenticatorCall(() =>
      this.getAssertion(
        {
          rpId: rpId.value,
          clientDataHash: new Uint8Array(createHash("sha256").update(JSON.stringify(clientData)).digest()),
          allowList: publicKey.allowCredentials,
          options: toFido2RequestOptions(userVerification),
        },
        info.extensions?.includes("hmac-secret") === true,
        publicKey.extensions?.prf,
      ),
    );
    const responseId = authenticatorResponse.credential?.id;
    if (!responseId) throw new DOMException("Authenticator omitted the credential ID", "DataError");

    const authData = readVerifiedAuthData(authenticatorResponse.authData, userVerification);
    const rawId = EncodeUtils.bufferSourceToUint8Array(responseId);

    const publicKeyCredential: RequestPublicKeyCredential = {
      id: EncodeUtils.encodeBase64Url(rawId),
      type: "public-key",
      rawId: rawId.buffer,
      response: {
        clientDataJSON: EncodeUtils.strToUint8Array(JSON.stringify(clientData)).buffer,
        authenticatorData: authenticatorResponse.authData.buffer,
        signature: authenticatorResponse.signature.buffer,
        userHandle: authenticatorResponse.user
          ? EncodeUtils.bufferSourceToUint8Array(authenticatorResponse.user.id).buffer
          : null,
      },
      authenticatorAttachment: null,
      getClientExtensionResults: () => {
        const results: AuthenticationExtensionsClientOutputs = {
          credProps: { rk: authenticatorResponse.user !== undefined },
        };
        const hmacOutput = hmacSecretOutput(authData);
        if (hmacOutput instanceof Uint8Array) {
          results.prf = { results: hmacSecretToPrfResults(hmacOutput) };
        }
        return results;
      },
      toJSON: () => toAuthenticationResponseJSON(publicKeyCredential),
    };

    return publicKeyCredential;
  }

  /** @see https://developer.mozilla.org/ja/docs/Web/API/CredentialsContainer/create */
  public create(
    origin: string,
    options: CredentialCreationOptions,
    relatedOrigins: string[] = [],
  ): CreatePublicKeyCredential {
    if (!options.publicKey) throw new TypeError("PublicKeyCredentialCreationOptions are required");

    const rpId = new RpId(options.publicKey.rp.id ?? new URL(origin).hostname);
    if (!rpId.validate(origin, relatedOrigins))
      throw new DOMException(`Invalid rpId: RP_ID=${rpId.value}, ORIGIN=${origin}`, "SecurityError");

    const clientData: CollectedClientData = {
      challenge: EncodeUtils.encodeBase64Url(options.publicKey.challenge),
      origin,
      type: "webauthn.create",
      crossOrigin: false,
    };
    const clientDataJSON = JSON.stringify(clientData);

    const prf = options.publicKey.extensions?.prf;
    if (prf?.evalByCredential !== undefined) {
      throw new DOMException("prf.evalByCredential is not supported during credential creation", "NotSupportedError");
    }
    const info = this.getCtapInfo();
    const requestExtensions: Record<string, unknown> = {};
    const prfValues = info.extensions?.includes("hmac-secret-mc") ? prf?.eval : undefined;
    if (prf && info.extensions?.includes("hmac-secret")) requestExtensions["hmac-secret"] = true;
    if (prfValues) requestExtensions["hmac-secret-mc"] = prfValuesToSalts(prfValues);

    const supportsResidentKey = info.options?.rk === true;
    const selection = options.publicKey.authenticatorSelection;
    const userVerification = selectUserVerification(
      prfValues ? "required" : selection?.userVerification,
      info.options?.uv,
      "ConstraintError",
    );
    const authenticatorRequest = packMakeCredentialRequest({
      clientDataHash: EncodeUtils.bufferSourceToUint8Array(
        new Uint8Array(createHash("sha256").update(clientDataJSON).digest()),
      ),
      rp: { name: options.publicKey.rp.name, id: rpId.value },
      user: options.publicKey.user,
      pubKeyCredParams: options.publicKey.pubKeyCredParams.length
        ? options.publicKey.pubKeyCredParams
        : DEFAULT_REGISTRATION_ALGORITHMS.map((alg) => ({ type: "public-key", alg })),
      excludeList: options.publicKey.excludeCredentials,
      extensions: requestExtensions,
      options: toFido2CreateOptions({ ...selection, userVerification }, supportsResidentKey),
    });
    const authenticatorResponse = this.handleAuthenticatorCall(() =>
      unpackMakeCredentialResponse(this.sendCommand(authenticatorRequest)),
    );

    const authData = readVerifiedAuthData(authenticatorResponse.authData, userVerification);
    const attestedCredentialData = authData.attestedCredentialData as AttestedCredentialData;

    const attestationObject: AttestationObject = {
      fmt: "none",
      attStmt: {},
      authData,
    };

    const response: AuthenticatorAttestationResponse = {
      attestationObject: packAttestationObject(attestationObject).buffer,
      clientDataJSON: EncodeUtils.strToUint8Array(clientDataJSON).buffer,

      getAuthenticatorData: () => packAuthenticatorData(authData).buffer,
      getPublicKey: () => attestedCredentialData.credentialPublicKey.toDer().buffer,
      getPublicKeyAlgorithm: () => attestedCredentialData.credentialPublicKey.alg,
      getTransports: () => this.authenticator.params.transports,
    };

    const publicKeyCredential: CreatePublicKeyCredential = {
      id: EncodeUtils.encodeBase64Url(attestedCredentialData.credentialId),
      type: "public-key",
      rawId: attestedCredentialData.credentialId.buffer,
      response,
      authenticatorAttachment: null,
      getClientExtensionResults: () => {
        const results: AuthenticationExtensionsClientOutputs = { credProps: { rk: supportsResidentKey } };
        if (prf) {
          const hmacOutput = hmacSecretOutput(authData);
          if (hmacOutput instanceof Uint8Array) {
            results.prf = { enabled: true, results: hmacSecretToPrfResults(hmacOutput) };
          } else {
            results.prf = { enabled: hmacOutput === true };
          }
        }
        return results;
      },
      toJSON: () => toRegistrationResponseJSON(publicKeyCredential),
    };

    return publicKeyCredential;
  }
}

function selectUserVerification(
  requirement: UserVerificationRequirement | undefined,
  supported: boolean | undefined,
  unavailableError: "ConstraintError" | "NotAllowedError",
): UserVerificationRequirement {
  if (supported) return requirement ?? "preferred";
  if (requirement === "required")
    throw new DOMException("Authenticator does not support user verification", unavailableError);
  return "discouraged";
}

function hmacSecretOutput(data: AuthenticatorData) {
  return (data.extensions as { "hmac-secret"?: Uint8Array<ArrayBuffer> | boolean } | undefined)?.["hmac-secret"];
}

function readVerifiedAuthData(bytes: Uint8Array<ArrayBuffer>, userVerification: UserVerificationRequirement) {
  const data = unpackAuthenticatorData(bytes);
  if (!data.flags.userVerified && (userVerification === "required" || hmacSecretOutput(data) instanceof Uint8Array)) {
    throw new DOMException("Authenticator did not verify the user", "NotAllowedError");
  }
  return data;
}

// A PRF input maps to a CTAP hmac-secret salt as SHA-256("WebAuthn PRF" || 0x00 || input).
function prfInputToSalt(input: BufferSource): Uint8Array<ArrayBuffer> {
  const inputBytes = EncodeUtils.bufferSourceToUint8Array(input);
  const data = new Uint8Array(PRF_SALT_PREFIX.length + 1 + inputBytes.length);
  data.set(PRF_SALT_PREFIX, 0);
  data.set(inputBytes, PRF_SALT_PREFIX.length + 1);
  return new Uint8Array(createHash("sha256").update(data).digest());
}

function prfValuesToSalts(values: AuthenticationExtensionsPRFValues): Uint8Array<ArrayBuffer> {
  const first = prfInputToSalt(values.first);
  let salts = first;

  if (values.second) {
    const second = prfInputToSalt(values.second);
    salts = new Uint8Array(first.length + second.length);
    salts.set(first, 0);
    salts.set(second, first.length);
  }
  return salts;
}

function hmacSecretToPrfResults(output: Uint8Array<ArrayBuffer>): AuthenticationExtensionsPRFValues {
  if (output.length === PRF_OUTPUT_LENGTH) {
    return { first: output.slice(0, PRF_OUTPUT_LENGTH).buffer };
  }
  return {
    first: output.slice(0, PRF_OUTPUT_LENGTH).buffer,
    second: output.slice(PRF_OUTPUT_LENGTH, 2 * PRF_OUTPUT_LENGTH).buffer,
  };
}
