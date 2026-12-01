import { AuthenticatorEmulator } from "../authenticator/authenticator-emulator";
import { validateSignalRpId } from "../webauthn/signal-validation";
import { WebAuthnEmulator } from "../webauthn/webauthn-emulator";
import {
  encodeBase64Url,
  parseCreationOptionsFromJSON,
  parseRequestOptionsFromJSON,
} from "../webauthn/webauthn-model-json";

type PasskeysEmulatorParams = {
  origin?: string;
  autofill?: boolean;
  creationException?: string;
  requestException?: string;
  rpId?: string;
};

const createInteraction = (exception?: string) =>
  exception
    ? () => {
        throw new DOMException("test", exception);
      }
    : undefined;

const addTestPasskey = (emulator: WebAuthnEmulator, origin: string, userId: string, rpId = "localhost") => {
  const creationOption: PublicKeyCredentialCreationOptionsJSON = {
    challenge: "EA3d-yrkJAfNWICZ7It5ErO0XngxTe32L0t8IjEj9r8",
    rp: { name: "Test RP", id: rpId },
    user: {
      id: encodeBase64Url(Buffer.from(userId)),
      name: "test",
      displayName: "",
    },
    pubKeyCredParams: [
      { alg: -8, type: "public-key" },
      { alg: -7, type: "public-key" },
      { alg: -257, type: "public-key" },
    ],
  };
  return emulator.createJSON(origin, creationOption);
};

export const createPasskeysEmulator = (params?: PasskeysEmulatorParams) => {
  const authenticator = new AuthenticatorEmulator({
    userMakeCredentialInteraction: createInteraction(params?.creationException),
    userGetAssertionInteraction: createInteraction(params?.requestException),
  });

  const instance = new WebAuthnEmulator(authenticator);
  const origin = params?.origin ?? "http://localhost";

  function validateSignal<T extends { rpId: string }>(options: T): T {
    const signal = { ...options, rpId: options.rpId };
    validateSignalRpId(origin, signal.rpId);
    return signal;
  }

  const publicKeyCredentials = {
    isConditionalMediationAvailable: async () => Promise.resolve(params?.autofill ?? true),
    signalUnknownCredential: async (options: UnknownCredentialOptions) =>
      instance.signalUnknownCredential(validateSignal(options)),
    signalAllAcceptedCredentials: async (options: AllAcceptedCredentialsOptions) =>
      instance.signalAllAcceptedCredentials(validateSignal(options)),
    signalCurrentUserDetails: async (options: CurrentUserDetailsOptions) =>
      instance.signalCurrentUserDetails(validateSignal(options)),
    getClientCapabilities: async (): Promise<PublicKeyCredentialClientCapabilities> => ({
      conditionalCreate: true,
      conditionalGet: params?.autofill ?? true,
      "extension:credProps": true,
      "extension:prf": true,
      hybridTransport: false,
      passkeyPlatformAuthenticator: true,
      relatedOrigins: false,
      signalAllAcceptedCredentials: true,
      signalCurrentUserDetails: true,
      signalUnknownCredential: true,
      userVerifyingPlatformAuthenticator: true,
    }),
    isUserVerifyingPlatformAuthenticatorAvailable: async () => true,
    parseCreationOptionsFromJSON: parseCreationOptionsFromJSON,
    parseRequestOptionsFromJSON: parseRequestOptionsFromJSON,
  } as unknown as typeof PublicKeyCredential & {
    signalUnknownCredential(options: UnknownCredentialOptions): Promise<void>;
    signalAllAcceptedCredentials(options: AllAcceptedCredentialsOptions): Promise<void>;
    signalCurrentUserDetails(options: CurrentUserDetailsOptions): Promise<void>;
    isConditionalMediationAvailable?(): Promise<boolean>;
  };

  const credentialsContainer = {
    get: async (options: CredentialRequestOptions) => instance.get(origin, options ?? {}),
    create: async (options: CredentialCreationOptions) => instance.create(origin, options ?? {}),
  } as unknown as CredentialsContainer;

  const addPasskey = (userId: string) => addTestPasskey(instance, origin, userId, params?.rpId);

  return {
    instance,
    addPasskey,
    methods: {
      credentialsContainer,
      publicKeyCredentials,
    },
  };
};
