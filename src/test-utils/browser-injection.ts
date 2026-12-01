import { validatedAcceptedCredentials, validateSignalRpId } from "../webauthn/signal-validation";
import * as Model from "../webauthn/webauthn-model-json";

export const WebAuthnEmulatorGet = "webAuthnEmulatorGet";
export const WebAuthnEmulatorCreate = "webAuthnEmulatorCreate";
export const WebAuthnEmulatorSignalUnknownCredential = "webAuthnEmulatorSignalUnknownCredential";
export const WebAuthnEmulatorSignalAllAcceptedCredentials = "webAuthnEmulatorSignalAllAcceptedCredentials";
export const WebAuthnEmulatorSignalCurrentUserDetails = "webAuthnEmulatorSignalCurrentUserDetails";

const webAuthnModelExports = Object.values(Model)
  .map((m) => m.toString())
  .join("\n  ");

export const HookWebAuthnApis = `
(function () {
  ${webAuthnModelExports}
  ${validateSignalRpId.toString()}
  ${validatedAcceptedCredentials.toString()}

  window.navigator.credentials.create = async (options) => {
    if (!options.publicKey) return undefined;
    const optionsJSON = toCreationOptionsJSON(options.publicKey);
    const responseJSON = await window.${WebAuthnEmulatorCreate}(optionsJSON);
    return parseRegistrationResponseFromJSON(responseJSON);
  }

  window.navigator.credentials.get = async (options) => {
    if (!options.publicKey) return undefined;
    const optionsJSON = toRequestOptionsJSON(options.publicKey);
    const responseJSON = await window.${WebAuthnEmulatorGet}(optionsJSON);
    return parseAuthenticationResponseFromJSON(responseJSON);
  }
  
  PublicKeyCredential.isConditionalMediationAvailable = async () => true;

  PublicKeyCredential.getClientCapabilities = async () => ({
    conditionalCreate: true,
    conditionalGet: await PublicKeyCredential.isConditionalMediationAvailable(),
    "extension:credProps": true,
    "extension:prf": true,
    hybridTransport: false,
    signalAllAcceptedCredentials: typeof window.${WebAuthnEmulatorSignalAllAcceptedCredentials} === "function",
    signalCurrentUserDetails: typeof window.${WebAuthnEmulatorSignalCurrentUserDetails} === "function",
    signalUnknownCredential: typeof window.${WebAuthnEmulatorSignalUnknownCredential} === "function",
  });
  
  PublicKeyCredential.signalUnknownCredential = async (options) => {
    if (!options || !options.credentialId) return;
    const { rpId, credentialId } = options;
    validateSignalRpId(window.origin, rpId);
    await window.${WebAuthnEmulatorSignalUnknownCredential}({ rpId, credentialId });
  }

  PublicKeyCredential.signalAllAcceptedCredentials = async (options) => {
    const signal = validatedAcceptedCredentials(options);
    validateSignalRpId(window.origin, signal.rpId);
    await window.${WebAuthnEmulatorSignalAllAcceptedCredentials}(signal);
  }

  PublicKeyCredential.signalCurrentUserDetails = async (options) => {
    if (!options || !options.userId) return;
    const { rpId, userId, name, displayName } = options;
    validateSignalRpId(window.origin, rpId);
    await window.${WebAuthnEmulatorSignalCurrentUserDetails}({ rpId, userId, name, displayName });
  }
})();
`;
