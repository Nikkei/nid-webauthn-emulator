import {
  HookWebAuthnApis,
  WebAuthnEmulatorCreate,
  WebAuthnEmulatorGet,
  WebAuthnEmulatorSignalAllAcceptedCredentials,
  WebAuthnEmulatorSignalCurrentUserDetails,
  WebAuthnEmulatorSignalUnknownCredential,
} from "./test-utils/browser-injection";
import { WebAuthnEmulator } from "./webauthn/webauthn-emulator";

export default WebAuthnEmulator;

export * from "./authenticator/authenticator-emulator";
export * from "./authenticator/ctap-model";
export * from "./repository/credentials-file-repository";
export * from "./repository/credentials-memory-repository";
export * from "./repository/credentials-repository";
export * from "./test-utils/unit-test";
export {
  CoseKey,
  ecCurves,
  isRsaAlgorithm,
  type RsaAlgorithm,
  type SupportedAlgorithm,
  signatureDigests,
} from "./webauthn/cose-key";
export * from "./webauthn/webauthn-emulator";
export * from "./webauthn/webauthn-model";
export * from "./webauthn/webauthn-model-json";
export * from "./webauthn/webauthn-verifier";

export const BrowserInjection = {
  WebAuthnEmulatorGet,
  WebAuthnEmulatorCreate,
  WebAuthnEmulatorSignalAllAcceptedCredentials,
  WebAuthnEmulatorSignalCurrentUserDetails,
  WebAuthnEmulatorSignalUnknownCredential,
  HookWebAuthnApis,
};
