import { createHash } from "node:crypto";
import { isIP } from "node:net";
import type { AuthenticatorInteractionOptions, AuthenticatorOptions } from "../authenticator/ctap-model";
import EncodeUtils from "../libs/encode-utils";
import { CoseKey } from "./cose-key";

export class RpId {
  constructor(public readonly value: string) {}

  public get hash(): Uint8Array<ArrayBuffer> {
    return new Uint8Array(createHash("sha256").update(this.value).digest());
  }

  /** Matches hostnames without Public Suffix List validation. */
  public validate(origin: string, relatedOrigins: string[] = []): boolean {
    const hostname = parseHostname(origin);
    if (!hostname) return false;

    return [this.value, ...relatedOrigins].some((expectedOrigin) => {
      const expectedHostname = parseHostname(expectedOrigin);
      return Boolean(expectedHostname && (hostname === expectedHostname || hostname.endsWith(`.${expectedHostname}`)));
    });
  }
}

function parseHostname(value: string): string | undefined {
  try {
    const hostname = new URL(value.includes("://") ? value : `https://${value}`).hostname.replace(/\.$/, "");
    if (isIP(hostname) || hostname.startsWith("[")) return undefined;
    return hostname === "localhost" || hostname.includes(".") ? hostname : undefined;
  } catch {
    return undefined;
  }
}

/** @see https://www.w3.org/TR/webauthn-3/#public-key-credential-source */
export type PublicKeyCredentialSource = {
  type: "public-key";
  id: Uint8Array<ArrayBuffer>;
  privateKey: Uint8Array<ArrayBuffer>;
  rpId: RpId;
  userHandle?: Uint8Array<ArrayBuffer>;
  // Per-credential 32 byte secret for PRF extension (CTAP2 hmac-secret)
  credRandom?: Uint8Array<ArrayBuffer>;
};

/** @see https://www.w3.org/TR/webauthn-3/#sctn-attested-credential-data */
export type AttestedCredentialData = {
  aaguid: Uint8Array<ArrayBuffer>;
  credentialId: Uint8Array<ArrayBuffer>;
  credentialPublicKey: CoseKey;
};

/** @see https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data */
export type AuthenticatorData = {
  rpIdHash: Uint8Array<ArrayBuffer>;
  flags: {
    userPresent?: boolean;
    userVerified?: boolean;
    backupEligibility?: boolean;
    backupState?: boolean;
    attestedCredentialData?: boolean;
    extensionData?: boolean;
  };
  signCount: number;
  attestedCredentialData?: AttestedCredentialData;
  extensions?: object;
};

/** @see https://www.w3.org/TR/webauthn-3/#attestation-object */
export type AttestationObject = {
  fmt: string;
  attStmt: object;
  authData: AuthenticatorData;
};

/** @see https://www.w3.org/TR/webauthn-3/#dictionary-client-data */
export type CollectedClientData = {
  type: "webauthn.get" | "webauthn.create";
  challenge: string;
  origin: string;
  crossOrigin: boolean;
};

export function packAttestationObject(attestationObject: AttestationObject): Uint8Array<ArrayBuffer> {
  return EncodeUtils.encodeCbor({
    fmt: attestationObject.fmt,
    attStmt: attestationObject.attStmt,
    authData: packAuthenticatorData(attestationObject.authData),
  });
}

export function packAuthenticatorData(authData: AuthenticatorData): Uint8Array<ArrayBuffer> {
  const ret: Array<number> = [];
  const cred = authData.attestedCredentialData;
  const extensions =
    authData.extensions && Object.keys(authData.extensions).length > 0 ? authData.extensions : undefined;
  ret.push(...authData.rpIdHash);
  ret.push(
    packAuthenticatorDataFlags({
      ...authData.flags,
      attestedCredentialData: Boolean(cred),
      extensionData: Boolean(extensions),
    }),
  );
  ret.push(...packSignCount(authData.signCount));
  if (cred) ret.push(...packAttestedCredentialData(cred));
  if (extensions) ret.push(...EncodeUtils.encodeCbor(extensions));
  return new Uint8Array(ret);
}

function packSignCount(signCount: number): Uint8Array<ArrayBuffer> {
  const ret = new ArrayBuffer(4);
  const view = new DataView(ret);
  view.setUint32(0, signCount, false);
  return new Uint8Array(ret);
}

function packAttestedCredentialData(attestedCredentialData: AttestedCredentialData): Uint8Array<ArrayBuffer> {
  const ret: Array<number> = [];
  const rawId = attestedCredentialData.credentialId;
  const credentialIdLength = [rawId.length >> 8, rawId.length & 0xff];

  ret.push(...attestedCredentialData.aaguid);
  ret.push(...credentialIdLength);
  ret.push(...rawId);
  ret.push(...attestedCredentialData.credentialPublicKey.toBytes());
  return new Uint8Array(ret);
}

function packAuthenticatorDataFlags(flags: AuthenticatorData["flags"]): number {
  return (
    (flags.userPresent ? 1 << 0 : 0) |
    (flags.userVerified ? 1 << 2 : 0) |
    (flags.backupEligibility ? 1 << 3 : 0) |
    (flags.backupState ? 1 << 4 : 0) |
    (flags.attestedCredentialData ? 1 << 6 : 0) |
    (flags.extensionData ? 1 << 7 : 0)
  );
}

export function unpackAttestationObject(attestationObject: Uint8Array<ArrayBuffer>): AttestationObject {
  const { fmt, attStmt, authData } = EncodeUtils.decodeCbor<{
    fmt: string;
    attStmt: object;
    authData: Uint8Array<ArrayBuffer>;
  }>(attestationObject);
  return {
    fmt,
    attStmt,
    authData: unpackAuthenticatorData(authData),
  };
}

export function unpackAuthenticatorData(authData: Uint8Array<ArrayBuffer>): AuthenticatorData {
  const rpIdHash = authData.slice(0, 32);
  const flags = unpackAuthenticatorDataFlags(authData[32]);
  const signCount = new DataView(authData.buffer, authData.byteOffset, authData.byteLength).getUint32(33);

  let offset = 37;
  let attestedCredentialData: AttestedCredentialData | undefined;
  if (flags.attestedCredentialData) {
    const unpacked = unpackAttestedCredentialData(authData.slice(offset));
    attestedCredentialData = unpacked.attestedCredentialData;
    offset += unpacked.length;
  }

  let extensions: object | undefined;
  if (flags.extensionData) {
    extensions = EncodeUtils.decodeCbor(authData.slice(offset));
  }

  return { rpIdHash, flags, signCount, attestedCredentialData, extensions };
}

function unpackAttestedCredentialData(data: Uint8Array<ArrayBuffer>): {
  attestedCredentialData: AttestedCredentialData;
  length: number;
} {
  const aaguid = data.slice(0, 16);
  const credentialIdLength = (data[16] << 8) | data[17];
  const credentialId = data.slice(18, 18 + credentialIdLength);
  const { value, remainder } = EncodeUtils.decodeCborWithRemainder<Record<number, unknown>>(
    data.slice(18 + credentialIdLength),
  );
  const credentialPublicKey = CoseKey.fromDecoded(value);
  return {
    attestedCredentialData: { aaguid, credentialId, credentialPublicKey },
    length: data.length - remainder.length,
  };
}

function unpackAuthenticatorDataFlags(flags: number): AuthenticatorData["flags"] {
  return {
    userPresent: Boolean(flags & (1 << 0)),
    userVerified: Boolean(flags & (1 << 2)),
    backupEligibility: Boolean(flags & (1 << 3)),
    backupState: Boolean(flags & (1 << 4)),
    attestedCredentialData: Boolean(flags & (1 << 6)),
    extensionData: Boolean(flags & (1 << 7)),
  };
}

export type PublicKeyCredentialSourceJSON = {
  type: "public-key";
  id: string;
  privateKey: string;
  rpId: string;
  userHandle?: string;
  credRandom?: string;
};

export function toPublickeyCredentialSourceJSON(
  credentialSource: PublicKeyCredentialSource,
): PublicKeyCredentialSourceJSON {
  return {
    type: "public-key",
    id: EncodeUtils.encodeBase64Url(credentialSource.id),
    privateKey: EncodeUtils.encodeBase64Url(credentialSource.privateKey),
    rpId: credentialSource.rpId.value,
    userHandle: credentialSource.userHandle ? EncodeUtils.encodeBase64Url(credentialSource.userHandle) : undefined,
    credRandom: credentialSource.credRandom ? EncodeUtils.encodeBase64Url(credentialSource.credRandom) : undefined,
  };
}

export function parsePublicKeyCredentialSourceFromJSON(json: PublicKeyCredentialSourceJSON): PublicKeyCredentialSource {
  return {
    type: "public-key",
    id: EncodeUtils.decodeBase64Url(json.id),
    privateKey: EncodeUtils.decodeBase64Url(json.privateKey),
    rpId: new RpId(json.rpId),
    userHandle: json.userHandle ? EncodeUtils.decodeBase64Url(json.userHandle) : undefined,
    credRandom: json.credRandom ? EncodeUtils.decodeBase64Url(json.credRandom) : undefined,
  };
}

/** @see https://www.w3.org/TR/webauthn-3/#CreateCred-async-loop */
export function toFido2CreateOptions(
  criteria?: AuthenticatorSelectionCriteria,
  supportsResidentKey = true,
): AuthenticatorOptions {
  let requireResidentKey = false;
  let userVerification = false;

  if (criteria) {
    if (criteria.residentKey) {
      if (criteria.residentKey === "required") {
        requireResidentKey = true;
      } else if (criteria.residentKey === "preferred") {
        requireResidentKey = supportsResidentKey;
      } else if (criteria.residentKey === "discouraged") {
        requireResidentKey = false;
      }
    } else {
      requireResidentKey = !!criteria.requireResidentKey;
    }

    if (criteria.userVerification === "required") {
      userVerification = true;
    } else if (criteria.userVerification === "preferred") {
      userVerification = true;
    } else if (criteria.userVerification === "discouraged") {
      userVerification = false;
    }
  }

  return {
    rk: requireResidentKey,
    uv: userVerification,
    up: true,
  };
}

/** @see https://www.w3.org/TR/webauthn-3/#sctn-issuing-cred-request-to-authenticator */
export function toFido2RequestOptions(require?: UserVerificationRequirement): AuthenticatorInteractionOptions {
  let userVerification: boolean;

  if (require === "required") {
    userVerification = true;
  } else if (require === "preferred") {
    userVerification = true;
  } else if (require === "discouraged") {
    userVerification = false;
  } else {
    userVerification = false;
  }

  return {
    uv: userVerification,
    up: true,
  };
}
