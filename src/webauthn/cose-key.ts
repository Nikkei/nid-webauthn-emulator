import crypto, { type KeyObject } from "node:crypto";
import EncodeUtils from "../libs/encode-utils";

// Key parameters shared by credential generation and COSE public key import.
export const credentialKeyParameters = {
  [-7]: { type: "ec", curve: { name: "P-256", id: 1, coordinateLength: 32 } },
  [-35]: { type: "ec", curve: { name: "P-384", id: 2, coordinateLength: 48 } },
  [-36]: { type: "ec", curve: { name: "P-521", id: 3, coordinateLength: 66 } },
  [-257]: { type: "rsa", jwkAlgorithm: "RS256" },
  [-258]: { type: "rsa", jwkAlgorithm: "RS384" },
  [-259]: { type: "rsa", jwkAlgorithm: "RS512" },
  [-8]: { type: "ed25519" },
} as const;

export type SupportedAlgorithm = keyof typeof credentialKeyParameters;

export const ecCurves = {
  [-7]: credentialKeyParameters[-7].curve,
  [-35]: credentialKeyParameters[-35].curve,
  [-36]: credentialKeyParameters[-36].curve,
} as const;

export const signatureDigests = {
  [-7]: "sha256",
  [-35]: "sha384",
  [-36]: "sha512",
  [-257]: "sha256",
  [-258]: "sha384",
  [-259]: "sha512",
  [-8]: null,
} as const satisfies Record<SupportedAlgorithm, string | null>;

const rsaAlgorithms = {
  [-257]: credentialKeyParameters[-257].jwkAlgorithm,
  [-258]: credentialKeyParameters[-258].jwkAlgorithm,
  [-259]: credentialKeyParameters[-259].jwkAlgorithm,
} as const;
export type RsaAlgorithm = keyof typeof rsaAlgorithms;
export function isRsaAlgorithm(alg: number): alg is RsaAlgorithm {
  return Object.hasOwn(rsaAlgorithms, alg);
}

/** @see https://www.w3.org/TR/webauthn/#sctn-encoded-credPubKey-examples */
export abstract class CoseKey {
  constructor(
    public kty: number,
    public alg: number,
  ) {}

  public abstract toBytes(): Uint8Array<ArrayBuffer>;

  public abstract toJwk(): JsonWebKey;

  public toKeyObject(): KeyObject {
    return crypto.createPublicKey({ format: "jwk", key: this.toJwk() });
  }

  /** Import a key using the COSE algorithm selected for the credential. */
  public static fromKeyObject(keyObject: KeyObject, algorithm: SupportedAlgorithm): CoseKey {
    const parameters = credentialKeyParameters[algorithm];
    if (!parameters) throw new TypeError(`Unsupported COSE algorithm ${algorithm}`);
    if (keyObject.asymmetricKeyType !== parameters.type) {
      throw new TypeError(`COSE algorithm ${algorithm} requires a key of type ${parameters.type}`);
    }

    const jwk = keyObject.export({ format: "jwk" });
    if (parameters.type === "rsa") jwk.alg = parameters.jwkAlgorithm;
    if (parameters.type === "ec" && jwk.crv !== parameters.curve.name) {
      throw new TypeError(`Curve ${jwk.crv} is incompatible with COSE algorithm ${algorithm}`);
    }
    return CoseKey.fromJwk(jwk);
  }

  public toDer(): Uint8Array<ArrayBuffer> {
    return new Uint8Array(this.toKeyObject().export({ format: "der", type: "spki" }));
  }

  /** Import an SPKI public key with the same algorithm selection as fromKeyObject. */
  public static fromDer(der: Uint8Array<ArrayBuffer>, algorithm: SupportedAlgorithm): CoseKey {
    return CoseKey.fromKeyObject(
      crypto.createPublicKey({ format: "der", type: "spki", key: Buffer.from(der) }),
      algorithm,
    );
  }

  public equals(other: CoseKey): boolean {
    return this.toKeyObject().equals(other.toKeyObject());
  }

  public static fromBytes(bytes: Uint8Array<ArrayBuffer>): CoseKey {
    return CoseKey.fromDecoded(EncodeUtils.decodeCbor<Record<number, unknown>>(bytes));
  }

  public static fromDecoded(coseKey: Record<number, unknown>): CoseKey {
    const algorithm = coseKey[3];
    switch (algorithm) {
      case -7:
      case -35:
      case -36:
        return new CoseKeyEC(algorithm, coseKey[-2] as Uint8Array<ArrayBuffer>, coseKey[-3] as Uint8Array<ArrayBuffer>);
      case -8:
        return new CoseKeyEd25519(coseKey[-2] as Uint8Array<ArrayBuffer>);
      case -257:
      case -258:
      case -259:
        return new CoseKeyRSA(
          algorithm,
          coseKey[-1] as Uint8Array<ArrayBuffer>,
          coseKey[-2] as Uint8Array<ArrayBuffer>,
        );
      default:
        throw new Error("Not supported key type");
    }
  }

  public static fromJwk(jwk: JsonWebKey): CoseKey {
    for (const [alg, curve] of Object.entries(ecCurves)) {
      if (jwk.crv !== curve.name) continue;
      return new CoseKeyEC(
        Number(alg) as keyof typeof ecCurves,
        EncodeUtils.decodeBase64Url(jwk.x as string),
        EncodeUtils.decodeBase64Url(jwk.y as string),
      );
    }
    if (jwk.crv === "Ed25519") return CoseKeyEd25519.fromJwk(jwk);
    if (jwk.kty === "RSA") return CoseKeyRSA.fromJwk(jwk);
    throw new Error("Not supported key type");
  }
}

class CoseKeyEC extends CoseKey {
  constructor(
    readonly algorithm: keyof typeof ecCurves,
    public x: Uint8Array<ArrayBuffer>,
    public y: Uint8Array<ArrayBuffer>,
  ) {
    super(2, algorithm);
  }

  public toBytes(): Uint8Array<ArrayBuffer> {
    const coseKey = {
      1: this.kty,
      3: this.alg,
      [-1]: ecCurves[this.algorithm].id,
      [-2]: this.x,
      [-3]: this.y,
    };
    return EncodeUtils.encodeCbor(coseKey);
  }

  public toJwk(): JsonWebKey {
    return {
      kty: "EC",
      crv: ecCurves[this.algorithm].name,
      x: EncodeUtils.encodeBase64Url(this.x),
      y: EncodeUtils.encodeBase64Url(this.y),
    };
  }
}

class CoseKeyEd25519 extends CoseKey {
  constructor(public x: Uint8Array<ArrayBuffer>) {
    super(1, -8);
  }

  public toBytes(): Uint8Array<ArrayBuffer> {
    const coseKey = {
      1: this.kty,
      3: this.alg,
      [-1]: 6,
      [-2]: this.x,
    };
    return EncodeUtils.encodeCbor(coseKey);
  }

  public toJwk(): JsonWebKey {
    return {
      kty: "OKP",
      crv: "Ed25519",
      x: EncodeUtils.encodeBase64Url(this.x),
    };
  }

  public static fromJwk(jwk: JsonWebKey): CoseKeyEd25519 {
    return new CoseKeyEd25519(EncodeUtils.decodeBase64Url(jwk.x as string));
  }
}

class CoseKeyRSA extends CoseKey {
  constructor(
    algorithm: RsaAlgorithm,
    public n: Uint8Array<ArrayBuffer>,
    public e: Uint8Array<ArrayBuffer>,
  ) {
    super(3, algorithm);
  }

  public toBytes(): Uint8Array<ArrayBuffer> {
    const coseKey = {
      1: this.kty,
      3: this.alg,
      [-1]: this.n,
      [-2]: this.e,
    };
    return EncodeUtils.encodeCbor(coseKey);
  }

  public toJwk(): JsonWebKey {
    return {
      kty: "RSA",
      ...(this.alg === -257 ? {} : { alg: rsaAlgorithms[this.alg as RsaAlgorithm] }),
      n: EncodeUtils.encodeBase64Url(this.n),
      e: EncodeUtils.encodeBase64Url(this.e),
    };
  }

  public static fromJwk(jwk: JsonWebKey): CoseKeyRSA {
    const algorithm = jwk.alg ?? "RS256";
    const entry = Object.entries(rsaAlgorithms).find(([, name]) => name === algorithm);
    if (!entry) throw new Error("Not supported RSA algorithm");
    return new CoseKeyRSA(
      Number(entry[0]) as RsaAlgorithm,
      EncodeUtils.decodeBase64Url(jwk.n as string),
      EncodeUtils.decodeBase64Url(jwk.e as string),
    );
  }
}
