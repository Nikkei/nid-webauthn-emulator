import { createPrivateKey, type KeyObject } from "node:crypto";

// Store the RSA components needed to restore a PKCS#8 key within WebAuthn's credential ID limit.
export type CompactRsaPrivateKey = {
  e: Uint8Array;
  d: Uint8Array;
  p: Uint8Array;
  q: Uint8Array;
  qi: Uint8Array;
};

export function compactRsaPrivateKey(key: KeyObject): CompactRsaPrivateKey {
  const { e, d, p, q, qi } = key.export({ format: "jwk" });
  if (!e || !d || !p || !q || !qi) throw new TypeError("Expected a two-prime RSA private key");
  return {
    e: Buffer.from(e, "base64url"),
    d: Buffer.from(d, "base64url"),
    p: Buffer.from(p, "base64url"),
    q: Buffer.from(q, "base64url"),
    qi: Buffer.from(qi, "base64url"),
  };
}

function unsignedInteger(bytes: Uint8Array): bigint {
  return BigInt(`0x${Buffer.from(bytes).toString("hex")}`);
}

function toBase64UrlInteger(value: bigint): string {
  const hex = value.toString(16);
  return Buffer.from(hex.length % 2 === 0 ? hex : `0${hex}`, "hex").toString("base64url");
}

export function restoreRsaPrivateKey(key: CompactRsaPrivateKey): Uint8Array<ArrayBuffer> {
  const p = unsignedInteger(key.p);
  const q = unsignedInteger(key.q);
  const d = unsignedInteger(key.d);
  const restored = createPrivateKey({
    format: "jwk",
    key: {
      kty: "RSA",
      n: toBase64UrlInteger(p * q),
      e: Buffer.from(key.e).toString("base64url"),
      d: Buffer.from(key.d).toString("base64url"),
      p: Buffer.from(key.p).toString("base64url"),
      q: Buffer.from(key.q).toString("base64url"),
      dp: toBase64UrlInteger(d % (p - 1n)),
      dq: toBase64UrlInteger(d % (q - 1n)),
      qi: Buffer.from(key.qi).toString("base64url"),
    },
  });
  return new Uint8Array(restored.export({ format: "der", type: "pkcs8" }));
}
