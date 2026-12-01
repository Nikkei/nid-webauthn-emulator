// This function also runs inside the injected browser script. Keep it self-contained.
export function validateSignalRpId(origin: string, rpId: string): void {
  const reject = () => new DOMException("Invalid RP ID for the calling origin", "SecurityError");
  if (typeof rpId !== "string" || !rpId || /[\\/:%@?#\s]/u.test(rpId)) throw reject();

  let caller: URL;
  let domain: string;
  try {
    caller = new URL(origin);
    domain = new URL(`https://${rpId}`).hostname.replace(/\.$/, "");
  } catch {
    throw reject();
  }

  const hostname = caller.hostname.replace(/\.$/, "");
  const local = hostname === "localhost" || hostname.endsWith(".localhost");
  if (caller.protocol !== "https:" && !(caller.protocol === "http:" && local)) throw reject();
  // Match the emulator's hostname policy for parent RP IDs and localhost.
  if (domain !== "localhost" && (!domain.includes(".") || /^[\d.]+$/.test(domain))) throw reject();
  if (hostname !== domain && !hostname.endsWith(`.${domain}`)) throw reject();
}

export function validatedAcceptedCredentials(options: AllAcceptedCredentialsOptions): AllAcceptedCredentialsOptions {
  const { rpId, userId, allAcceptedCredentialIds } = options;
  function validateId(id: string): void {
    if (typeof id !== "string" || /[^A-Za-z0-9_-]/u.test(id) || id.length % 4 === 1) {
      throw new TypeError("Expected an unpadded base64url ID");
    }
    const base64 = id.replace(/-/g, "+").replace(/_/g, "/");
    if (btoa(atob(base64)).replace(/=+$/, "") !== base64) throw new TypeError("Expected a canonical base64url ID");
  }

  validateId(userId);
  if (!Array.isArray(allAcceptedCredentialIds)) throw new TypeError("Expected an array of accepted credential IDs");
  const ids = [...allAcceptedCredentialIds];
  for (const id of ids) validateId(id);
  return { rpId, userId, allAcceptedCredentialIds: ids };
}
