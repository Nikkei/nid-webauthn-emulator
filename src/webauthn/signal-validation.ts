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
