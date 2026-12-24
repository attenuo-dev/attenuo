import { AttenuoError } from "./errors.js";

/** Decode base64url. Padding is refused; unused bits that are set are not. */
export function b64urlDecode(part: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(part)) throw new AttenuoError("not base64url");
  const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Strict unpadded base64url: no padding, no stray characters, no non-zero trailing bits. */
export function b64urlStrict(text: string): Uint8Array | undefined {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return undefined;
  let raw: Uint8Array;
  try {
    raw = b64urlDecode(text);
  } catch {
    return undefined;
  }
  let binary = "";
  for (const b of raw) binary += String.fromCharCode(b);
  const again = btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return again === text ? raw : undefined;
}
