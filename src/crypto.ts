import { bytesToBase64 } from "./redact.js";

const encoder = new TextEncoder();

export interface SecretCryptoOptions {
  /** HKDF `info` label for `pq1:` key derivation (defaults to `"vault-pq1-aes256gcm"`). */
  hkdfInfo?: string;
  /** Optional prefix used when decrypting legacy `v1:<iv>:<cipher>` payloads. */
  legacyV1Prefix?: string;
}

const DEFAULT_HKDF_INFO = "vault-pq1-aes256gcm";
const DEFAULT_LEGACY_V1_PREFIX = "vault-v1:";

const fromBase64 = (b64: string): Uint8Array<ArrayBuffer> => {
  const bin = atob(b64);
  const buf = new ArrayBuffer(bin.length);
  const out = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
  return out;
};

const deriveHkdfAes256Key = async (
  masterSecret: string,
  salt: Uint8Array<ArrayBuffer>,
  hkdfInfo: string,
): Promise<CryptoKey> => {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    encoder.encode(masterSecret),
    "HKDF",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt,
      info: encoder.encode(hkdfInfo),
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
};

const deriveLegacyV1Key = async (
  masterSecret: string,
  legacyV1Prefix: string,
): Promise<CryptoKey> => {
  const keyBytes = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(`${legacyV1Prefix}${masterSecret}`),
  );
  return crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
};

/** Encrypt a plaintext secret using per-secret HKDF-SHA-256 + AES-256-GCM (`pq1:<salt>:<iv>:<cipher>`). */
export const encryptSecretValue = async (
  masterSecret: string,
  plaintext: string,
  options: Pick<SecretCryptoOptions, "hkdfInfo"> = {},
): Promise<string> => {
  const salt = new Uint8Array(new ArrayBuffer(16));
  crypto.getRandomValues(salt);

  const iv = new Uint8Array(new ArrayBuffer(12));
  crypto.getRandomValues(iv);

  const key = await deriveHkdfAes256Key(
    masterSecret,
    salt,
    options.hkdfInfo ?? DEFAULT_HKDF_INFO,
  );
  const cipherBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    encoder.encode(plaintext),
  );
  return `pq1:${bytesToBase64(salt)}:${bytesToBase64(iv)}:${bytesToBase64(new Uint8Array(cipherBuf))}`;
};

/** Decrypt a `pq1:` (or legacy `v1:`) secret ciphertext using Web Crypto. */
export const decryptSecretValue = async (
  masterSecret: string,
  ciphertext: string,
  options: SecretCryptoOptions = {},
): Promise<string> => {
  const parts = ciphertext.split(":");
  if (parts[0] === "pq1" && parts.length === 4) {
    const salt = fromBase64(parts[1]);
    const iv = fromBase64(parts[2]);
    const data = fromBase64(parts[3]);
    const key = await deriveHkdfAes256Key(
      masterSecret,
      salt,
      options.hkdfInfo ?? DEFAULT_HKDF_INFO,
    );
    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
      data,
    );
    return new TextDecoder().decode(plainBuf);
  }
  if (parts[0] === "v1" && parts.length === 3) {
    const key = await deriveLegacyV1Key(
      masterSecret,
      options.legacyV1Prefix ?? DEFAULT_LEGACY_V1_PREFIX,
    );
    const iv = fromBase64(parts[1]);
    const data = fromBase64(parts[2]);
    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
      data,
    );
    return new TextDecoder().decode(plainBuf);
  }
  throw new Error("Invalid encrypted secret format");
};

/** Return a short non-sensitive visual hint for a secret value (e.g. `rk_l…qZ53`). */
export const maskSecretValue = (value: string): string => {
  const trimmed = value.trim();
  if (trimmed.length <= 6) return "••••";
  return `${trimmed.slice(0, 4)}…${trimmed.slice(-4)}`;
};

/** Verify an HMAC-SHA-256 hex signature (optionally prefixed with `sha256=`) in constant time. */
export const verifyHmacSha256Hex = async (
  secret: string,
  payload: string | Uint8Array,
  signatureHex: string,
): Promise<boolean> => {
  const normalized = signatureHex
    .trim()
    .toLowerCase()
    .replace(/^sha256=/, "");
  if (!/^[0-9a-f]{64}$/.test(normalized)) return false;

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const rawPayload =
    typeof payload === "string"
      ? encoder.encode(payload)
      : new Uint8Array(payload);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, rawPayload));
  let expectedHex = "";
  for (let i = 0; i < sig.length; i += 1) {
    expectedHex += sig[i].toString(16).padStart(2, "0");
  }

  let diff = 0;
  for (let i = 0; i < expectedHex.length; i += 1) {
    diff |= expectedHex.charCodeAt(i) ^ normalized.charCodeAt(i);
  }
  return diff === 0;
};
