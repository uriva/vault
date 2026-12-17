import { isTextLikeContentType } from "./policy.js";

/** Default marker string substituted for leaked secrets in responses, headers, and errors. */
export const DEFAULT_REDACTION_MARKER = "[REDACTED_BY_VAULT]";

const MIN_REDACT_LEN = 6;
const utf8Encoder = new TextEncoder();

/** Encode raw bytes as Base64 using Web APIs only. */
export const bytesToBase64 = (bytes: Uint8Array): string => {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
};

/** Encode a UTF-8 string as Base64 using Web APIs only. */
export const toBase64Utf8 = (value: string): string =>
  bytesToBase64(utf8Encoder.encode(value));

const bytesToLatin1 = (bytes: Uint8Array): string => {
  let out = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, Math.min(i + chunkSize, bytes.length));
    out += String.fromCharCode(...slice);
  }
  return out;
};

const latin1ToBytes = (str: string): Uint8Array => {
  const bytes = new Uint8Array(str.length);
  for (let i = 0; i < str.length; i += 1) {
    bytes[i] = str.charCodeAt(i) & 0xff;
  }
  return bytes;
};

/**
 * Build longest-first secret redaction patterns covering raw, UTF-8-as-latin1,
 * URL-encoded, Base64, Basic `secret:`, and Git `x-access-token:secret` forms.
 */
export const buildRedactionPatterns = (
  secrets: ReadonlyArray<{ value: string }>,
  minLen = MIN_REDACT_LEN,
): string[] => {
  const set = new Set<string>();
  const addIfLongEnough = (candidate: string) => {
    if (candidate.length >= minLen) set.add(candidate);
  };
  for (const sec of secrets) {
    const val = sec.value;
    if (typeof val !== "string" || val.length < minLen) continue;
    addIfLongEnough(val);
    addIfLongEnough(bytesToLatin1(utf8Encoder.encode(val)));
    const urlEncoded = encodeURIComponent(val);
    addIfLongEnough(urlEncoded);
    addIfLongEnough(
      urlEncoded.replace(
        /[!'()*]/g,
        (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
      ),
    );
    addIfLongEnough(toBase64Utf8(val));
    addIfLongEnough(toBase64Utf8(`${val}:`));
    addIfLongEnough(toBase64Utf8(`x-access-token:${val}`));
  }
  return [...set].sort((a, b) => b.length - a.length);
};

/** Replace all occurrences of `patterns` in `text` with `marker`. */
export const redactString = (
  text: string,
  patterns: readonly string[],
  marker = DEFAULT_REDACTION_MARKER,
): string => {
  if (!text || patterns.length === 0) return text;
  let out = text;
  for (const pat of patterns) {
    if (out.includes(pat)) {
      out = out.split(pat).join(marker);
    }
  }
  return out;
};

/** Scrub secret patterns from response bytes (both text-like UTF-8 and raw binary latin1). */
export const scrubBytes = (
  bytes: Uint8Array,
  patterns: readonly string[],
  contentType: string | null,
  marker = DEFAULT_REDACTION_MARKER,
): Uint8Array => {
  if (bytes.length === 0 || patterns.length === 0) return bytes;
  if (isTextLikeContentType(contentType)) {
    const decoded = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    const scrubbed = redactString(decoded, patterns, marker);
    if (scrubbed === decoded) return bytes;
    return utf8Encoder.encode(scrubbed);
  }
  const latin1 = bytesToLatin1(bytes);
  const scrubbed = redactString(latin1, patterns, marker);
  if (scrubbed === latin1) return bytes;
  return latin1ToBytes(scrubbed);
};

/** Mask Telegram `/bot...` segments and redact secrets in URL paths for safe audit logging. */
export const sanitizeAuditPath = (
  rawPathname: string,
  patterns: readonly string[],
  marker = DEFAULT_REDACTION_MARKER,
): string => {
  const maskedBot = rawPathname.replace(
    /\/bot[^/]+(?=\/|$)/g,
    "/bot[redacted]",
  );
  const scrubbed = redactString(maskedBot, patterns, marker);
  return scrubbed.length <= 160 ? scrubbed : `${scrubbed.slice(0, 159)}…`;
};
