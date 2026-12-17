import { bytesToBase64 } from "./redact.js";

/** Resolved OAuth 1.0a credentials for RFC 5849 HMAC-SHA1 request signing. */
export interface OAuth1Credentials {
  consumerKey: string;
  consumerSecret: string;
  token?: string;
  tokenSecret?: string;
}

/** Optional overrides for deterministic OAuth 1.0a signing (primarily for tests). */
export interface OAuth1SignOptions {
  timestamp?: string;
  nonce?: string;
}

const utf8Encoder = new TextEncoder();

/**
 * Percent-encode a string according to RFC 5849 §3.6 (RFC 3986 unreserved set:
 * `ALPHA / DIGIT / "-" / "." / "_" / "~"`), with uppercase hex digits.
 */
export const percentEncodeRfc3986 = (value: string): string =>
  encodeURIComponent(value).replace(
    /[!'()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );

/**
 * Construct the RFC 5849 §3.4.1.2 Base String URI:
 * lowercase scheme + lowercase host (omitting default port 80/443) + path.
 */
export const buildOAuth1BaseStringUri = (rawUrl: string): string => {
  const parsed = new URL(rawUrl);
  const scheme = parsed.protocol.slice(0, -1).toLowerCase();
  const host = parsed.hostname.toLowerCase();
  const port = parsed.port;
  const includePort =
    port !== "" &&
    !((scheme === "http" && port === "80") || (scheme === "https" && port === "443"));
  const path = parsed.pathname || "/";
  return `${scheme}://${host}${includePort ? `:${port}` : ""}${path}`;
};

const extractFormUrlEncodedBodyText = (
  body: BodyInit | null | undefined,
  contentType: string | null | undefined,
): string | null => {
  if (body == null) return null;
  const mime = (contentType ?? "").split(";")[0].trim().toLowerCase();
  const isFormUrlEncoded =
    mime === "application/x-www-form-urlencoded" ||
    (mime === "" && body instanceof URLSearchParams);
  if (!isFormUrlEncoded) return null;

  if (typeof body === "string") return body;
  if (body instanceof URLSearchParams) return body.toString();
  if (body instanceof ArrayBuffer) {
    return new TextDecoder("utf-8", { fatal: false }).decode(new Uint8Array(body));
  }
  if (ArrayBuffer.isView(body)) {
    return new TextDecoder("utf-8", { fatal: false }).decode(
      new Uint8Array(body.buffer, body.byteOffset, body.byteLength),
    );
  }
  return null;
};

/**
 * Normalize and sort OAuth 1.0a parameters per RFC 5849 §3.4.1.3.2:
 * percent-encode each name and value, sort by encoded name then encoded value,
 * join pairs with `=` and separate with `&`.
 */
export const normalizeOAuth1Parameters = (
  params: ReadonlyArray<readonly [string, string]>,
): string => {
  const encoded = params.map(
    ([k, v]) => [percentEncodeRfc3986(k), percentEncodeRfc3986(v)] as const,
  );
  encoded.sort(([ak, av], [bk, bv]) => {
    if (ak < bk) return -1;
    if (ak > bk) return 1;
    if (av < bv) return -1;
    if (av > bv) return 1;
    return 0;
  });
  return encoded.map(([k, v]) => `${k}=${v}`).join("&");
};

/** Generate a cryptographically random 32-character hex OAuth 1.0a nonce. */
export const generateOAuth1Nonce = (): string => {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
};

/**
 * Build the RFC 5849 §3.4.1.1 Signature Base String from request metadata,
 * OAuth protocol parameters, URL query parameters, and (only when
 * `Content-Type` is `application/x-www-form-urlencoded`) form body parameters.
 */
export const buildOAuth1SignatureBaseString = (input: {
  method: string;
  url: string;
  body?: BodyInit | null;
  contentType?: string | null;
  oauthParams: ReadonlyArray<readonly [string, string]>;
}): string => {
  const parsed = new URL(input.url);
  const allParams: Array<[string, string]> = [];

  if (parsed.search) {
    const queryParams = new URLSearchParams(parsed.search);
    for (const [k, v] of queryParams.entries()) {
      allParams.push([k, v]);
    }
  }

  for (const [k, v] of input.oauthParams) {
    allParams.push([k, v]);
  }

  const formBodyText = extractFormUrlEncodedBodyText(
    input.body,
    input.contentType,
  );
  if (formBodyText) {
    const bodyParams = new URLSearchParams(formBodyText);
    for (const [k, v] of bodyParams.entries()) {
      allParams.push([k, v]);
    }
  }

  const baseStringUri = buildOAuth1BaseStringUri(input.url);
  const normalizedParams = normalizeOAuth1Parameters(allParams);

  return [
    percentEncodeRfc3986(input.method.toUpperCase()),
    percentEncodeRfc3986(baseStringUri),
    percentEncodeRfc3986(normalizedParams),
  ].join("&");
};

/** Compute the RFC 5849 §3.4.2 HMAC-SHA1 signature using WebCrypto and Base64-encode it. */
export const signOAuth1HmacSha1 = async (
  baseString: string,
  consumerSecret: string,
  tokenSecret = "",
): Promise<string> => {
  const signingKey = `${percentEncodeRfc3986(consumerSecret)}&${percentEncodeRfc3986(tokenSecret)}`;
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    utf8Encoder.encode(signingKey),
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"],
  );
  const sigBuf = await crypto.subtle.sign(
    "HMAC",
    cryptoKey,
    utf8Encoder.encode(baseString),
  );
  return bytesToBase64(new Uint8Array(sigBuf));
};

/**
 * Build a complete RFC 5849 `Authorization: OAuth ...` header value signed with HMAC-SHA1.
 * Omits `oauth_token` when `credentials.token` is empty/undefined (2-legged OAuth 1.0a).
 */
export const buildOAuth1AuthorizationHeader = async (input: {
  method: string;
  url: string;
  body?: BodyInit | null;
  contentType?: string | null;
  credentials: OAuth1Credentials;
  timestamp?: string;
  nonce?: string;
}): Promise<string> => {
  const timestamp =
    input.timestamp ?? Math.floor(Date.now() / 1000).toString();
  const nonce = input.nonce ?? generateOAuth1Nonce();
  const token = input.credentials.token ?? "";
  const tokenSecret = input.credentials.tokenSecret ?? "";

  const oauthParams: Array<[string, string]> = [
    ["oauth_consumer_key", input.credentials.consumerKey],
    ["oauth_nonce", nonce],
    ["oauth_signature_method", "HMAC-SHA1"],
    ["oauth_timestamp", timestamp],
  ];
  if (token) {
    oauthParams.push(["oauth_token", token]);
  }
  oauthParams.push(["oauth_version", "1.0"]);

  const baseString = buildOAuth1SignatureBaseString({
    method: input.method,
    url: input.url,
    body: input.body,
    contentType: input.contentType,
    oauthParams,
  });

  const signature = await signOAuth1HmacSha1(
    baseString,
    input.credentials.consumerSecret,
    tokenSecret,
  );

  const headerParts: Array<[string, string]> = [
    ["oauth_consumer_key", input.credentials.consumerKey],
    ["oauth_nonce", nonce],
    ["oauth_signature", signature],
    ["oauth_signature_method", "HMAC-SHA1"],
    ["oauth_timestamp", timestamp],
  ];
  if (token) {
    headerParts.push(["oauth_token", token]);
  }
  headerParts.push(["oauth_version", "1.0"]);

  const formatted = headerParts
    .map(([k, v]) => `${percentEncodeRfc3986(k)}="${percentEncodeRfc3986(v)}"`)
    .join(", ");

  return `OAuth ${formatted}`;
};
