/** Query parameter names permitted to receive substituted vault credentials. */
export const ALLOWED_URL_QUERY_PARAMS = new Set([
  "key",
  "api_key",
  "apikey",
  "token",
  "access_token",
  "auth",
  "auth_token",
  "secret",
  "client_secret",
  "app_token",
  "app_id",
  "private_token",
  "password",
  "pwd",
  "sig",
]);

/**
 * Top-level JSON / form-urlencoded field names permitted to receive substituted vault credentials.
 * Generic keys such as `key`, `note`, `body`, `text`, or `description` are intentionally omitted.
 */
export const ALLOWED_BODY_AUTH_FIELDS = new Set([
  "token",
  "_token",
  "api_key",
  "apikey",
  "access_token",
  "accesstoken",
  "auth_token",
  "authtoken",
  "secret",
  "client_secret",
  "clientsecret",
  "apitoken",
  "api_token",
  "private_token",
  "privatetoken",
  "app_token",
  "apptoken",
  "password",
]);

/** Maximum body size (1 MiB) inspected or buffered for auth injection and placeholder diagnostics. */
export const MAX_BODY_INSPECT_BYTES = 1_048_576;

/** Hop-by-hop and internal proxy headers stripped before forwarding requests upstream. */
export const BLOCKED_REQUEST_HEADERS = new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "content-length",
]);

/** Hop-by-hop or unsafe response headers omitted when relaying upstream responses. */
export const SKIPPED_RESPONSE_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "content-encoding",
  "content-length",
  "set-cookie",
]);

/** Return true if the MIME content type represents UTF-8 / text-like content safe for text decoding. */
export const isTextLikeContentType = (contentType: string | null): boolean => {
  if (!contentType) return true;
  const mime = contentType.split(";")[0].trim().toLowerCase();
  if (!mime) return true;
  if (mime.startsWith("text/")) return true;
  return (
    mime === "application/json" ||
    mime.endsWith("+json") ||
    mime === "application/xml" ||
    mime.endsWith("+xml") ||
    mime === "application/javascript" ||
    mime === "application/x-javascript" ||
    mime === "application/x-www-form-urlencoded" ||
    mime === "application/graphql"
  );
};
