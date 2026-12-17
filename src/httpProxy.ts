import { isBlockedPrivateHost } from "./host.js";
import {
  buildOAuth1AuthorizationHeader,
  type OAuth1SignOptions,
} from "./oauth1.js";
import { SKIPPED_RESPONSE_HEADERS } from "./policy.js";
import {
  buildRedactionPatterns,
  DEFAULT_REDACTION_MARKER,
  redactString,
  sanitizeAuditPath,
  scrubBytes,
} from "./redact.js";
import {
  substituteTemplateRequest,
  type VaultSecret,
} from "./substitute.js";

export interface VaultProxyRequestInput {
  url: string;
  method?: string;
  headers?: Array<[string, string]> | Record<string, string>;
  body?: BodyInit | null;
  contentType?: string | null;
}

export interface VaultProxyBlockedError {
  ok: false;
  status: number;
  error: string;
  code:
    | "invalid_request"
    | "blocked_host"
    | "host_not_allowed"
    | "missing_secret"
    | "upstream_error";
  host?: string;
  path?: string;
  method?: string;
  secretName?: string;
  allowedHosts?: string[];
}

export interface VaultProxySuccessResult {
  ok: true;
  status: number;
  statusText: string;
  headers: Array<[string, string]>;
  body: Uint8Array;
  contentType: string | null;
  host: string;
  path: string;
  method: string;
  secretsUsed: string[];
  unsubstitutedPlaceholders: string[];
}

export type VaultProxyResult = VaultProxySuccessResult | VaultProxyBlockedError;

const ALLOWED_METHODS = new Set([
  "GET",
  "HEAD",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
  "OPTIONS",
]);

const DEFAULT_TIMEOUT_MS = 25_000;

/**
 * Execute a host-scoped HTTPS request using template placeholders (`{{SECRET_NAME}}`),
 * enforcing private-host SSRF blocks, allowlisted auth substitution positions,
 * unsubstituted placeholder diagnostics, and response/error secret scrubbing.
 */
export const executeVaultProxyRequest = async (input: {
  request: VaultProxyRequestInput;
  vaultSecrets: ReadonlyArray<VaultSecret>;
  baseFetch?: typeof fetch;
  redactionMarker?: string;
  userAgent?: string;
  timeoutMs?: number;
  matchSubdomains?: boolean;
  oauth1?: OAuth1SignOptions;
}): Promise<VaultProxyResult> => {
  const baseFetch = input.baseFetch ?? globalThis.fetch;
  const marker = input.redactionMarker ?? DEFAULT_REDACTION_MARKER;
  const allPatterns = buildRedactionPatterns(input.vaultSecrets);

  const method = (
    input.request.method?.trim() ||
    (input.request.body != null ? "POST" : "GET")
  ).toUpperCase();
  if (!ALLOWED_METHODS.has(method)) {
    return {
      ok: false,
      status: 400,
      code: "invalid_request",
      method,
      error: `HTTP method "${method}" is not allowed.`,
    };
  }

  const rawUrl = (input.request.url ?? "").trim();
  if (!rawUrl) {
    return {
      ok: false,
      status: 400,
      code: "invalid_request",
      method,
      error: "Target URL is required.",
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      ok: false,
      status: 400,
      code: "invalid_request",
      method,
      error: `Invalid target URL: "${rawUrl}"`,
    };
  }

  if (parsed.protocol !== "https:") {
    return {
      ok: false,
      status: 400,
      code: "invalid_request",
      method,
      host: parsed.hostname.toLowerCase(),
      error: `Vault proxy requires an https:// URL (got "${parsed.protocol}").`,
    };
  }

  if (parsed.username || parsed.password) {
    return {
      ok: false,
      status: 400,
      code: "invalid_request",
      method,
      host: parsed.hostname.toLowerCase(),
      error:
        "URLs with embedded userinfo are not allowed; use an Authorization header with {{base64:...}} instead.",
    };
  }

  const targetHost = parsed.hostname.toLowerCase().replace(/\.$/, "");
  const auditPath = sanitizeAuditPath(
    parsed.pathname || "/",
    allPatterns,
    marker,
  );

  if (isBlockedPrivateHost(targetHost)) {
    return {
      ok: false,
      status: 403,
      code: "blocked_host",
      method,
      host: targetHost,
      path: auditPath,
      error: `Host "${targetHost}" is a private or local host and cannot be accessed through Vault proxy.`,
    };
  }

  const sub = substituteTemplateRequest({
    targetHost,
    url: `${parsed.origin}${parsed.pathname}${parsed.search}`,
    method,
    headers: input.request.headers,
    body: input.request.body,
    contentType: input.request.contentType,
    vaultSecrets: input.vaultSecrets,
    userAgent: input.userAgent ?? "vault-proxy/1.0",
    matchSubdomains: input.matchSubdomains,
  });

  if (!sub.ok) {
    return {
      ok: false,
      status: sub.status,
      code: sub.code,
      method,
      host: targetHost,
      path: auditPath,
      secretName: sub.secretName,
      allowedHosts: sub.allowedHosts,
      error: sub.error,
    };
  }

  if (sub.secretsUsed.length === 0) {
    return {
      ok: false,
      status: 400,
      code: "invalid_request",
      method,
      host: targetHost,
      path: auditPath,
      error:
        sub.unsubstitutedPlaceholders.length > 0
          ? `Found unsubstituted Vault placeholder(s) (${sub.unsubstitutedPlaceholders.map((n) => `{{${n}}}`).join(", ")}) in ${sub.unsubstitutedLocations.join(", ")}, which is not an allowed substitution position. Vault proxy only substitutes {{SECRET_NAME}} in HTTP headers, auth query parameters (e.g. token, api_key), /bot{{SECRET}}/ paths, and top-level auth JSON/form fields (e.g. token, _token, api_key, secret).`
          : "No {{SECRET_NAME}} placeholder was substituted in request headers, auth query parameters, or top-level auth body fields. Vault proxy only forwards requests that authenticate with a project Vault secret.",
    };
  }

  if (sub.oauth1) {
    const authHeader = await buildOAuth1AuthorizationHeader({
      method,
      url: sub.url,
      body: sub.hasBody ? sub.body : null,
      contentType: sub.headers.get("content-type"),
      credentials: sub.oauth1,
      timestamp: input.oauth1?.timestamp,
      nonce: input.oauth1?.nonce,
    });
    sub.headers.set("Authorization", authHeader);
  }

  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(),
    input.timeoutMs ?? DEFAULT_TIMEOUT_MS,
  );

  try {
    const upstreamRes = await baseFetch(sub.url, {
      method,
      headers: sub.headers,
      ...(sub.hasBody && sub.body != null ? { body: sub.body } : {}),
      redirect: "manual",
      signal: controller.signal,
    });

    const rawBytes = new Uint8Array(await upstreamRes.arrayBuffer());
    const contentType = upstreamRes.headers.get("content-type");
    const scrubbedBody = scrubBytes(rawBytes, allPatterns, contentType, marker);

    const scrubbedHeaders: Array<[string, string]> = [];
    upstreamRes.headers.forEach((val, key) => {
      if (SKIPPED_RESPONSE_HEADERS.has(key.toLowerCase())) return;
      scrubbedHeaders.push([key, redactString(val, allPatterns, marker)]);
    });

    return {
      ok: true,
      status: upstreamRes.status,
      statusText: upstreamRes.statusText,
      headers: scrubbedHeaders,
      body: scrubbedBody,
      contentType,
      host: targetHost,
      path: auditPath,
      method,
      secretsUsed: sub.secretsUsed,
      unsubstitutedPlaceholders: sub.unsubstitutedPlaceholders,
    };
  } catch (err) {
    const rawMsg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      status: 502,
      code: "upstream_error",
      method,
      host: targetHost,
      path: auditPath,
      error: `Upstream request to ${targetHost} failed: ${redactString(rawMsg, allPatterns, marker)}`,
    };
  } finally {
    clearTimeout(timer);
  }
};
