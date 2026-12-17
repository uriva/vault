import { hostAllowed, type HostMatchOptions } from "./host.js";
import type { OAuth1Credentials } from "./oauth1.js";
import {
  ALLOWED_BODY_AUTH_FIELDS,
  ALLOWED_URL_QUERY_PARAMS,
  BLOCKED_REQUEST_HEADERS,
  isTextLikeContentType,
  MAX_BODY_INSPECT_BYTES,
} from "./policy.js";
import { toBase64Utf8 } from "./redact.js";

/** Named secret with allowed destination host patterns for template substitution (`{{NAME}}`). */
export interface VaultSecret {
  name: string;
  value: string;
  hosts: string[];
}

/** Secret entry mapped from an opaque session sentinel (e.g. `vlt_sec_<32-hex>`). */
export interface SentinelSecret {
  name: string;
  value: string;
  hosts: string[];
}

export interface SubstitutionError {
  ok: false;
  status: number;
  code: "invalid_request" | "host_not_allowed" | "missing_secret";
  error: string;
  secretName?: string;
  allowedHosts?: string[];
}

export interface TemplateSubstitutionSuccess {
  ok: true;
  url: string;
  headers: Headers;
  hasBody: boolean;
  body: BodyInit | null;
  secretsUsed: string[];
  unsubstitutedPlaceholders: string[];
  unsubstitutedLocations: string[];
  oauth1?: OAuth1Credentials;
}

export type TemplateSubstitutionResult =
  | TemplateSubstitutionSuccess
  | SubstitutionError;

export interface SentinelSubstitutionSuccess {
  ok: true;
  url: string;
  headers: Array<[string, string]>;
  hasBody: boolean;
  body: BodyInit | null;
  bodyMutated: boolean;
  secretsUsed: string[];
  unsubstitutedPlaceholders: string[];
  unsubstitutedLocations: string[];
}

export type SentinelSubstitutionResult =
  | SentinelSubstitutionSuccess
  | SubstitutionError;

const TEMPLATE_PLACEHOLDER_SOURCE = /\{\{\s*([^{}]+?)\s*\}\}/.source;
const TEMPLATE_BOT_PATH_SOURCE =
  /\/bot\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}(?=\/|$)/.source;
const PURE_TEMPLATE_CREDENTIAL_RE =
  /^(?:(?:Bearer|Basic|Token)\s+)?\{\{\s*[^{}]+?\s*\}\}$/i;
const OAUTH1_EXACT_RE = /^\{\{\s*oauth1:([^{}]*)\s*\}\}$/i;
const OAUTH1_PREFIX_RE = /\{\{\s*oauth1(?::|\s*\}\})/i;

const DEFAULT_SENTINEL_PREFIX = "vlt_sec_";

const escapeRegExp = (str: string): string =>
  str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Safely decode a percent-encoded URL or form component, falling back on malformed input. */
export const safeDecodeComponent = (
  raw: string,
  plusAsSpace = false,
): string => {
  const normalized = plusAsSpace ? raw.replace(/\+/g, " ") : raw;
  try {
    return decodeURIComponent(normalized);
  } catch {
    return normalized;
  }
};

/** Extract UTF-8 text from an inspectable request body within `MAX_BODY_INSPECT_BYTES`, or `null` for binary/multipart/large bodies. */
export const extractInspectableBodyText = (
  body: BodyInit,
  contentType: string | null,
): { text: string; isStringLike: boolean } | null => {
  const mime = (contentType ?? "").split(";")[0].trim().toLowerCase();
  if (mime && !isTextLikeContentType(contentType)) {
    return null;
  }
  const encoder = new TextEncoder();
  if (typeof body === "string") {
    if (body.length > MAX_BODY_INSPECT_BYTES) return null;
    if (encoder.encode(body).byteLength > MAX_BODY_INSPECT_BYTES) return null;
    return { text: body, isStringLike: true };
  }
  if (body instanceof URLSearchParams) {
    const str = body.toString();
    if (encoder.encode(str).byteLength > MAX_BODY_INSPECT_BYTES) return null;
    return { text: str, isStringLike: true };
  }
  let bytes: Uint8Array | null = null;
  if (body instanceof ArrayBuffer) {
    bytes = new Uint8Array(body);
  } else if (ArrayBuffer.isView(body)) {
    bytes = new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  }
  if (!bytes || bytes.byteLength > MAX_BODY_INSPECT_BYTES) {
    return null;
  }
  if (!mime) {
    const sampleLen = Math.min(bytes.byteLength, 512);
    for (let i = 0; i < sampleLen; i += 1) {
      if (bytes[i] === 0) return null;
    }
  }
  return {
    text: new TextDecoder("utf-8", { fatal: false }).decode(bytes),
    isStringLike: false,
  };
};

const normalizeHeaderEntries = (
  raw?:
    | Array<[string, string]>
    | Record<string, string | string[] | undefined>,
): Array<[string, string]> => {
  if (!raw) return [];
  if (Array.isArray(raw)) {
    return raw
      .filter(
        (pair): pair is [string, string] =>
          Array.isArray(pair) &&
          typeof pair[0] === "string" &&
          typeof pair[1] === "string",
      )
      .map(([k, v]) => [k.trim(), v]);
  }
  const out: Array<[string, string]> = [];
  for (const [k, val] of Object.entries(raw)) {
    const trimmedKey = k.trim();
    if (!trimmedKey || val === undefined) continue;
    if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === "string") out.push([trimmedKey, item]);
      }
    } else if (typeof val === "string") {
      out.push([trimmedKey, val]);
    }
  }
  return out;
};

type ValueSubstitutionFn = (
  rawValue: string,
  options: { urlEncode?: boolean },
) => { ok: true; value: string } | SubstitutionError;

interface AuthBodyTransformResult {
  ok: true;
  hasBody: boolean;
  outgoingBody: BodyInit | null;
  outgoingBodyText: string | null;
  isFormUrlEncoded: boolean;
  bodyMutated: boolean;
}

const transformAuthBody = (opts: {
  method: string;
  body: BodyInit | null | undefined;
  contentType: string | null;
  pureCredentialRe: RegExp;
  containsCandidate: (value: string) => boolean;
  substituteValue: ValueSubstitutionFn;
}): AuthBodyTransformResult | SubstitutionError => {
  const upperMethod = opts.method.toUpperCase();
  const hasBody =
    upperMethod !== "GET" && upperMethod !== "HEAD" && opts.body != null;
  if (!hasBody) {
    return {
      ok: true,
      hasBody: false,
      outgoingBody: null,
      outgoingBodyText: null,
      isFormUrlEncoded: false,
      bodyMutated: false,
    };
  }

  const rawBody = opts.body!;
  let outgoingBody: BodyInit = rawBody;
  let outgoingBodyText: string | null = null;
  let isFormUrlEncoded = false;
  let bodyMutated = false;

  const bodyMime = (opts.contentType ?? "")
    .split(";")[0]
    .trim()
    .toLowerCase();
  const extracted = extractInspectableBodyText(rawBody, opts.contentType);
  if (!extracted) {
    return {
      ok: true,
      hasBody: true,
      outgoingBody,
      outgoingBodyText: null,
      isFormUrlEncoded: false,
      bodyMutated: false,
    };
  }

  outgoingBodyText = extracted.text;
  const trimmedBody = outgoingBodyText.trim();
  const isJsonBody =
    bodyMime === "application/json" ||
    bodyMime.endsWith("+json") ||
    ((bodyMime === "" || bodyMime === "text/plain") &&
      trimmedBody.startsWith("{") &&
      trimmedBody.endsWith("}"));
  isFormUrlEncoded =
    !isJsonBody &&
    (bodyMime === "application/x-www-form-urlencoded" ||
      rawBody instanceof URLSearchParams);

  if (isJsonBody) {
    let parsedBody: unknown = null;
    try {
      parsedBody = JSON.parse(outgoingBodyText);
    } catch {
      parsedBody = null;
    }
    if (
      typeof parsedBody === "object" &&
      parsedBody !== null &&
      !Array.isArray(parsedBody)
    ) {
      const obj = parsedBody as Record<string, unknown>;
      for (const [key, val] of Object.entries(obj)) {
        if (
          typeof val === "string" &&
          ALLOWED_BODY_AUTH_FIELDS.has(key.toLowerCase()) &&
          opts.containsCandidate(val) &&
          opts.pureCredentialRe.test(val)
        ) {
          const sub = opts.substituteValue(val, {});
          if (!sub.ok) return sub;
          obj[key] = sub.value;
          bodyMutated = true;
        }
      }
      if (bodyMutated) {
        const serialized = JSON.stringify(obj);
        outgoingBodyText = serialized;
        outgoingBody = extracted.isStringLike
          ? serialized
          : new TextEncoder().encode(serialized);
      }
    }
  } else if (isFormUrlEncoded && outgoingBodyText) {
    const parts = outgoingBodyText.split("&");
    const outParts: string[] = [];
    for (const part of parts) {
      const eqIdx = part.indexOf("=");
      if (eqIdx === -1) {
        outParts.push(part);
        continue;
      }
      const rawKey = part.slice(0, eqIdx);
      const rawVal = part.slice(eqIdx + 1);
      const decodedKey = safeDecodeComponent(rawKey, true).toLowerCase();
      const decodedVal = safeDecodeComponent(rawVal, true);
      if (
        !ALLOWED_BODY_AUTH_FIELDS.has(decodedKey) ||
        !opts.containsCandidate(decodedVal) ||
        !opts.pureCredentialRe.test(decodedVal)
      ) {
        outParts.push(part);
        continue;
      }
      const sub = opts.substituteValue(decodedVal, { urlEncode: true });
      if (!sub.ok) return sub;
      outParts.push(`${rawKey}=${sub.value}`);
      bodyMutated = true;
    }
    if (bodyMutated) {
      const serialized = outParts.join("&");
      outgoingBodyText = serialized;
      outgoingBody = extracted.isStringLike
        ? serialized
        : new TextEncoder().encode(serialized);
    }
  }

  return {
    ok: true,
    hasBody: true,
    outgoingBody,
    outgoingBodyText,
    isFormUrlEncoded,
    bodyMutated,
  };
};

const substituteQueryParams = (opts: {
  rawSearch: string;
  containsCandidate: (value: string) => boolean;
  substituteValue: ValueSubstitutionFn;
}): { ok: true; search: string } | SubstitutionError => {
  if (!opts.rawSearch) return { ok: true, search: "" };
  const parts = opts.rawSearch.split("&");
  const outParts: string[] = [];
  for (const part of parts) {
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) {
      outParts.push(part);
      continue;
    }
    const rawKey = part.slice(0, eqIdx);
    const rawVal = part.slice(eqIdx + 1);
    const decodedKey = safeDecodeComponent(rawKey).toLowerCase();
    const decodedVal = safeDecodeComponent(rawVal);
    if (
      !ALLOWED_URL_QUERY_PARAMS.has(decodedKey) ||
      !opts.containsCandidate(decodedVal)
    ) {
      outParts.push(part);
      continue;
    }
    const sub = opts.substituteValue(decodedVal, { urlEncode: true });
    if (!sub.ok) return sub;
    outParts.push(`${rawKey}=${sub.value}`);
  }
  return { ok: true, search: outParts.join("&") };
};

const scanUnsubstitutedLocations = (opts: {
  finalPath: string;
  finalSearch: string;
  outgoingBodyText: string | null;
  isFormUrlEncoded: boolean;
  findKnownNames: (text: string) => string[];
}): {
  unsubstitutedPlaceholders: string[];
  unsubstitutedLocations: string[];
} => {
  const placeholders = new Set<string>();
  const locations = new Set<string>();
  const record = (names: string[], location: string) => {
    if (names.length === 0) return;
    locations.add(location);
    for (const name of names) placeholders.add(name);
  };

  record(
    opts.findKnownNames(safeDecodeComponent(opts.finalPath)),
    "URL path",
  );
  if (opts.finalSearch) {
    for (const part of opts.finalSearch.split("&")) {
      const eqIdx = part.indexOf("=");
      const rawVal = eqIdx === -1 ? part : part.slice(eqIdx + 1);
      record(
        opts.findKnownNames(safeDecodeComponent(rawVal)),
        "non-auth query parameter",
      );
    }
  }
  if (opts.outgoingBodyText !== null) {
    if (opts.isFormUrlEncoded) {
      for (const part of opts.outgoingBodyText.split("&")) {
        const eqIdx = part.indexOf("=");
        const rawVal = eqIdx === -1 ? part : part.slice(eqIdx + 1);
        record(
          opts.findKnownNames(safeDecodeComponent(rawVal, true)),
          "request body",
        );
      }
    } else {
      record(opts.findKnownNames(opts.outgoingBodyText), "request body");
    }
  }

  return {
    unsubstitutedPlaceholders: Array.from(placeholders),
    unsubstitutedLocations: Array.from(locations),
  };
};

const splitUrlPathAndSearch = (
  url: string,
): { prefix: string; rawPath: string; rawSearch: string } => {
  const qIdx = url.indexOf("?");
  const withoutQuery = qIdx === -1 ? url : url.slice(0, qIdx);
  const rawSearch = qIdx === -1 ? "" : url.slice(qIdx + 1);
  if (/^https?:\/\//i.test(withoutQuery)) {
    const schemeEnd = withoutQuery.indexOf("://") + 3;
    const slashIdx = withoutQuery.indexOf("/", schemeEnd);
    if (slashIdx === -1) {
      return { prefix: withoutQuery, rawPath: "/", rawSearch };
    }
    return {
      prefix: withoutQuery.slice(0, slashIdx),
      rawPath: withoutQuery.slice(slashIdx),
      rawSearch,
    };
  }
  return { prefix: "", rawPath: withoutQuery || "/", rawSearch };
};

/**
 * Substitute template placeholders (`{{SECRET_NAME}}` and `{{base64:...}}`) into
 * headers, allowlisted auth query parameters, Telegram `/bot` paths, and top-level
 * JSON / form-urlencoded auth body fields, returning any remaining known placeholders.
 */
export const substituteTemplateRequest = (input: {
  targetHost: string;
  url: string;
  method: string;
  headers?: Array<[string, string]> | Record<string, string>;
  body?: BodyInit | null;
  contentType?: string | null;
  vaultSecrets: ReadonlyArray<VaultSecret>;
  userAgent?: string;
  matchSubdomains?: boolean;
}): TemplateSubstitutionResult => {
  const hostOptions: HostMatchOptions = {
    matchSubdomains: input.matchSubdomains,
  };
  const secretByLower = new Map(
    input.vaultSecrets.map((s) => [s.name.toLowerCase(), s]),
  );
  const availableNames = input.vaultSecrets.map((s) => s.name);
  const secretsUsed = new Set<string>();

  const resolveSingleSecret = (
    requestedName: string,
    options: { disallowWhitespace?: boolean; allowNewlines?: boolean } = {},
  ): { ok: true; value: string } | SubstitutionError => {
    const cleanName = requestedName.trim();
    const matched = secretByLower.get(cleanName.toLowerCase());
    if (!matched) {
      const hint =
        availableNames.length > 0
          ? ` Available Vault secrets: ${availableNames.join(", ")}.`
          : " This project has no Vault secrets yet.";
      return {
        ok: false,
        status: 400,
        code: "missing_secret",
        secretName: cleanName,
        error: `Vault secret "${cleanName}" was not found.${hint}`,
      };
    }

    const allowedHosts = matched.hosts
      .map((h) => h.trim())
      .filter((h) => h.length > 0);
    if (allowedHosts.length === 0) {
      return {
        ok: false,
        status: 403,
        code: "host_not_allowed",
        secretName: matched.name,
        allowedHosts: [],
        error: `Vault secret "${matched.name}" has no allowed hosts configured. Add "${input.targetHost}" to its allowed hosts.`,
      };
    }
    if (!hostAllowed(input.targetHost, allowedHosts, hostOptions)) {
      return {
        ok: false,
        status: 403,
        code: "host_not_allowed",
        secretName: matched.name,
        allowedHosts,
        error: `Host "${input.targetHost}" is not allowed for Vault secret "${matched.name}" (allowed: ${allowedHosts.join(", ")}).`,
      };
    }
    if (!options.allowNewlines && /[\r\n]/.test(matched.value)) {
      return {
        ok: false,
        status: 400,
        code: "invalid_request",
        secretName: matched.name,
        error: `Vault secret "${matched.name}" contains newline characters and cannot be injected into an HTTP header or URL.`,
      };
    }
    if (options.disallowWhitespace && /\s/.test(matched.value)) {
      return {
        ok: false,
        status: 400,
        code: "invalid_request",
        secretName: matched.name,
        error: `Vault secret "${matched.name}" contains whitespace and cannot be injected into a URL path.`,
      };
    }

    secretsUsed.add(matched.name);
    return { ok: true, value: matched.value };
  };

  const resolvePlaceholder = (
    expr: string,
    options: { urlEncode?: boolean; allowNewlines?: boolean } = {},
  ): { ok: true; value: string } | SubstitutionError => {
    const trimmed = expr.trim();
    const secretOpts = { allowNewlines: options.allowNewlines };
    if (/^oauth1:/i.test(trimmed)) {
      return {
        ok: false,
        status: 400,
        code: "invalid_request",
        error:
          "{{oauth1:...}} placeholder is only allowed as the entire value of the Authorization header.",
      };
    }
    if (/^base64:/i.test(trimmed)) {
      const spec = trimmed.slice(7);
      const colonIdx = spec.indexOf(":");
      let rawPayload = "";
      if (colonIdx === -1) {
        const res = resolveSingleSecret(spec, secretOpts);
        if (!res.ok) return res;
        rawPayload = res.value;
      } else {
        const left = spec.slice(0, colonIdx);
        const right = spec.slice(colonIdx + 1);
        const leftIsSecret = Boolean(
          left.trim() && secretByLower.has(left.trim().toLowerCase()),
        );
        const rightIsSecret = Boolean(
          right.trim() && secretByLower.has(right.trim().toLowerCase()),
        );
        if (!leftIsSecret && !rightIsSecret) {
          return resolveSingleSecret(right.trim() || left.trim(), secretOpts);
        }
        let resolvedLeft = left;
        if (leftIsSecret) {
          const res = resolveSingleSecret(left, secretOpts);
          if (!res.ok) return res;
          resolvedLeft = res.value;
        }
        let resolvedRight = right;
        if (rightIsSecret) {
          const res = resolveSingleSecret(right, secretOpts);
          if (!res.ok) return res;
          resolvedRight = res.value;
        }
        rawPayload = `${resolvedLeft}:${resolvedRight}`;
      }
      const encoded = toBase64Utf8(rawPayload);
      return {
        ok: true,
        value: options.urlEncode ? encodeURIComponent(encoded) : encoded,
      };
    }

    const res = resolveSingleSecret(trimmed, secretOpts);
    if (!res.ok) return res;
    return {
      ok: true,
      value: options.urlEncode ? encodeURIComponent(res.value) : res.value,
    };
  };

  const substituteText = (
    text: string,
    options: { urlEncode?: boolean; allowNewlines?: boolean } = {},
  ): { ok: true; value: string } | SubstitutionError => {
    if (!text.includes("{{")) return { ok: true, value: text };
    let out = "";
    let lastIdx = 0;
    const re = new RegExp(TEMPLATE_PLACEHOLDER_SOURCE, "g");
    let match: RegExpExecArray | null;
    while ((match = re.exec(text)) !== null) {
      out += text.slice(lastIdx, match.index);
      const resolved = resolvePlaceholder(match[1], options);
      if (!resolved.ok) return resolved;
      out += resolved.value;
      lastIdx = match.index + match[0].length;
    }
    out += text.slice(lastIdx);
    return { ok: true, value: out };
  };

  const { prefix, rawPath, rawSearch } = splitUrlPathAndSearch(input.url);
  const decodedPath = safeDecodeComponent(rawPath);
  let finalPath = rawPath;
  if (decodedPath.includes("/bot{{")) {
    let outPath = "";
    let lastIdx = 0;
    const botRe = new RegExp(TEMPLATE_BOT_PATH_SOURCE, "g");
    let match: RegExpExecArray | null;
    while ((match = botRe.exec(decodedPath)) !== null) {
      outPath += decodedPath.slice(lastIdx, match.index);
      const res = resolveSingleSecret(match[1], { disallowWhitespace: true });
      if (!res.ok) return res;
      outPath += `/bot${res.value}`;
      lastIdx = match.index + match[0].length;
    }
    outPath += decodedPath.slice(lastIdx);
    finalPath = outPath;
  }

  const queryRes = substituteQueryParams({
    rawSearch,
    containsCandidate: (val) => val.includes("{{"),
    substituteValue: (val, o) => substituteText(val, o),
  });
  if (!queryRes.ok) return queryRes;

  const resolveOAuth1Header = (
    rawVal: string,
  ): { ok: true; credentials: OAuth1Credentials } | SubstitutionError => {
    const exactMatch = OAUTH1_EXACT_RE.exec(rawVal.trim());
    if (!exactMatch) {
      return {
        ok: false,
        status: 400,
        code: "invalid_request",
        error:
          'Invalid {{oauth1:...}} Authorization header. Expected "Authorization: {{oauth1:CONSUMER_KEY:CONSUMER_SECRET:ACCESS_TOKEN:ACCESS_SECRET}}" (or "{{oauth1:CONSUMER_KEY:CONSUMER_SECRET::}}" for 2-legged OAuth 1.0a) with no prefix.',
      };
    }
    const parts = exactMatch[1].split(":");
    if (parts.length !== 4) {
      return {
        ok: false,
        status: 400,
        code: "invalid_request",
        error:
          "Invalid {{oauth1:...}} placeholder format. Expected 4 colon-separated fields: {{oauth1:CONSUMER_KEY:CONSUMER_SECRET:ACCESS_TOKEN:ACCESS_SECRET}} (or {{oauth1:CONSUMER_KEY:CONSUMER_SECRET::}} for 2-legged OAuth 1.0a).",
      };
    }
    const [ckName, csName, tokName, tsName] = parts.map((p) => p.trim());
    if (!ckName || !csName) {
      return {
        ok: false,
        status: 400,
        code: "invalid_request",
        error:
          "Invalid {{oauth1:...}} placeholder: consumer key and consumer secret names are required.",
      };
    }
    if (!tokName && tsName) {
      return {
        ok: false,
        status: 400,
        code: "invalid_request",
        error:
          "Invalid {{oauth1:...}} placeholder: access token secret cannot be specified without an access token.",
      };
    }

    const ckRes = resolveSingleSecret(ckName);
    if (!ckRes.ok) return ckRes;
    const csRes = resolveSingleSecret(csName);
    if (!csRes.ok) return csRes;

    let token: string | undefined;
    if (tokName) {
      const tokRes = resolveSingleSecret(tokName);
      if (!tokRes.ok) return tokRes;
      token = tokRes.value;
    }

    let tokenSecret: string | undefined;
    if (tsName) {
      const tsRes = resolveSingleSecret(tsName);
      if (!tsRes.ok) return tsRes;
      tokenSecret = tsRes.value;
    }

    return {
      ok: true,
      credentials: {
        consumerKey: ckRes.value,
        consumerSecret: csRes.value,
        ...(token !== undefined ? { token } : {}),
        ...(tokenSecret !== undefined ? { tokenSecret } : {}),
      },
    };
  };

  let oauth1Credentials: OAuth1Credentials | undefined;
  const outgoingHeaders = new Headers();
  for (const [rawKey, rawVal] of normalizeHeaderEntries(input.headers)) {
    const lowerKey = rawKey.toLowerCase();
    if (
      !lowerKey ||
      BLOCKED_REQUEST_HEADERS.has(lowerKey) ||
      lowerKey.startsWith("x-declare-")
    ) {
      continue;
    }
    if (OAUTH1_PREFIX_RE.test(rawVal)) {
      if (lowerKey !== "authorization") {
        return {
          ok: false,
          status: 400,
          code: "invalid_request",
          error:
            "{{oauth1:...}} placeholder is only allowed as the entire value of the Authorization header.",
        };
      }
      if (oauth1Credentials) {
        return {
          ok: false,
          status: 400,
          code: "invalid_request",
          error:
            "Only one {{oauth1:...}} Authorization header is allowed per request.",
        };
      }
      const oauthRes = resolveOAuth1Header(rawVal);
      if (!oauthRes.ok) return oauthRes;
      oauth1Credentials = oauthRes.credentials;
      continue;
    }
    const sub = substituteText(rawVal);
    if (!sub.ok) return sub;
    outgoingHeaders.append(rawKey, sub.value);
  }

  if (input.contentType && !outgoingHeaders.has("content-type")) {
    outgoingHeaders.set("content-type", input.contentType);
  }
  if (input.userAgent !== undefined && !outgoingHeaders.has("user-agent")) {
    outgoingHeaders.set("user-agent", input.userAgent);
  }

  const effectiveContentType =
    outgoingHeaders.get("content-type") ?? input.contentType ?? null;
  const bodyRes = transformAuthBody({
    method: input.method,
    body: input.body,
    contentType: effectiveContentType,
    pureCredentialRe: PURE_TEMPLATE_CREDENTIAL_RE,
    containsCandidate: (val) => val.includes("{{"),
    substituteValue: (val, o) =>
      substituteText(val, { ...o, allowNewlines: true }),
  });
  if (!bodyRes.ok) return bodyRes;

  const findKnownTemplateNames = (text: string): string[] => {
    if (!text.includes("{{")) return [];
    const found: string[] = [];
    for (const match of text.matchAll(
      new RegExp(TEMPLATE_PLACEHOLDER_SOURCE, "g"),
    )) {
      const trimmed = match[1].trim();
      if (/^oauth1:/i.test(trimmed)) {
        for (const part of trimmed.slice(7).split(":")) {
          const clean = part.trim().toLowerCase();
          if (!clean) continue;
          const matched = secretByLower.get(clean);
          if (matched) found.push(matched.name);
        }
      } else if (/^base64:/i.test(trimmed)) {
        const spec = trimmed.slice(7);
        const colonIdx = spec.indexOf(":");
        if (colonIdx === -1) {
          const matched = secretByLower.get(spec.trim().toLowerCase());
          if (matched) found.push(matched.name);
        } else {
          for (const side of [
            spec.slice(0, colonIdx),
            spec.slice(colonIdx + 1),
          ]) {
            const clean = side.trim().toLowerCase();
            if (!clean) continue;
            const matched = secretByLower.get(clean);
            if (matched) found.push(matched.name);
          }
        }
      } else {
        const matched = secretByLower.get(trimmed.toLowerCase());
        if (matched) found.push(matched.name);
      }
    }
    return found;
  };

  const scan = scanUnsubstitutedLocations({
    finalPath,
    finalSearch: queryRes.search,
    outgoingBodyText: bodyRes.outgoingBodyText,
    isFormUrlEncoded: bodyRes.isFormUrlEncoded,
    findKnownNames: findKnownTemplateNames,
  });

  const finalUrl = `${prefix}${finalPath}${queryRes.search ? `?${queryRes.search}` : ""}`;
  return {
    ok: true,
    url: finalUrl,
    headers: outgoingHeaders,
    hasBody: bodyRes.hasBody,
    body: bodyRes.outgoingBody,
    secretsUsed: Array.from(secretsUsed),
    unsubstitutedPlaceholders: scan.unsubstitutedPlaceholders,
    unsubstitutedLocations: scan.unsubstitutedLocations,
    ...(oauth1Credentials ? { oauth1: oauth1Credentials } : {}),
  };
};

/**
 * Substitute opaque session sentinel placeholders (e.g. `vlt_sec_<32-hex>`) into
 * headers (including automatic `Authorization: Basic` decode-swap-reencode),
 * allowlisted auth query parameters, Telegram `/bot` paths, and top-level JSON /
 * form-urlencoded auth body fields, returning any remaining known sentinels.
 */
export const substituteSentinelRequest = (input: {
  targetHost: string;
  url: string;
  method?: string;
  headers?:
    | Array<[string, string]>
    | Record<string, string | string[] | undefined>;
  body?: BodyInit | null;
  contentType?: string | null;
  secretsByPlaceholder: ReadonlyMap<string, SentinelSecret>;
  placeholderPrefix?: string;
  matchSubdomains?: boolean;
}): SentinelSubstitutionResult => {
  const prefix = input.placeholderPrefix || DEFAULT_SENTINEL_PREFIX;
  const escapedPrefix = escapeRegExp(prefix);
  const sentinelPatternSource = `${escapedPrefix}[0-9a-f]{32}`;
  const botPathSource = `/bot(${sentinelPatternSource})(?=/|$)`;
  const pureCredentialRe = new RegExp(
    `^(?:(?:Bearer|Basic|Token)\\s+)?${sentinelPatternSource}$`,
    "i",
  );
  const hostOptions: HostMatchOptions = {
    matchSubdomains: input.matchSubdomains,
  };
  const secretsUsed = new Set<string>();

  const resolveSentinel = (
    placeholder: string,
    options: { allowNewlines?: boolean; disallowWhitespace?: boolean } = {},
  ): { ok: true; value: string } | SubstitutionError => {
    const secret = input.secretsByPlaceholder.get(placeholder);
    if (!secret) return { ok: true, value: placeholder };
    if (!hostAllowed(input.targetHost, secret.hosts, hostOptions)) {
      return {
        ok: false,
        status: 403,
        code: "host_not_allowed",
        secretName: secret.name,
        allowedHosts: secret.hosts,
        error: `Host "${input.targetHost}" is not allowed for secret "${secret.name}" (allowed: ${secret.hosts.length > 0 ? secret.hosts.join(", ") : "none"}).`,
      };
    }
    if (!options.allowNewlines && /[\r\n]/.test(secret.value)) {
      return {
        ok: false,
        status: 400,
        code: "invalid_request",
        secretName: secret.name,
        allowedHosts: secret.hosts,
        error: `Secret "${secret.name}" contains newline characters and cannot be sent in HTTP header or URL.`,
      };
    }
    if (options.disallowWhitespace && /\s/.test(secret.value)) {
      return {
        ok: false,
        status: 400,
        code: "invalid_request",
        secretName: secret.name,
        allowedHosts: secret.hosts,
        error: `Secret "${secret.name}" contains whitespace or newline characters and cannot be sent in URL path.`,
      };
    }
    secretsUsed.add(secret.name);
    return { ok: true, value: secret.value };
  };

  const substituteSentinelString = (
    text: string,
    options: { urlEncode?: boolean; allowNewlines?: boolean } = {},
  ): { ok: true; value: string } | SubstitutionError => {
    if (!text.includes(prefix)) return { ok: true, value: text };
    let out = "";
    let lastIdx = 0;
    const re = new RegExp(sentinelPatternSource, "g");
    let match: RegExpExecArray | null;
    while ((match = re.exec(text)) !== null) {
      out += text.slice(lastIdx, match.index);
      const resolved = resolveSentinel(match[0], {
        allowNewlines: options.allowNewlines,
      });
      if (!resolved.ok) return resolved;
      out += options.urlEncode
        ? encodeURIComponent(resolved.value)
        : resolved.value;
      lastIdx = match.index + match[0].length;
    }
    out += text.slice(lastIdx);
    return { ok: true, value: out };
  };

  const {
    prefix: urlPrefix,
    rawPath,
    rawSearch,
  } = splitUrlPathAndSearch(input.url);
  let finalPath = rawPath;
  if (rawPath.includes(`/bot${prefix}`)) {
    let outPath = "";
    let lastIdx = 0;
    const botRe = new RegExp(botPathSource, "g");
    let match: RegExpExecArray | null;
    while ((match = botRe.exec(rawPath)) !== null) {
      outPath += rawPath.slice(lastIdx, match.index);
      const res = resolveSentinel(match[1], { disallowWhitespace: true });
      if (!res.ok) return res;
      outPath += `/bot${res.value}`;
      lastIdx = match.index + match[0].length;
    }
    outPath += rawPath.slice(lastIdx);
    finalPath = outPath;
  }

  const queryRes = substituteQueryParams({
    rawSearch,
    containsCandidate: (val) => val.includes(prefix),
    substituteValue: (val, o) => substituteSentinelString(val, o),
  });
  if (!queryRes.ok) return queryRes;

  const outHeaders: Array<[string, string]> = [];
  let explicitContentType: string | null = null;
  for (const [rawKey, rawVal] of normalizeHeaderEntries(input.headers)) {
    const lowerKey = rawKey.toLowerCase();
    if (lowerKey === "proxy-connection" || lowerKey === "proxy-authorization") {
      continue;
    }
    if (lowerKey === "content-type" && explicitContentType === null) {
      explicitContentType = rawVal;
    }
    if (lowerKey === "host") {
      outHeaders.push([rawKey, rawVal]);
      continue;
    }
    if (lowerKey === "authorization") {
      const basicMatch = rawVal.match(/^Basic\s+([A-Za-z0-9+/=]+)$/i);
      if (basicMatch) {
        let decoded = "";
        try {
          const bin = atob(basicMatch[1]);
          const bytes = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i += 1) {
            bytes[i] = bin.charCodeAt(i);
          }
          decoded = new TextDecoder().decode(bytes);
        } catch {
          decoded = "";
        }
        if (decoded.includes(prefix)) {
          const sub = substituteSentinelString(decoded);
          if (!sub.ok) return sub;
          outHeaders.push([rawKey, `Basic ${toBase64Utf8(sub.value)}`]);
          continue;
        }
      }
    }
    const sub = substituteSentinelString(rawVal);
    if (!sub.ok) return sub;
    outHeaders.push([rawKey, sub.value]);
  }

  const bodyRes = transformAuthBody({
    method: input.method ?? "GET",
    body: input.body,
    contentType: explicitContentType ?? input.contentType ?? null,
    pureCredentialRe,
    containsCandidate: (val) => val.includes(prefix),
    substituteValue: (val, o) =>
      substituteSentinelString(val, { ...o, allowNewlines: true }),
  });
  if (!bodyRes.ok) return bodyRes;

  const findKnownSentinelNames = (text: string): string[] => {
    if (!text.includes(prefix)) return [];
    const found: string[] = [];
    for (const match of text.matchAll(new RegExp(sentinelPatternSource, "g"))) {
      const secret = input.secretsByPlaceholder.get(match[0]);
      if (secret) found.push(secret.name);
    }
    return found;
  };

  const scan = scanUnsubstitutedLocations({
    finalPath,
    finalSearch: queryRes.search,
    outgoingBodyText: bodyRes.outgoingBodyText,
    isFormUrlEncoded: bodyRes.isFormUrlEncoded,
    findKnownNames: findKnownSentinelNames,
  });

  const finalUrl = `${urlPrefix}${finalPath}${queryRes.search ? `?${queryRes.search}` : ""}`;
  return {
    ok: true,
    url: finalUrl,
    headers: outHeaders,
    hasBody: bodyRes.hasBody,
    body: bodyRes.outgoingBody,
    bodyMutated: bodyRes.bodyMutated,
    secretsUsed: Array.from(secretsUsed),
    unsubstitutedPlaceholders: scan.unsubstitutedPlaceholders,
    unsubstitutedLocations: scan.unsubstitutedLocations,
  };
};
