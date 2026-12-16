import crypto from "node:crypto";
import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { pipeline } from "node:stream";
import tls from "node:tls";
import { createWebSocketStream, WebSocketServer, type WebSocket } from "ws";
import {
  buildRedactionPatterns,
  DEFAULT_REDACTION_MARKER,
  hostAllowed,
  isPrivateIp as defaultIsPrivateIp,
  MAX_BODY_INSPECT_BYTES,
  normalizeHost,
  redactString,
  substituteSentinelRequest,
  type SentinelSecret,
  type SentinelSubstitutionSuccess,
} from "../index.js";
import { createRedactionTransform } from "./redactStream.js";
import { createCertificateAuthority } from "./x509.js";

const DEFAULT_PLACEHOLDER_PREFIX = "vlt_sec_";
const DEFAULT_RELAY_PORT = 18080;
const MAX_WS_PAYLOAD_BYTES = 512 * 1024;
const DEFAULT_UNSUBSTITUTED_HEADER = "x-vault-unsubstituted-placeholders";

export interface EgressVaultedSecretInput {
  /** Canonical secret name (preferred). */
  name?: string;
  /** Legacy alias for `name` (supported for compatibility). */
  envName?: string;
  value: string;
  hosts?: string[];
}

export interface VmAssetsConfig {
  egressRelayScript: string;
  nodeProxyPreloadScript: string;
  assetsFingerprint: string;
  workDir?: string;
  optDir?: string;
  caFilename?: string;
}

export interface EgressProxyOptions {
  caCertPem?: string;
  caKeyPem?: string;
  caOrganization?: string;
  caCommonName?: string;
  placeholderPrefix?: string;
  redactionMarker?: string;
  matchSubdomains?: boolean;
  enableBodyAuth?: boolean;
  unsubstitutedPlaceholderHeader?: string;
  isPrivateIp?: (host: string) => boolean;
  sessionTtlMs?: number;
  relayPort?: number;
  tunnelUrl?: string;
  vmAssets?: VmAssetsConfig;
  formatBlockedMessage?: (info: {
    secretName: string;
    host: string;
    allowedHosts: string[];
    reason?: string;
  }) => string;
  allowPrivateUpstreamForTests?: boolean;
  allowInsecureUpstreamForTests?: boolean;
  customLookup?: typeof dns.lookup;
}

export interface PreparedSandboxExec {
  placeholderEnv: Record<string, string>;
  proxyEnv: Record<string, string>;
  setupPrefix: string;
  egressToken: string;
}

export interface EgressProxy {
  caCertPem: string;
  caFingerprint: string;
  mitmKeepAliveTimeoutMs: number;
  prepareSandboxExec: (
    sandboxId: string,
    vaultedSecrets: ReadonlyArray<EgressVaultedSecretInput>,
    fallbackTunnelUrl?: string,
    existingEnv?: Record<string, string | undefined>,
  ) => PreparedSandboxExec;
  evictSandboxSession: (sandboxId: string) => void;
  handleHttpBootstrap: (
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ) => boolean;
  attachToServer: (httpServer: http.Server) => void;
  close: () => void;
}

interface EgressSession {
  sandboxId: string;
  egressToken: string;
  placeholderByName: Map<string, string>;
  secretsByPlaceholder: Map<string, SentinelSecret>;
  interceptedHosts: string[];
  redactionPatterns: string[];
  lastAccessAt: number;
}

interface MitmTlsSocket extends tls.TLSSocket {
  _vaultMeta?: {
    targetHost: string;
    targetPort: number;
    egressToken: string;
  };
}

const constantTimeEqual = (a: unknown, b: unknown): boolean => {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
};

const parseTarget = (raw: string | null): { host: string; port: number } | null => {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("[")) {
    const end = trimmed.indexOf("]");
    if (end === -1) return null;
    const host = trimmed.slice(1, end).toLowerCase();
    const portStr = trimmed.slice(end + 1).replace(/^:/, "");
    const port = portStr ? Number(portStr) : 443;
    if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
      return null;
    }
    return { host, port };
  }
  const colon = trimmed.lastIndexOf(":");
  const host = (colon === -1 ? trimmed : trimmed.slice(0, colon))
    .toLowerCase()
    .replace(/\.$/, "");
  const port = colon === -1 ? 443 : Number(trimmed.slice(colon + 1));
  if (
    !host ||
    /[\s/\\@]/.test(host) ||
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535
  ) {
    return null;
  }
  return { host, port };
};

const extractHeaderHost = (rawHostHeader: string | string[] | undefined): string => {
  const raw = Array.isArray(rawHostHeader) ? rawHostHeader[0] : rawHostHeader;
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim().toLowerCase();
  if (trimmed.startsWith("[")) {
    const end = trimmed.indexOf("]");
    return end === -1 ? "" : trimmed.slice(1, end);
  }
  const colon = trimmed.lastIndexOf(":");
  return (colon === -1 ? trimmed : trimmed.slice(0, colon)).replace(/\.$/, "");
};

const toWsUrl = (httpUrl: string): string => {
  const trimmed = String(httpUrl || "").trim().replace(/\/+$/, "");
  if (trimmed.startsWith("https://")) return "wss://" + trimmed.slice(8);
  if (trimmed.startsWith("http://")) return "ws://" + trimmed.slice(7);
  return trimmed;
};

const toHttpUrl = (urlStr: string): string => {
  const trimmed = String(urlStr || "").trim().replace(/\/+$/, "");
  if (trimmed.startsWith("wss://")) return "https://" + trimmed.slice(6);
  if (trimmed.startsWith("ws://")) return "http://" + trimmed.slice(5);
  return trimmed;
};

const deleteHeaderCaseInsensitive = (
  headers: http.OutgoingHttpHeaders,
  targetLower: string,
): void => {
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === targetLower) delete headers[key];
  }
};

const setHeaderCaseInsensitive = (
  headers: http.OutgoingHttpHeaders,
  name: string,
  value: string,
): void => {
  deleteHeaderCaseInsensitive(headers, name.toLowerCase());
  headers[name] = value;
};

const toOutgoingHeaders = (
  entries: ReadonlyArray<[string, string]>,
): http.OutgoingHttpHeaders => {
  const headers: http.OutgoingHttpHeaders = {};
  for (const [k, v] of entries) {
    const existing = headers[k];
    if (existing === undefined) {
      headers[k] = v;
    } else if (Array.isArray(existing)) {
      existing.push(v);
    } else {
      headers[k] = [String(existing), v];
    }
  }
  return headers;
};

const shouldInspectRequestBody = (
  method: string,
  contentType: string | null,
  contentLengthHeader: string | string[] | undefined,
): boolean => {
  const upper = method.toUpperCase();
  if (upper === "GET" || upper === "HEAD") return false;
  const rawLen = Array.isArray(contentLengthHeader)
    ? contentLengthHeader[0]
    : contentLengthHeader;
  if (rawLen !== undefined) {
    const parsedLen = Number(rawLen);
    if (Number.isFinite(parsedLen) && (parsedLen <= 0 || parsedLen > MAX_BODY_INSPECT_BYTES)) {
      return false;
    }
  }
  const mime = (contentType ?? "").split(";")[0].trim().toLowerCase();
  return (
    mime === "application/json" ||
    mime.endsWith("+json") ||
    mime === "application/x-www-form-urlencoded" ||
    mime === "" ||
    mime === "text/plain"
  );
};

const buildSetupPrefix = ({
  caCertPem,
  caFingerprint,
  tunnelUrl,
  egressToken,
  interceptedHosts,
  relayPort,
  vmAssets,
}: {
  caCertPem: string;
  caFingerprint: string;
  tunnelUrl: string;
  egressToken: string;
  interceptedHosts: string[];
  relayPort: number;
  vmAssets: VmAssetsConfig;
}): string => {
  const workDir = vmAssets.workDir || "/tmp/.vault-egress";
  const optDir = vmAssets.optDir || "/opt/vault";
  const caFilename = vmAssets.caFilename || "vault-egress-ca.crt";
  const caB64 = Buffer.from(caCertPem, "utf8").toString("base64");
  const configB64 = Buffer.from(
    JSON.stringify({ tunnelUrl, egressToken, interceptedHosts }),
    "utf8",
  ).toString("base64");
  const httpBase = toHttpUrl(tunnelUrl);
  return `(
  mkdir -p '${workDir}'
  if [ "$(cat '${workDir}/ca.fp' 2>/dev/null || true)" != '${caFingerprint}' ]; then
    printf '%s' '${caB64}' | base64 -d > "${workDir}/ca.crt.tmp.$$" && mv "${workDir}/ca.crt.tmp.$$" '${workDir}/ca.crt'
    if [ -d /usr/local/share/ca-certificates ]; then
      cp '${workDir}/ca.crt' '/usr/local/share/ca-certificates/${caFilename}'
      update-ca-certificates >/dev/null 2>&1 || cat '${workDir}/ca.crt' >> /etc/ssl/certs/ca-certificates.crt
    elif [ -f /etc/ssl/certs/ca-certificates.crt ]; then
      cat '${workDir}/ca.crt' >> /etc/ssl/certs/ca-certificates.crt
    fi
    printf '%s' '${caFingerprint}' > "${workDir}/ca.fp.tmp.$$" && mv "${workDir}/ca.fp.tmp.$$" '${workDir}/ca.fp'
  fi
  printf '%s' '${configB64}' | base64 -d > "${workDir}/config.json.tmp.$$" && mv "${workDir}/config.json.tmp.$$" '${workDir}/config.json'
  _assets_changed=0
  if [ "$(cat '${workDir}/assets.fp' 2>/dev/null || true)" != '${vmAssets.assetsFingerprint}' ] || [ ! -f '${workDir}/egress-relay.js' ] || [ ! -f '${workDir}/node-proxy-preload.js' ]; then
    _assets_changed=1
    if curl -fsS --noproxy '*' -H 'x-egress-token: ${egressToken}' '${httpBase}/egress-bootstrap/egress-relay.js' -o "${workDir}/egress-relay.js.tmp.$$" 2>/dev/null; then
      mv "${workDir}/egress-relay.js.tmp.$$" '${workDir}/egress-relay.js'
    elif [ -f '${optDir}/egress-relay.js' ]; then
      cp '${optDir}/egress-relay.js' "${workDir}/egress-relay.js.tmp.$$" && mv "${workDir}/egress-relay.js.tmp.$$" '${workDir}/egress-relay.js'
    fi
    if curl -fsS --noproxy '*' -H 'x-egress-token: ${egressToken}' '${httpBase}/egress-bootstrap/node-proxy-preload.js' -o "${workDir}/node-proxy-preload.js.tmp.$$" 2>/dev/null; then
      mv "${workDir}/node-proxy-preload.js.tmp.$$" '${workDir}/node-proxy-preload.js'
    elif [ -f '${optDir}/node-proxy-preload.js' ]; then
      cp '${optDir}/node-proxy-preload.js' "${workDir}/node-proxy-preload.js.tmp.$$" && mv "${workDir}/node-proxy-preload.js.tmp.$$" '${workDir}/node-proxy-preload.js'
    elif [ ! -f '${workDir}/node-proxy-preload.js' ]; then
      printf '' > "${workDir}/node-proxy-preload.js.tmp.$$" && mv "${workDir}/node-proxy-preload.js.tmp.$$" '${workDir}/node-proxy-preload.js'
    fi
    if [ -f '${workDir}/egress-relay.js' ] && [ -f '${workDir}/node-proxy-preload.js' ]; then
      printf '%s' '${vmAssets.assetsFingerprint}' > "${workDir}/assets.fp.tmp.$$" && mv "${workDir}/assets.fp.tmp.$$" '${workDir}/assets.fp'
    fi
  fi
  if [ "$_assets_changed" = "1" ] && [ -f '${workDir}/relay.pid' ]; then
    _old_pid=$(cat '${workDir}/relay.pid' 2>/dev/null || true)
    [ -n "$_old_pid" ] && kill "$_old_pid" 2>/dev/null || true
    rm -f '${workDir}/relay.pid'
  fi
  if ! (exec 3<>/dev/tcp/127.0.0.1/${relayPort}) 2>/dev/null; then
    nohup env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u NODE_OPTIONS node '${workDir}/egress-relay.js' >'${workDir}/relay.log' 2>&1 </dev/null &
    for _i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
      (exec 3<>/dev/tcp/127.0.0.1/${relayPort}) 2>/dev/null && { exec 3>&- 3<&-; break; }
      sleep 0.05
    done
  fi
) >/dev/null 2>&1 || true`;
};

/**
 * Create a Node.js transparent TLS-MITM egress proxy that maps vaulted secrets
 * to per-session sentinel placeholders and enforces host allowlisting,
 * top-level JSON/form body auth, SSRF IP checks, and streaming redaction.
 */
export const createEgressProxy = ({
  caCertPem,
  caKeyPem,
  caOrganization,
  caCommonName,
  placeholderPrefix = DEFAULT_PLACEHOLDER_PREFIX,
  redactionMarker = DEFAULT_REDACTION_MARKER,
  matchSubdomains = false,
  enableBodyAuth = true,
  unsubstitutedPlaceholderHeader = DEFAULT_UNSUBSTITUTED_HEADER,
  isPrivateIp = defaultIsPrivateIp,
  sessionTtlMs = 4 * 60 * 60 * 1000,
  relayPort = DEFAULT_RELAY_PORT,
  tunnelUrl: defaultTunnelUrl,
  vmAssets,
  formatBlockedMessage,
  allowPrivateUpstreamForTests = false,
  allowInsecureUpstreamForTests = false,
  customLookup,
}: EgressProxyOptions = {}): EgressProxy => {
  const ca = createCertificateAuthority({
    certPem: caCertPem,
    keyPem: caKeyPem,
    organization: caOrganization,
    commonName: caCommonName,
  });
  const sessionsBySandbox = new Map<string, EgressSession>();
  const sessionsByToken = new Map<string, EgressSession>();
  const activeTlsSockets = new Set<tls.TLSSocket>();
  const upstreamAgent = new https.Agent({
    keepAlive: true,
    maxSockets: 64,
  });

  const pruneSessions = (now = Date.now()) => {
    for (const [sbId, session] of sessionsBySandbox.entries()) {
      if (now - session.lastAccessAt > sessionTtlMs) {
        sessionsBySandbox.delete(sbId);
        sessionsByToken.delete(session.egressToken);
      }
    }
  };

  const cleanupInterval = setInterval(() => pruneSessions(), 5 * 60 * 1000);
  if (cleanupInterval.unref) cleanupInterval.unref();

  const evictSandboxSession = (sandboxId: string) => {
    const existing = sessionsBySandbox.get(sandboxId);
    if (!existing) return;
    sessionsBySandbox.delete(sandboxId);
    sessionsByToken.delete(existing.egressToken);
  };

  const findSessionByToken = (token: unknown): EgressSession | null => {
    if (typeof token !== "string" || !token) return null;
    pruneSessions();
    const direct = sessionsByToken.get(token);
    if (direct && constantTimeEqual(direct.egressToken, token)) {
      direct.lastAccessAt = Date.now();
      return direct;
    }
    return null;
  };

  const prepareSandboxExec = (
    sandboxId: string,
    vaultedSecrets: ReadonlyArray<EgressVaultedSecretInput>,
    fallbackTunnelUrl?: string,
    existingEnv: Record<string, string | undefined> = {},
  ): PreparedSandboxExec => {
    pruneSessions();
    const existing = sessionsBySandbox.get(sandboxId);
    const egressToken = existing
      ? existing.egressToken
      : crypto.randomBytes(32).toString("hex");
    const placeholderByName = existing
      ? new Map(existing.placeholderByName)
      : new Map<string, string>();
    const secretsByPlaceholder = new Map<string, SentinelSecret>();
    const placeholderEnv: Record<string, string> = {};
    const hostSet = new Set<string>();

    for (const item of vaultedSecrets || []) {
      const secretName = item?.name ?? item?.envName;
      if (typeof secretName !== "string" || !secretName || typeof item.value !== "string") {
        continue;
      }
      let placeholder = placeholderByName.get(secretName);
      if (!placeholder) {
        placeholder = `${placeholderPrefix}${crypto.randomBytes(16).toString("hex")}`;
        placeholderByName.set(secretName, placeholder);
      }
      const hosts = Array.isArray(item.hosts)
        ? item.hosts.map(normalizeHost).filter((h) => h && h !== "*")
        : [];
      for (const h of hosts) hostSet.add(h);
      secretsByPlaceholder.set(placeholder, {
        name: secretName,
        value: item.value,
        hosts,
      });
      placeholderEnv[secretName] = placeholder;
    }

    const interceptedHosts = [...hostSet];
    const redactionPatterns = buildRedactionPatterns(
      Array.from(secretsByPlaceholder.values()),
    );
    const session: EgressSession = {
      sandboxId,
      egressToken,
      placeholderByName,
      secretsByPlaceholder,
      interceptedHosts,
      redactionPatterns,
      lastAccessAt: Date.now(),
    };
    sessionsBySandbox.set(sandboxId, session);
    sessionsByToken.set(egressToken, session);

    const tunnelUrl = toWsUrl(defaultTunnelUrl || fallbackTunnelUrl || "");
    if (interceptedHosts.length === 0 || !tunnelUrl) {
      return {
        placeholderEnv,
        proxyEnv: {},
        setupPrefix: "",
        egressToken,
      };
    }

    const workDir = vmAssets?.workDir || "/tmp/.vault-egress";
    const relayUrl = `http://127.0.0.1:${relayPort}`;
    const existingNodeOpts =
      typeof existingEnv.NODE_OPTIONS === "string"
        ? existingEnv.NODE_OPTIONS.trim()
        : "";
    const preloadFlag = `--require ${workDir}/node-proxy-preload.js`;
    const mergedNodeOpts = existingNodeOpts
      ? `${existingNodeOpts} ${preloadFlag}`
      : preloadFlag;

    const proxyEnv: Record<string, string> = {
      HTTP_PROXY: relayUrl,
      HTTPS_PROXY: relayUrl,
      http_proxy: relayUrl,
      https_proxy: relayUrl,
      NO_PROXY: "localhost,127.0.0.1,::1",
      no_proxy: "localhost,127.0.0.1,::1",
      SSL_CERT_FILE: "/etc/ssl/certs/ca-certificates.crt",
      REQUESTS_CA_BUNDLE: "/etc/ssl/certs/ca-certificates.crt",
      CURL_CA_BUNDLE: "/etc/ssl/certs/ca-certificates.crt",
      PIP_CERT: "/etc/ssl/certs/ca-certificates.crt",
      NODE_EXTRA_CA_CERTS: `${workDir}/ca.crt`,
      DENO_CERT: `${workDir}/ca.crt`,
      DENO_TLS_CA_STORE: "mozilla,system",
      NODE_USE_ENV_PROXY: "1",
      ...(vmAssets ? { NODE_OPTIONS: mergedNodeOpts } : {}),
    };

    const setupPrefix = vmAssets
      ? buildSetupPrefix({
          caCertPem: ca.caCertPem,
          caFingerprint: ca.caFingerprint,
          tunnelUrl,
          egressToken,
          interceptedHosts,
          relayPort,
          vmAssets,
        })
      : "";

    return {
      placeholderEnv,
      proxyEnv,
      setupPrefix,
      egressToken,
    };
  };

  const ssrfSafeLookup = (
    hostname: string,
    options: dns.LookupOptions,
    callback: (
      err: NodeJS.ErrnoException | null,
      address: string | dns.LookupAddress[],
      family?: number,
    ) => void,
  ) => {
    const opts = typeof options === "function" ? {} : options;
    const cb = (
      typeof options === "function" ? options : callback
    ) as unknown as (
      err: NodeJS.ErrnoException | null,
      address: string | dns.LookupAddress[],
      family?: number,
    ) => void;
    const resolver = customLookup || dns.lookup;
    resolver(hostname, { ...opts, all: true }, (err, addresses) => {
      if (err) return cb(err, "");
      const list = Array.isArray(addresses) ? addresses : [addresses];
      if (!allowPrivateUpstreamForTests && isPrivateIp) {
        for (const entry of list) {
          const addr = typeof entry === "string" ? entry : entry.address;
          if (isPrivateIp(addr)) {
            return cb(
              new Error(`Blocked upstream connection to private IP ${addr}`),
              "",
            );
          }
        }
      }
      if (opts && opts.all) {
        return cb(null, list as dns.LookupAddress[]);
      }
      const first = list[0];
      if (!first) return cb(new Error(`No DNS result for ${hostname}`), "");
      return cb(null, first.address, first.family);
    });
  };

  const writeBlockedResponse = (
    clientRes: http.ServerResponse,
    targetHost: string,
    sub: {
      status: number;
      code: string;
      error: string;
      secretName?: string;
      allowedHosts?: string[];
    },
  ) => {
    const allowedList =
      sub.allowedHosts && sub.allowedHosts.length > 0
        ? sub.allowedHosts.join(", ")
        : "none";
    const secretName = sub.secretName ?? "";
    const message =
      sub.code === "host_not_allowed" && formatBlockedMessage
        ? formatBlockedMessage({
            secretName,
            host: targetHost,
            allowedHosts: sub.allowedHosts ?? [],
            reason: sub.error,
          })
        : sub.code === "host_not_allowed"
          ? `Vault Proxy blocked secret "${secretName}" for host "${targetHost}" (allowed hosts: ${allowedList}).`
          : sub.error;

    clientRes.writeHead(sub.status || 403, {
      "content-type": "application/json",
    });
    clientRes.end(
      JSON.stringify({
        error:
          sub.code === "host_not_allowed" ? "vault_host_not_allowed" : sub.code,
        secret: secretName,
        host: targetHost,
        allowed_hosts: sub.allowedHosts ?? [],
        message,
      }),
    );
  };

  const forwardToUpstream = ({
    clientReq,
    clientRes,
    session,
    targetHost,
    targetPort,
    sub,
    bufferedBody,
    streamedChunks,
  }: {
    clientReq: http.IncomingMessage;
    clientRes: http.ServerResponse;
    session: EgressSession;
    targetHost: string;
    targetPort: number;
    sub: SentinelSubstitutionSuccess;
    bufferedBody?: Buffer;
    streamedChunks?: Buffer[];
  }) => {
    const forwardHeaders = toOutgoingHeaders(sub.headers);
    if (bufferedBody !== undefined) {
      if (sub.bodyMutated && sub.body != null) {
        const outBuf =
          typeof sub.body === "string"
            ? Buffer.from(sub.body, "utf8")
            : Buffer.from(sub.body as Uint8Array);
        deleteHeaderCaseInsensitive(forwardHeaders, "transfer-encoding");
        setHeaderCaseInsensitive(
          forwardHeaders,
          "content-length",
          String(outBuf.byteLength),
        );
        bufferedBody = outBuf;
      }
    }
    if (session.redactionPatterns.length > 0) {
      setHeaderCaseInsensitive(forwardHeaders, "accept-encoding", "identity");
    }

    const isHeadRequest = (clientReq.method || "").toUpperCase() === "HEAD";
    const upstreamReq = https.request(
      {
        hostname: targetHost,
        port: targetPort,
        path: sub.url,
        method: clientReq.method,
        headers: forwardHeaders,
        agent: upstreamAgent,
        lookup: ssrfSafeLookup as unknown as typeof dns.lookup,
        rejectUnauthorized: !allowInsecureUpstreamForTests,
      },
      (upstreamRes) => {
        const shouldRedactBody =
          !isHeadRequest && session.redactionPatterns.length > 0;
        const cleanHeaders: http.OutgoingHttpHeaders = {};
        for (const [k, v] of Object.entries(upstreamRes.headers)) {
          if (k.toLowerCase() === "content-length" && shouldRedactBody) {
            continue;
          }
          if (Array.isArray(v)) {
            cleanHeaders[k] = v.map((item) =>
              redactString(item, session.redactionPatterns, redactionMarker),
            );
          } else if (typeof v === "string") {
            cleanHeaders[k] = redactString(
              v,
              session.redactionPatterns,
              redactionMarker,
            );
          } else if (v !== undefined) {
            cleanHeaders[k] = v;
          }
        }
        if (sub.unsubstitutedPlaceholders.length > 0) {
          cleanHeaders[unsubstitutedPlaceholderHeader] =
            sub.unsubstitutedPlaceholders.join(", ");
        }
        clientRes.writeHead(upstreamRes.statusCode || 502, cleanHeaders);
        if (isHeadRequest) {
          upstreamRes.resume();
          clientRes.end();
          return;
        }
        if (shouldRedactBody) {
          const redactor = createRedactionTransform(
            session.redactionPatterns,
            redactionMarker,
          );
          pipeline(upstreamRes, redactor, clientRes, (err) => {
            if (err && !clientRes.destroyed) clientRes.destroy();
          });
        } else {
          pipeline(upstreamRes, clientRes, (err) => {
            if (err && !clientRes.destroyed) clientRes.destroy();
          });
        }
      },
    );

    upstreamReq.on("error", (err) => {
      const scrubbedMessage = redactString(
        err.message,
        session.redactionPatterns,
        redactionMarker,
      );
      if (!clientRes.headersSent) {
        clientRes.writeHead(502, { "content-type": "application/json" });
        clientRes.end(
          JSON.stringify({
            error: "upstream_error",
            message: scrubbedMessage,
          }),
        );
      } else if (!clientRes.destroyed) {
        clientRes.destroy();
      }
    });

    clientRes.on("close", () => {
      if (!clientRes.writableEnded && !upstreamReq.destroyed) {
        upstreamReq.destroy();
      }
    });
    clientReq.on("error", () => {
      if (!upstreamReq.destroyed) upstreamReq.destroy();
    });

    if (bufferedBody !== undefined) {
      if (bufferedBody.byteLength > 0) upstreamReq.write(bufferedBody);
      upstreamReq.end();
      return;
    }

    if (streamedChunks && streamedChunks.length > 0) {
      for (const chunk of streamedChunks) {
        upstreamReq.write(chunk);
      }
    }
    clientReq.resume();
    clientReq.pipe(upstreamReq);
  };

  // Shared non-listening HTTP/1.1 server that processes MITM-terminated TLS sockets.
  const mitmHttpServer = http.createServer((clientReq, clientRes) => {
    const meta = (clientReq.socket as MitmTlsSocket)?._vaultMeta;
    if (!meta) {
      clientRes.writeHead(500, { "content-type": "text/plain" });
      clientRes.end("Missing MITM tunnel metadata");
      return;
    }
    const { targetHost, targetPort, egressToken } = meta;
    const session = findSessionByToken(egressToken);
    if (!session) {
      clientRes.writeHead(401, {
        "content-type": "application/json",
        connection: "close",
      });
      clientRes.end(
        JSON.stringify({
          error: "vault_session_expired",
          message: "Sandbox vault egress session was evicted or expired.",
        }),
      );
      return;
    }
    if (
      !hostAllowed(targetHost, session.interceptedHosts, { matchSubdomains })
    ) {
      clientRes.writeHead(403, {
        "content-type": "application/json",
        connection: "close",
      });
      clientRes.end(
        JSON.stringify({
          error: "vault_host_not_allowed",
          host: targetHost,
          message: `Host "${targetHost}" is no longer in this sandbox's permitted vault hosts.`,
        }),
      );
      return;
    }

    const reqHost = extractHeaderHost(clientReq.headers.host);
    if (!reqHost || reqHost !== normalizeHost(targetHost)) {
      clientRes.writeHead(400, { "content-type": "application/json" });
      clientRes.end(
        JSON.stringify({
          error: "host_mismatch",
          message: `HTTP Host header "${reqHost}" does not match TLS target "${targetHost}"`,
        }),
      );
      return;
    }

    const rawCt = clientReq.headers["content-type"];
    const contentType = Array.isArray(rawCt) ? rawCt[0] : (rawCt ?? null);
    const method = clientReq.method || "GET";

    if (
      enableBodyAuth &&
      shouldInspectRequestBody(
        method,
        contentType,
        clientReq.headers["content-length"],
      )
    ) {
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let settled = false;

      const onData = (chunk: Buffer) => {
        if (settled) return;
        totalBytes += chunk.length;
        if (totalBytes > MAX_BODY_INSPECT_BYTES) {
          settled = true;
          clientReq.pause();
          cleanupListeners();
          chunks.push(chunk);
          const sub = substituteSentinelRequest({
            targetHost,
            url: clientReq.url || "/",
            method,
            headers: clientReq.headers,
            body: null,
            contentType,
            secretsByPlaceholder: session.secretsByPlaceholder,
            placeholderPrefix,
            matchSubdomains,
          });
          if (!sub.ok) {
            writeBlockedResponse(clientRes, targetHost, sub);
            clientReq.destroy();
            return;
          }
          forwardToUpstream({
            clientReq,
            clientRes,
            session,
            targetHost,
            targetPort,
            sub,
            streamedChunks: chunks,
          });
          return;
        }
        chunks.push(chunk);
      };

      const onEnd = () => {
        if (settled) return;
        settled = true;
        cleanupListeners();
        const rawBuf = Buffer.concat(chunks);
        const sub = substituteSentinelRequest({
          targetHost,
          url: clientReq.url || "/",
          method,
          headers: clientReq.headers,
          body: rawBuf.byteLength > 0 ? new Uint8Array(rawBuf) : null,
          contentType,
          secretsByPlaceholder: session.secretsByPlaceholder,
          placeholderPrefix,
          matchSubdomains,
        });
        if (!sub.ok) {
          writeBlockedResponse(clientRes, targetHost, sub);
          return;
        }
        forwardToUpstream({
          clientReq,
          clientRes,
          session,
          targetHost,
          targetPort,
          sub,
          bufferedBody: rawBuf,
        });
      };

      const onError = () => {
        if (settled) return;
        settled = true;
        cleanupListeners();
      };

      const cleanupListeners = () => {
        clientReq.off("data", onData);
        clientReq.off("end", onEnd);
        clientReq.off("error", onError);
      };

      clientReq.on("data", onData);
      clientReq.on("end", onEnd);
      clientReq.on("error", onError);
      return;
    }

    const sub = substituteSentinelRequest({
      targetHost,
      url: clientReq.url || "/",
      method,
      headers: clientReq.headers,
      body: null,
      contentType,
      secretsByPlaceholder: session.secretsByPlaceholder,
      placeholderPrefix,
      matchSubdomains,
    });
    if (!sub.ok) {
      writeBlockedResponse(clientRes, targetHost, sub);
      clientReq.resume();
      return;
    }
    forwardToUpstream({
      clientReq,
      clientRes,
      session,
      targetHost,
      targetPort,
      sub,
    });
  });

  // Support WebSocket upgrades inside TLS (wss://) with live session + host checks
  mitmHttpServer.on("upgrade", (clientReq, clientSocket, head) => {
    const meta = (clientSocket as MitmTlsSocket)?._vaultMeta;
    if (!meta) {
      clientSocket.end("HTTP/1.1 500 Internal Server Error\r\n\r\n");
      return;
    }
    const { targetHost, targetPort, egressToken } = meta;
    const session = findSessionByToken(egressToken);
    if (!session) {
      clientSocket.end("HTTP/1.1 401 Unauthorized\r\n\r\n");
      return;
    }
    if (
      !hostAllowed(targetHost, session.interceptedHosts, { matchSubdomains })
    ) {
      clientSocket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
      return;
    }
    const reqHost = extractHeaderHost(clientReq.headers.host);
    if (!reqHost || reqHost !== normalizeHost(targetHost)) {
      clientSocket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
      return;
    }
    const sub = substituteSentinelRequest({
      targetHost,
      url: clientReq.url || "/",
      method: clientReq.method || "GET",
      headers: clientReq.headers,
      secretsByPlaceholder: session.secretsByPlaceholder,
      placeholderPrefix,
      matchSubdomains,
    });
    if (!sub.ok) {
      clientSocket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
      return;
    }
    const upstreamReq = https.request({
      hostname: targetHost,
      port: targetPort,
      path: sub.url,
      method: clientReq.method,
      headers: toOutgoingHeaders(sub.headers),
      lookup: ssrfSafeLookup as unknown as typeof dns.lookup,
      rejectUnauthorized: !allowInsecureUpstreamForTests,
    });
    upstreamReq.on("upgrade", (upstreamRes, upstreamSocket, upstreamHead) => {
      let resp = `HTTP/1.1 101 ${upstreamRes.statusMessage || "Switching Protocols"}\r\n`;
      for (const [k, v] of Object.entries(upstreamRes.headers)) {
        const vals = Array.isArray(v) ? v : [v];
        for (const val of vals) {
          if (val !== undefined) {
            resp += `${k}: ${redactString(String(val), session.redactionPatterns, redactionMarker)}\r\n`;
          }
        }
      }
      resp += "\r\n";
      clientSocket.write(resp);
      if (upstreamHead && upstreamHead.length > 0) {
        clientSocket.write(upstreamHead);
      }
      if (head && head.length > 0) upstreamSocket.write(head);
      upstreamSocket.pipe(clientSocket);
      clientSocket.pipe(upstreamSocket);
      upstreamSocket.on("error", () => clientSocket.destroy());
      clientSocket.on("error", () => upstreamSocket.destroy());
    });
    upstreamReq.on("response", (upstreamRes) => {
      upstreamRes.resume();
      clientSocket.end(
        `HTTP/1.1 ${upstreamRes.statusCode || 502} ${upstreamRes.statusMessage || "Bad Gateway"}\r\n\r\n`,
      );
    });
    upstreamReq.on("error", () => {
      clientSocket.end("HTTP/1.1 502 Bad Gateway\r\n\r\n");
    });
    upstreamReq.end();
  });

  // Keep MITM HTTP/1.1 sockets alive past client pool idle timeouts (Deno/reqwest 90s).
  mitmHttpServer.keepAliveTimeout = 120 * 1000;
  mitmHttpServer.headersTimeout = 125 * 1000;

  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: MAX_WS_PAYLOAD_BYTES,
  });

  const handleHttpBootstrap = (
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): boolean => {
    if (!vmAssets || req.method !== "GET") return false;
    const urlPath = (req.url || "").split("?")[0];
    if (
      urlPath !== "/egress-bootstrap/egress-relay.js" &&
      urlPath !== "/egress-bootstrap/node-proxy-preload.js"
    ) {
      return false;
    }
    const session = findSessionByToken(req.headers["x-egress-token"]);
    if (!session) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "unauthorized" }));
      return true;
    }
    const body = urlPath.endsWith("egress-relay.js")
      ? vmAssets.egressRelayScript
      : vmAssets.nodeProxyPreloadScript;
    res.writeHead(200, {
      "content-type": "application/javascript; charset=utf-8",
    });
    res.end(body);
    return true;
  };

  const attachToServer = (httpServer: http.Server) => {
    httpServer.on("upgrade", (req, socket, head) => {
      let parsedUrl: URL;
      try {
        parsedUrl = new URL(req.url || "/", "http://localhost");
      } catch {
        socket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
        return;
      }
      if (parsedUrl.pathname !== "/egress-connect") {
        socket.end("HTTP/1.1 404 Not Found\r\n\r\n");
        return;
      }
      const session = findSessionByToken(req.headers["x-egress-token"]);
      if (!session) {
        socket.end("HTTP/1.1 401 Unauthorized\r\n\r\n");
        return;
      }
      const target = parseTarget(parsedUrl.searchParams.get("target"));
      if (!target) {
        socket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
        return;
      }
      if (!allowPrivateUpstreamForTests && isPrivateIp(target.host)) {
        socket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
        return;
      }
      if (
        !hostAllowed(target.host, session.interceptedHosts, { matchSubdomains })
      ) {
        socket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
        return;
      }

      wss.handleUpgrade(req, socket, head, (ws: WebSocket) => {
        const wsStream = createWebSocketStream(ws);
        wsStream.on("error", () => ws.terminate());
        const wsPingInterval = setInterval(() => {
          if (ws.readyState === ws.OPEN) {
            try {
              ws.ping();
            } catch {
              // Ignore ping errors on closing socket
            }
          }
        }, 25 * 1000);
        if (wsPingInterval.unref) wsPingInterval.unref();
        ws.on("close", () => clearInterval(wsPingInterval));

        const { cert, key } = ca.getLeafCert(target.host);
        const tlsSocket = new tls.TLSSocket(wsStream, {
          isServer: true,
          cert,
          key,
          ALPNProtocols: ["http/1.1"],
        }) as MitmTlsSocket;

        tlsSocket._vaultMeta = {
          targetHost: target.host,
          targetPort: target.port,
          egressToken: session.egressToken,
        };
        tlsSocket.once("secure", () => {
          if (
            tlsSocket.servername &&
            net.isIP(target.host) === 0 &&
            normalizeHost(tlsSocket.servername) !== normalizeHost(target.host)
          ) {
            tlsSocket.destroy(
              new Error(
                `SNI "${tlsSocket.servername}" does not match CONNECT target "${target.host}"`,
              ),
            );
          }
        });
        activeTlsSockets.add(tlsSocket);
        tlsSocket.on("close", () => activeTlsSockets.delete(tlsSocket));
        tlsSocket.on("error", () => {
          activeTlsSockets.delete(tlsSocket);
          if (!wsStream.destroyed) wsStream.destroy();
        });
        mitmHttpServer.emit("connection", tlsSocket);
      });
    });
  };

  const close = () => {
    clearInterval(cleanupInterval);
    upstreamAgent.destroy();
    for (const sock of activeTlsSockets) sock.destroy();
    activeTlsSockets.clear();
    for (const client of wss.clients) client.terminate();
    wss.close();
    mitmHttpServer.closeAllConnections?.();
    if (mitmHttpServer.listening) mitmHttpServer.close();
    sessionsBySandbox.clear();
    sessionsByToken.clear();
  };

  return {
    caCertPem: ca.caCertPem,
    caFingerprint: ca.caFingerprint,
    mitmKeepAliveTimeoutMs: mitmHttpServer.keepAliveTimeout,
    prepareSandboxExec,
    evictSandboxSession,
    handleHttpBootstrap,
    attachToServer,
    close,
  };
};
