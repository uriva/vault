import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import { Readable } from "node:stream";
import { describe, expect, it } from "vitest";
import { createWebSocketStream, WebSocket } from "ws";
import { DEFAULT_REDACTION_MARKER } from "../src/index.js";
import {
  createCertificateAuthority,
  createEgressProxy,
  createRedactionTransform,
} from "../src/node/index.js";

const readStreamText = async (stream: Readable): Promise<string> => {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf8");
};

const startUpstreamHttpsServer = async () => {
  const ca = createCertificateAuthority();
  const leaf = ca.getLeafCert("127.0.0.1");
  const received: Array<{
    method?: string;
    url?: string;
    headers: http.IncomingHttpHeaders;
    body: string;
  }> = [];

  const server = https.createServer(
    { cert: leaf.cert, key: leaf.key },
    (req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks).toString("utf8");
        received.push({
          method: req.method,
          url: req.url,
          headers: { ...req.headers },
          body,
        });
        if (req.url === "/echo-chunked") {
          const auth = req.headers.authorization || "";
          const colonB64 = Buffer.from(
            `${auth.replace(/^Bearer\s+/i, "")}:`,
          ).toString("base64");
          res.writeHead(200, {
            "content-type": "text/plain",
            "x-echo-auth": auth,
          });
          const half = Math.floor(auth.length / 2);
          res.write(`first=${auth.slice(0, half)}`);
          setTimeout(() => {
            res.end(`${auth.slice(half)} b64colon=${colonB64}`);
          }, 10);
          return;
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            ok: true,
            url: req.url,
            authorization: req.headers.authorization ?? null,
            body: body ? JSON.parse(body) : null,
          }),
        );
      });
    },
  );
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  if (!addr || typeof addr === "string") throw new Error("Expected TCP addr");
  return { server, port: addr.port, received };
};

const sendMitmHttpRequest = async ({
  proxyPort,
  egressToken,
  targetHost,
  targetPort,
  caCertPem,
  method,
  path,
  headers = {},
  body = "",
}: {
  proxyPort: number;
  egressToken: string;
  targetHost: string;
  targetPort: number;
  caCertPem: string;
  method: string;
  path: string;
  headers?: Record<string, string>;
  body?: string;
}): Promise<{
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
}> => {
  const ws = new WebSocket(
    `ws://127.0.0.1:${proxyPort}/egress-connect?target=${encodeURIComponent(`${targetHost}:${targetPort}`)}`,
    { headers: { "x-egress-token": egressToken } },
  );
  await new Promise<void>((resolve, reject) => {
    ws.once("open", () => resolve());
    ws.once("error", reject);
  });
  const wsStream = createWebSocketStream(ws);
  const tlsSock = tls.connect({
    socket: wsStream,
    servername: targetHost,
    ca: caCertPem,
  });
  await new Promise<void>((resolve, reject) => {
    tlsSock.once("secureConnect", () => resolve());
    tlsSock.once("error", reject);
  });

  // Write HTTP/1.1 over the already-established TLS MITM socket.
  class PreconnectedAgent extends http.Agent {
    override createConnection() {
      return tlsSock;
    }
  }
  const customRes = await new Promise<{
    status: number;
    headers: http.IncomingHttpHeaders;
    body: string;
  }>((resolve, reject) => {
    const req = http.request(
      {
        hostname: targetHost,
        port: targetPort,
        path,
        method,
        headers: {
          host: targetHost,
          ...(body ? { "content-length": String(Buffer.byteLength(body)) } : {}),
          ...headers,
        },
        agent: new PreconnectedAgent({ keepAlive: false }),
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          resolve({
            status: res.statusCode || 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });

  tlsSock.destroy();
  ws.terminate();
  return customRes;
};

describe("Node X.509 CA & streaming redaction", () => {
  it("mints cached leaf certs with DNS, IPv4, IPv6 SANs and 64-char CN cap", () => {
    const ca = createCertificateAuthority({
      organization: "Test Vault",
      commonName: "Test Egress CA",
    });
    expect(ca.caFingerprint).toMatch(/^[0-9a-f]{64}$/);

    const longHost =
      "very-long-subdomain-label-exceeding-sixty-four-characters-limit.api.example.com";
    const leaf1 = ca.getLeafCert(longHost);
    const leaf2 = ca.getLeafCert(longHost);
    expect(leaf1).toEqual(leaf2);

    const ip4 = ca.getLeafCert("127.0.0.1");
    expect(ip4.cert).toContain("BEGIN CERTIFICATE");
    const ip6 = ca.getLeafCert("[::1]");
    expect(ip6.cert).toContain("BEGIN CERTIFICATE");
  });

  it("scrubs secrets split across arbitrary stream chunks", async () => {
    const secret = "sk_live_split_secret_123456";
    const xform = createRedactionTransform([secret]);
    const input = new Readable({ read() {} });
    input.push("prefix ");
    input.push(secret.slice(0, 8));
    input.push(secret.slice(8, 17));
    input.push(secret.slice(17));
    input.push(" suffix");
    input.push(null);

    const out = await readStreamText(input.pipe(xform));
    expect(out).toBe(`prefix ${DEFAULT_REDACTION_MARKER} suffix`);
    expect(out).not.toContain(secret);
  });
});

describe("createEgressProxy end-to-end TLS MITM", () => {
  it("swaps header + top-level JSON body sentinels, flags non-auth body sentinels, redacts responses, and blocks wrong hosts", async () => {
    const upstream = await startUpstreamHttpsServer();
    const egressProxy = createEgressProxy({
      placeholderPrefix: "vlt_sec_",
      allowPrivateUpstreamForTests: true,
      allowInsecureUpstreamForTests: true,
      customLookup: ((_host: string, opts: unknown, cb?: unknown) => {
        const options = typeof opts === "function" ? undefined : (opts as { all?: boolean });
        const callback = (typeof opts === "function" ? opts : cb) as (
          err: Error | null,
          addr: unknown,
          fam?: number,
        ) => void;
        if (options?.all) {
          callback(null, [{ address: "127.0.0.1", family: 4 }]);
        } else {
          callback(null, "127.0.0.1", 4);
        }
      }) as typeof import("node:dns").lookup,
    });

    const proxyServer = http.createServer((req, res) => {
      if (egressProxy.handleHttpBootstrap(req, res)) return;
      res.writeHead(404).end();
    });
    egressProxy.attachToServer(proxyServer);
    await new Promise<void>((resolve) =>
      proxyServer.listen(0, "127.0.0.1", resolve),
    );
    const addr = proxyServer.address();
    if (!addr || typeof addr === "string") throw new Error("Expected TCP addr");
    const proxyPort = addr.port;

    const realStripe = "rk_live_mitm_stripe_secret_987";
    const realViewChat = "vc_live_mitm_token_654321";

    try {
      const prepared = egressProxy.prepareSandboxExec(
        "sb-mitm-1",
        [
          { name: "STRIPE_API_KEY", value: realStripe, hosts: ["api.stripe.com"] },
          {
            name: "VIEW_CHAT_TOKEN",
            value: realViewChat,
            hosts: ["api.view-chat.com"],
          },
        ],
        `http://127.0.0.1:${proxyPort}`,
      );
      const stripePlaceholder = prepared.placeholderEnv.STRIPE_API_KEY;
      const vcPlaceholder = prepared.placeholderEnv.VIEW_CHAT_TOKEN;

      // 1. Chunked streaming redaction (including raw + base64(val:) + response header)
      const chunkedRes = await sendMitmHttpRequest({
        proxyPort,
        egressToken: prepared.egressToken,
        targetHost: "api.stripe.com",
        targetPort: upstream.port,
        caCertPem: egressProxy.caCertPem,
        method: "GET",
        path: "/echo-chunked",
        headers: { authorization: `Bearer ${stripePlaceholder}` },
      });
      expect(chunkedRes.status).toBe(200);
      expect(chunkedRes.body).not.toContain(realStripe);
      expect(chunkedRes.body).toContain(DEFAULT_REDACTION_MARKER);
      expect(chunkedRes.headers["x-echo-auth"]).toBe(
        `Bearer ${DEFAULT_REDACTION_MARKER}`,
      );

      // 2. Top-level JSON body auth works transparently over TLS-MITM
      const bodyAuthRes = await sendMitmHttpRequest({
        proxyPort,
        egressToken: prepared.egressToken,
        targetHost: "api.view-chat.com",
        targetPort: upstream.port,
        caCertPem: egressProxy.caCertPem,
        method: "POST",
        path: "/",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          endpoint: "getConversations",
          token: vcPlaceholder,
          payload: { limit: 1 },
        }),
      });
      expect(bodyAuthRes.status).toBe(200);
      expect(bodyAuthRes.headers["x-vault-unsubstituted-placeholders"]).toBeUndefined();
      // Upstream saw the real token, while response body is redacted on the way back!
      expect(upstream.received.at(-1)?.body).toContain(realViewChat);
      expect(bodyAuthRes.body).not.toContain(realViewChat);
      expect(bodyAuthRes.body).toContain(DEFAULT_REDACTION_MARKER);

      // 3. Non-auth body sentinel is left untouched AND surfaces x-vault-unsubstituted-placeholders
      const nonAuthRes = await sendMitmHttpRequest({
        proxyPort,
        egressToken: prepared.egressToken,
        targetHost: "api.view-chat.com",
        targetPort: upstream.port,
        caCertPem: egressProxy.caCertPem,
        method: "POST",
        path: "/",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          endpoint: "getConversations",
          note: vcPlaceholder,
        }),
      });
      expect(nonAuthRes.status).toBe(200);
      expect(nonAuthRes.headers["x-vault-unsubstituted-placeholders"]).toBe(
        "VIEW_CHAT_TOKEN",
      );
      expect(JSON.parse(upstream.received.at(-1)!.body)).toEqual({
        endpoint: "getConversations",
        note: vcPlaceholder,
      });

      // 4. Using a secret on the wrong allowed host is blocked with 403
      const crossHostRes = await sendMitmHttpRequest({
        proxyPort,
        egressToken: prepared.egressToken,
        targetHost: "api.stripe.com",
        targetPort: upstream.port,
        caCertPem: egressProxy.caCertPem,
        method: "POST",
        path: "/",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: vcPlaceholder }),
      });
      expect(crossHostRes.status).toBe(403);
      expect(JSON.parse(crossHostRes.body).error).toBe("vault_host_not_allowed");

      // 5. HTTP Host header mismatch against TLS target is rejected with 400
      const mismatchRes = await sendMitmHttpRequest({
        proxyPort,
        egressToken: prepared.egressToken,
        targetHost: "api.stripe.com",
        targetPort: upstream.port,
        caCertPem: egressProxy.caCertPem,
        method: "GET",
        path: "/echo-chunked",
        headers: { host: "evil.example.com" },
      });
      expect(mismatchRes.status).toBe(400);
      expect(JSON.parse(mismatchRes.body).error).toBe("host_mismatch");
    } finally {
      egressProxy.close();
      await new Promise<void>((resolve) => proxyServer.close(() => resolve()));
      await new Promise<void>((resolve) => upstream.server.close(() => resolve()));
    }
  });
});
