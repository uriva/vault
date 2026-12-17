# `@uriv/vault`

Host-scoped secret vault and credential-injecting HTTP / TLS-MITM egress proxy for AI agents.

AI agents and sandboxed VMs never see plaintext secrets. They hold placeholders (`{{SECRET_NAME}}` templates or opaque per-session sentinels like `vlt_sec_...`), and `@uriv/vault` injects the real credentials only into permitted HTTPS hosts and allowed auth positions while scrubbing leaked secrets from responses and errors.

## Subpath exports

- **`@uriv/vault`** — Zero-dependency universal TypeScript core (Web Crypto + Web Fetch only; runs in Cloudflare Workers, Deno, Bun, and Node.js).
- **`@uriv/vault/node`** — Node.js transparent TLS-MITM egress proxy (`createEgressProxy`), ephemeral X.509 CA (`createCertificateAuthority`), and streaming sliding-window redaction (`createRedactionTransform`).

## Security model

- **Host allowlisting & SSRF protection:** Blocks loopback, private, link-local, metadata, and numeric IP bypasses (`isBlockedPrivateHost`, `isPrivateIp`), and restricts each secret to explicit allowed hostnames (`hostMatchesPattern`).
- **Narrow credential injection:** Substitutes secrets only in:
  - HTTP request headers (including `{{base64:...}}` and RFC 5849 OAuth 1.0a HMAC-SHA1 `Authorization: {{oauth1:CONSUMER_KEY:CONSUMER_SECRET:ACCESS_TOKEN:ACCESS_SECRET}}` in templates, and automatic `Authorization: Basic` decode/swap/re-encode in sentinel mode)
  - Allowlisted auth query parameters (`key`, `api_key`, `token`, `access_token`, `app_id`, `client_secret`, etc.)
  - Telegram `/bot<secret>/` path tokens
  - Top-level JSON / `application/x-www-form-urlencoded` auth fields (`token`, `_token`, `api_key`, `apiKey`, `access_token`, `secret`, `client_secret`, etc.) with pure credential values
- **No silent pass-through:** Non-auth and nested fields are never substituted. Any known placeholder remaining in a non-auth position triggers an explicit diagnostic (`unsubstitutedPlaceholders` / `x-vault-unsubstituted-placeholders` header or HTTP 400 when no secret was used).
- **Response & error scrubbing:** Redacts raw, URL-encoded, base64, `val:`, and `x-access-token:val` variants across headers, bodies (buffered or streaming), and upstream error messages.

## Quick start

### Universal core (`@uriv/vault`)

```ts
import { executeVaultProxyRequest } from "@uriv/vault";

const result = await executeVaultProxyRequest({
  vaultSecrets: [
    { name: "VIEW_CHAT_TOKEN", value: "secret_123456", hosts: ["api.view-chat.com"] },
  ],
  request: {
    url: "https://api.view-chat.com/",
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ endpoint: "getConversations", token: "{{VIEW_CHAT_TOKEN}}" }),
  },
});
```

### OAuth 1.0a (RFC 5849 HMAC-SHA1)

Sign requests for OAuth 1.0a APIs (such as X / Twitter Ads API) without exposing consumer or token secrets to the caller by passing the `{{oauth1:...}}` placeholder as the `Authorization` header value:

```ts
const result = await executeVaultProxyRequest({
  vaultSecrets: [
    { name: "X_CONSUMER_KEY", value: "...", hosts: ["ads-api.x.com"] },
    { name: "X_CONSUMER_SECRET", value: "...", hosts: ["ads-api.x.com"] },
    { name: "X_ACCESS_TOKEN", value: "...", hosts: ["ads-api.x.com"] },
    { name: "X_ACCESS_SECRET", value: "...", hosts: ["ads-api.x.com"] },
  ],
  request: {
    url: "https://ads-api.x.com/12/accounts/18ce54d4x5t/campaigns",
    method: "GET",
    headers: {
      Authorization:
        "{{oauth1:X_CONSUMER_KEY:X_CONSUMER_SECRET:X_ACCESS_TOKEN:X_ACCESS_SECRET}}",
    },
  },
});
```

- All referenced secrets are validated against the target host allowlist, recorded in `secretsUsed`, and scrubbed from responses and errors.
- Per RFC 5849 §3.4.1.3.1, body parameters are included in the signature **only** when `Content-Type` is `application/x-www-form-urlencoded` (never for `application/json` or `multipart/form-data`).
- For 2-legged OAuth 1.0a (no access token), leave the last two fields empty: `{{oauth1:CONSUMER_KEY:CONSUMER_SECRET::}}`.

### Node.js TLS-MITM egress proxy (`@uriv/vault/node`)

```ts
import http from "node:http";
import { createEgressProxy } from "@uriv/vault/node";

const egressProxy = createEgressProxy({
  placeholderPrefix: "vlt_sec_",
  enableBodyAuth: true,
});

const server = http.createServer((req, res) => {
  if (egressProxy.handleHttpBootstrap(req, res)) return;
  res.writeHead(404).end();
});
egressProxy.attachToServer(server);
```

## License

MIT
