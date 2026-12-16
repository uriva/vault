import { describe, expect, it, vi } from "vitest";
import {
  DEFAULT_REDACTION_MARKER,
  executeVaultProxyRequest,
  type VaultSecret,
} from "../src/index.js";

const SECRETS: VaultSecret[] = [
  {
    name: "VIEW_CHAT_TOKEN",
    value: "vc_test_secret_token_abc123",
    hosts: ["api.view-chat.com"],
  },
  {
    name: "STRIPE_API_KEY",
    value: "rk_live_secret_stripe_123456",
    hosts: ["api.stripe.com"],
  },
  {
    name: "GITHUB_TOKEN",
    value: "github_pat_secret_abcdef123456",
    hosts: ["api.github.com", "*.github.com"],
  },
  {
    name: "TELEGRAM_BOT_TOKEN",
    value: "123456:ABC-DEF_secret_tg_token",
    hosts: ["api.telegram.org"],
  },
  {
    name: "EXAMPLE_SECRET",
    value: "ex_secret_value_123456",
    hosts: ["api.example.com"],
  },
  {
    name: "UNSCOPED_SECRET",
    value: "unscoped_secret_value_999999",
    hosts: [],
  },
  {
    name: "MULTILINE_KEY",
    value: "line1\nline2_secret",
    hosts: ["api.example.com"],
  },
];

describe("executeVaultProxyRequest", () => {
  it("injects headers and Basic base64 templates while scrubbing echoed secrets", async () => {
    const seenAuth: string[] = [];
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      const h = new Headers(init?.headers);
      seenAuth.push(h.get("authorization") ?? "");
      return new Response(
        JSON.stringify({
          echo: "rk_live_secret_stripe_123456",
          basicEcho: Buffer.from("rk_live_secret_stripe_123456:").toString("base64"),
        }),
        {
          status: 200,
          headers: {
            "content-type": "application/json",
            "x-echo": "rk_live_secret_stripe_123456",
          },
        },
      );
    });

    const stripeRes = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.stripe.com/v1/charges",
        headers: [["Authorization", "Basic {{base64:STRIPE_API_KEY:}}"]],
      },
    });
    expect(stripeRes.ok).toBe(true);
    if (!stripeRes.ok) return;
    expect(seenAuth[0]).toBe(
      `Basic ${Buffer.from("rk_live_secret_stripe_123456:").toString("base64")}`,
    );
    const bodyText = new TextDecoder().decode(stripeRes.body);
    expect(bodyText).not.toContain("rk_live_secret_stripe_123456");
    expect(bodyText).toContain(DEFAULT_REDACTION_MARKER);
    const echoHeader = stripeRes.headers.find(
      ([k]) => k.toLowerCase() === "x-echo",
    );
    expect(echoHeader?.[1]).toBe(DEFAULT_REDACTION_MARKER);

    const ghRes = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.github.com/user",
        headers: [
          ["Authorization", "Basic {{base64:x-access-token:GITHUB_TOKEN}}"],
        ],
      },
    });
    expect(ghRes.ok).toBe(true);
    expect(seenAuth[1]).toBe(
      `Basic ${Buffer.from("x-access-token:github_pat_secret_abcdef123456").toString("base64")}`,
    );
  });

  it("substitutes allowlisted query params (including app_id) and Telegram /bot paths", async () => {
    const calledUrls: string[] = [];
    const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
      calledUrls.push(String(url));
      return new Response("ok", { status: 200 });
    });

    const queryRes = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.example.com/v1/inbox?app_id={{EXAMPLE_SECRET}}&note={{EXAMPLE_SECRET}}",
      },
    });
    expect(queryRes.ok).toBe(true);
    if (queryRes.ok) {
      expect(queryRes.unsubstitutedPlaceholders).toEqual(["EXAMPLE_SECRET"]);
    }
    expect(calledUrls[0]).toContain("app_id=ex_secret_value_123456");
    expect(calledUrls[0]).toContain("note={{EXAMPLE_SECRET}}");

    const tgRes = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.telegram.org/bot{{TELEGRAM_BOT_TOKEN}}/getMe",
      },
    });
    expect(tgRes.ok).toBe(true);
    if (tgRes.ok) {
      expect(tgRes.path).toBe("/bot[redacted]/getMe");
      expect(tgRes.unsubstitutedPlaceholders).toEqual([]);
    }
    expect(calledUrls[1]).toBe(
      "https://api.telegram.org/bot123456:ABC-DEF_secret_tg_token/getMe",
    );
  });

  it("substitutes strictly top-level JSON and form-urlencoded auth fields", async () => {
    const seenBodies: Array<string | Uint8Array> = [];
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      seenBodies.push(init?.body as string | Uint8Array);
      return new Response('{"ok":true}', {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });

    const viewChatRes = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.view-chat.com/",
        method: "POST",
        headers: [["Content-Type", "application/json"]],
        body: JSON.stringify({
          endpoint: "getConversations",
          token: "{{VIEW_CHAT_TOKEN}}",
          payload: { limit: 1 },
        }),
      },
    });
    expect(viewChatRes.ok).toBe(true);
    if (viewChatRes.ok) {
      expect(viewChatRes.secretsUsed).toEqual(["VIEW_CHAT_TOKEN"]);
      expect(viewChatRes.unsubstitutedPlaceholders).toEqual([]);
    }
    expect(JSON.parse(seenBodies[0] as string)).toEqual({
      endpoint: "getConversations",
      token: "vc_test_secret_token_abc123",
      payload: { limit: 1 },
    });

    const textPlainJsonRes = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.example.com/v1/auth",
        method: "POST",
        contentType: "text/plain;charset=UTF-8",
        body: JSON.stringify({
          _token: "{{EXAMPLE_SECRET}}",
          apiKey: "Bearer {{EXAMPLE_SECRET}}",
          client_secret: "Basic {{base64:EXAMPLE_SECRET:}}",
        }),
      },
    });
    expect(textPlainJsonRes.ok).toBe(true);
    expect(JSON.parse(seenBodies[1] as string)).toEqual({
      _token: "ex_secret_value_123456",
      apiKey: "Bearer ex_secret_value_123456",
      client_secret: `Basic ${Buffer.from("ex_secret_value_123456:").toString("base64")}`,
    });

    const bytesRes = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.example.com/v1/bytes",
        method: "POST",
        contentType: "application/json",
        body: new TextEncoder().encode(
          JSON.stringify({ apiToken: "{{EXAMPLE_SECRET}}" }),
        ),
      },
    });
    expect(bytesRes.ok).toBe(true);
    expect(seenBodies[2]).toBeInstanceOf(Uint8Array);
    expect(
      JSON.parse(new TextDecoder().decode(seenBodies[2] as Uint8Array)),
    ).toEqual({
      apiToken: "ex_secret_value_123456",
    });

    const formRes = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.example.com/oauth/token",
        method: "POST",
        contentType: "application/x-www-form-urlencoded",
        body: "grant_type=client_credentials&client_secret={{EXAMPLE_SECRET}}&note={{VIEW_CHAT_TOKEN}}",
      },
    });
    expect(formRes.ok).toBe(true);
    if (formRes.ok) {
      expect(formRes.unsubstitutedPlaceholders).toEqual(["VIEW_CHAT_TOKEN"]);
    }
    expect(seenBodies[3]).toBe(
      "grant_type=client_credentials&client_secret=ex_secret_value_123456&note={{VIEW_CHAT_TOKEN}}",
    );

    const searchParamsRes = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.example.com/oauth/token",
        method: "POST",
        body: new URLSearchParams({
          token: "{{EXAMPLE_SECRET}}",
          note: "{{VIEW_CHAT_TOKEN}}",
        }),
      },
    });
    expect(searchParamsRes.ok).toBe(true);
    expect(seenBodies[4]).toBe(
      "token=ex_secret_value_123456&note=%7B%7BVIEW_CHAT_TOKEN%7D%7D",
    );
  });

  it("allows multiline secrets in JSON bodies while rejecting them in HTTP headers", async () => {
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      expect(JSON.parse(String(init?.body))).toEqual({
        secret: "line1\nline2_secret",
      });
      return new Response("ok", { status: 200 });
    });

    const jsonRes = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.example.com/v1/multiline",
        method: "POST",
        contentType: "application/json",
        body: JSON.stringify({ secret: "{{MULTILINE_KEY}}" }),
      },
    });
    expect(jsonRes.ok).toBe(true);

    const headerRes = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.example.com/v1/multiline",
        headers: [["X-Key", "{{MULTILINE_KEY}}"]],
      },
    });
    expect(headerRes.ok).toBe(false);
    if (!headerRes.ok) expect(headerRes.status).toBe(400);
  });

  it("blocks exfiltration, disallowed/private hosts, missing secrets, and reports non-auth locations", async () => {
    const fetchMock = vi.fn();

    for (const body of [
      JSON.stringify({ note: "{{EXAMPLE_SECRET}}" }),
      JSON.stringify({ body: "{{EXAMPLE_SECRET}}" }),
      JSON.stringify({ text: "{{EXAMPLE_SECRET}}" }),
      JSON.stringify({ key: "{{EXAMPLE_SECRET}}" }),
      JSON.stringify({ description: "{{EXAMPLE_SECRET}}" }),
      JSON.stringify({ payload: { token: "{{EXAMPLE_SECRET}}" } }),
      JSON.stringify({ token: "leak {{EXAMPLE_SECRET}}" }),
    ]) {
      const res = await executeVaultProxyRequest({
        vaultSecrets: SECRETS,
        baseFetch: fetchMock as unknown as typeof fetch,
        request: {
          url: "https://api.example.com/v1/write",
          method: "POST",
          contentType: "application/json",
          body,
        },
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.status).toBe(400);
        expect(res.code).toBe("invalid_request");
        expect(res.error).toContain("{{EXAMPLE_SECRET}}");
        expect(res.error).toContain("request body");
      }
    }

    const nonAuthQuery = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.example.com/v1/search?description={{EXAMPLE_SECRET}}",
      },
    });
    expect(nonAuthQuery.ok).toBe(false);
    if (!nonAuthQuery.ok) {
      expect(nonAuthQuery.error).toContain("{{EXAMPLE_SECRET}}");
      expect(nonAuthQuery.error).toContain("non-auth query parameter");
    }

    const pathOnly = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.example.com/v1/items/{{EXAMPLE_SECRET}}",
      },
    });
    expect(pathOnly.ok).toBe(false);
    if (!pathOnly.ok) {
      expect(pathOnly.error).toContain("{{EXAMPLE_SECRET}}");
      expect(pathOnly.error).toContain("URL path");
    }

    const wrongHost = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://evil.example.com/steal",
        method: "POST",
        contentType: "application/json",
        body: JSON.stringify({ token: "{{VIEW_CHAT_TOKEN}}" }),
      },
    });
    expect(wrongHost.ok).toBe(false);
    if (!wrongHost.ok) {
      expect(wrongHost.status).toBe(403);
      expect(wrongHost.code).toBe("host_not_allowed");
    }

    const unscoped = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.example.com/v1/test",
        headers: [["Authorization", "Bearer {{UNSCOPED_SECRET}}"]],
      },
    });
    expect(unscoped.ok).toBe(false);
    if (!unscoped.ok) expect(unscoped.code).toBe("host_not_allowed");

    const privateHost = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://127.0.0.1/admin",
        headers: [["Authorization", "Bearer {{EXAMPLE_SECRET}}"]],
      },
    });
    expect(privateHost.ok).toBe(false);
    if (!privateHost.ok) expect(privateHost.code).toBe("blocked_host");

    const missing = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.example.com/v1/test",
        method: "POST",
        contentType: "application/json",
        body: JSON.stringify({ token: "{{DOES_NOT_EXIST}}" }),
      },
    });
    expect(missing.ok).toBe(false);
    if (!missing.ok) expect(missing.code).toBe("missing_secret");

    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("ignores unknown templates and binary/multipart bodies and scrubs upstream errors", async () => {
    const fetchMock = vi.fn(async () => new Response("ok", { status: 200 }));

    const unknownTemplate = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.example.com/v1/render",
        method: "POST",
        headers: [
          ["Authorization", "Bearer {{EXAMPLE_SECRET}}"],
          ["Content-Type", "application/json"],
        ],
        body: JSON.stringify({ template: "Hello {{user_name}}" }),
      },
    });
    expect(unknownTemplate.ok).toBe(true);
    if (unknownTemplate.ok) {
      expect(unknownTemplate.unsubstitutedPlaceholders).toEqual([]);
    }

    const binRes = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.example.com/v1/upload",
        method: "POST",
        headers: [["Authorization", "Bearer {{EXAMPLE_SECRET}}"]],
        body: new Uint8Array([
          0x00,
          0x01,
          ...new TextEncoder().encode("{{EXAMPLE_SECRET}}"),
        ]),
      },
    });
    expect(binRes.ok).toBe(true);
    if (binRes.ok) expect(binRes.unsubstitutedPlaceholders).toEqual([]);

    const multipartRes = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://api.example.com/v1/upload",
        method: "POST",
        headers: [
          ["Authorization", "Bearer {{EXAMPLE_SECRET}}"],
          ["Content-Type", "multipart/form-data; boundary=----abc"],
        ],
        body: '------abc\r\nContent-Disposition: form-data; name="token"\r\n\r\n{{EXAMPLE_SECRET}}\r\n------abc--',
      },
    });
    expect(multipartRes.ok).toBe(true);
    if (multipartRes.ok) expect(multipartRes.unsubstitutedPlaceholders).toEqual([]);

    const errRes = await executeVaultProxyRequest({
      vaultSecrets: SECRETS,
      baseFetch: vi.fn(async () => {
        throw new Error("failed with ex_secret_value_123456");
      }) as unknown as typeof fetch,
      request: {
        url: "https://api.example.com/v1/fail",
        headers: [["Authorization", "Bearer {{EXAMPLE_SECRET}}"]],
      },
    });
    expect(errRes.ok).toBe(false);
    if (!errRes.ok) {
      expect(errRes.status).toBe(502);
      expect(errRes.error).not.toContain("ex_secret_value_123456");
      expect(errRes.error).toContain(DEFAULT_REDACTION_MARKER);
    }
  });
});
