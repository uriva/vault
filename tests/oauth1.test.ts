import { createHmac } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import {
  buildOAuth1AuthorizationHeader,
  buildOAuth1BaseStringUri,
  buildOAuth1SignatureBaseString,
  DEFAULT_REDACTION_MARKER,
  executeVaultProxyRequest,
  normalizeOAuth1Parameters,
  percentEncodeRfc3986,
  signOAuth1HmacSha1,
  type VaultSecret,
} from "../src/index.js";

const X_SECRETS: VaultSecret[] = [
  {
    name: "X_CONSUMER_KEY",
    value: "xvz1evFS4wEEPTGEFPHBog",
    hosts: ["api.twitter.com", "ads-api.x.com", "upload.twitter.com"],
  },
  {
    name: "X_CONSUMER_SECRET",
    value: "kAcSOqF21Fu85e7zjz7ZN2U4ZRhfV3W9PAoE3Z7kBw",
    hosts: ["api.twitter.com", "ads-api.x.com", "upload.twitter.com"],
  },
  {
    name: "X_ACCESS_TOKEN",
    value: "370773112-GmHxMAgYyLbNEtIKZeRNFsMKPR9EyMZeS9weJAEb",
    hosts: ["api.twitter.com", "ads-api.x.com", "upload.twitter.com"],
  },
  {
    name: "X_ACCESS_SECRET",
    value: "LswwdoUaIvS8ltyTt5jkRh4J50vUPVVHtR2YPi5kE",
    hosts: ["api.twitter.com", "ads-api.x.com", "upload.twitter.com"],
  },
];

describe("OAuth 1.0a (RFC 5849) primitives", () => {
  it("percent-encodes per RFC 3986 / RFC 5849 §3.6", () => {
    expect(percentEncodeRfc3986("Ladies + Gentlemen")).toBe(
      "Ladies%20%2B%20Gentlemen",
    );
    expect(percentEncodeRfc3986("An encoded string!")).toBe(
      "An%20encoded%20string%21",
    );
    expect(percentEncodeRfc3986("!'()*")).toBe("%21%27%28%29%2A");
    expect(percentEncodeRfc3986("ABCabc123-._~")).toBe("ABCabc123-._~");
    expect(percentEncodeRfc3986("Dogs, Cats & Mice")).toBe(
      "Dogs%2C%20Cats%20%26%20Mice",
    );
  });

  it("constructs RFC 5849 §3.4.1.2 Base String URIs", () => {
    expect(buildOAuth1BaseStringUri("HTTP://EXAMPLE.COM:80/r%20v/X?id=123")).toBe(
      "http://example.com/r%20v/X",
    );
    expect(buildOAuth1BaseStringUri("HTTPS://API.X.COM:443/2/tweets?a=1#frag")).toBe(
      "https://api.x.com/2/tweets",
    );
    expect(buildOAuth1BaseStringUri("https://Example.COM:8443")).toBe(
      "https://example.com:8443/",
    );
    expect(buildOAuth1BaseStringUri("http://example.com:8080/path")).toBe(
      "http://example.com:8080/path",
    );
  });

  it("matches the RFC 5849 §3.4.1.1 / §3.4.1.3.2 signature base string test vector", async () => {
    const baseString = buildOAuth1SignatureBaseString({
      method: "POST",
      url: "http://example.com:80/request?b5=%3D%253D&a3=a&c%40=&a2=r%20b",
      contentType: "application/x-www-form-urlencoded",
      body: "c2&a3=2+q",
      oauthParams: [
        ["oauth_consumer_key", "9djdj82h48djs9d2"],
        ["oauth_token", "kkk9d7dh3k39sjv7"],
        ["oauth_signature_method", "HMAC-SHA1"],
        ["oauth_timestamp", "137131201"],
        ["oauth_nonce", "7d8f3e4a"],
        ["oauth_version", "1.0"],
      ],
    });

    const expectedNormalized =
      "a2=r%20b&a3=2%20q&a3=a&b5=%3D%253D&c%40=&c2=&oauth_consumer_key=9djdj82h48djs9d2&oauth_nonce=7d8f3e4a&oauth_signature_method=HMAC-SHA1&oauth_timestamp=137131201&oauth_token=kkk9d7dh3k39sjv7&oauth_version=1.0";
    const expectedBaseString =
      `POST&http%3A%2F%2Fexample.com%2Frequest&${percentEncodeRfc3986(expectedNormalized)}`;

    expect(baseString).toBe(expectedBaseString);

    const sig = await signOAuth1HmacSha1(
      baseString,
      "j49sk3j29djd",
      "dh893hdasih9",
    );
    const nodeExpected = createHmac("sha1", "j49sk3j29djd&dh893hdasih9")
      .update(expectedBaseString)
      .digest("base64");
    expect(sig).toBe(nodeExpected);
  });

  it("matches the official Twitter OAuth 1.0a signature test vector", async () => {
    const header = await buildOAuth1AuthorizationHeader({
      method: "POST",
      url: "https://api.twitter.com/1.1/statuses/update.json?include_entities=true",
      contentType: "application/x-www-form-urlencoded",
      body: "status=Hello%20Ladies%20%2B%20Gentlemen%2C%20a%20signed%20OAuth%20request%21",
      credentials: {
        consumerKey: "xvz1evFS4wEEPTGEFPHBog",
        consumerSecret: "kAcSOqF21Fu85e7zjz7ZN2U4ZRhfV3W9PAoE3Z7kBw",
        token: "370773112-GmHxMAgYyLbNEtIKZeRNFsMKPR9EyMZeS9weJAEb",
        tokenSecret: "LswwdoUaIvS8ltyTt5jkRh4J50vUPVVHtR2YPi5kE",
      },
      nonce: "kYjzVBB8Y0ZFabxSWbWovY3uYSQ2pTgmZeNu2VS4cg",
      timestamp: "1318622958",
    });

    const expectedBaseString =
      "POST&https%3A%2F%2Fapi.twitter.com%2F1.1%2Fstatuses%2Fupdate.json&" +
      "include_entities%3Dtrue%26" +
      "oauth_consumer_key%3Dxvz1evFS4wEEPTGEFPHBog%26" +
      "oauth_nonce%3DkYjzVBB8Y0ZFabxSWbWovY3uYSQ2pTgmZeNu2VS4cg%26" +
      "oauth_signature_method%3DHMAC-SHA1%26" +
      "oauth_timestamp%3D1318622958%26" +
      "oauth_token%3D370773112-GmHxMAgYyLbNEtIKZeRNFsMKPR9EyMZeS9weJAEb%26" +
      "oauth_version%3D1.0%26" +
      "status%3DHello%2520Ladies%2520%252B%2520Gentlemen%252C%2520a%2520signed%2520OAuth%2520request%2521";
    const expectedSig = createHmac(
      "sha1",
      "kAcSOqF21Fu85e7zjz7ZN2U4ZRhfV3W9PAoE3Z7kBw&LswwdoUaIvS8ltyTt5jkRh4J50vUPVVHtR2YPi5kE",
    )
      .update(expectedBaseString)
      .digest("base64");
    expect(expectedSig).toBe("gyeQx3+/RDFBiFf66wd1ZScQ41A=");

    expect(header).toBe(
      'OAuth oauth_consumer_key="xvz1evFS4wEEPTGEFPHBog", ' +
        'oauth_nonce="kYjzVBB8Y0ZFabxSWbWovY3uYSQ2pTgmZeNu2VS4cg", ' +
        'oauth_signature="gyeQx3%2B%2FRDFBiFf66wd1ZScQ41A%3D", ' +
        'oauth_signature_method="HMAC-SHA1", ' +
        'oauth_timestamp="1318622958", ' +
        'oauth_token="370773112-GmHxMAgYyLbNEtIKZeRNFsMKPR9EyMZeS9weJAEb", ' +
        'oauth_version="1.0"',
    );
  });

  it("sorts duplicate keys by encoded value per RFC 5849 §3.4.1.3.2", () => {
    expect(
      normalizeOAuth1Parameters([
        ["a", "z"],
        ["a", "a"],
        ["a", "2"],
      ]),
    ).toBe("a=2&a=a&a=z");
  });
});

describe("executeVaultProxyRequest with {{oauth1:...}}", () => {
  it("signs form-urlencoded POST requests matching the Twitter OAuth 1.0a vector and tracks all 4 secretsUsed", async () => {
    const seenAuth: string[] = [];
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      const h = new Headers(init?.headers);
      seenAuth.push(h.get("authorization") ?? "");
      return new Response(JSON.stringify({ id_str: "12345" }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });

    const res = await executeVaultProxyRequest({
      vaultSecrets: X_SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      oauth1: {
        nonce: "kYjzVBB8Y0ZFabxSWbWovY3uYSQ2pTgmZeNu2VS4cg",
        timestamp: "1318622958",
      },
      request: {
        url: "https://api.twitter.com/1.1/statuses/update.json?include_entities=true",
        method: "POST",
        headers: [
          [
            "Authorization",
            "{{oauth1:X_CONSUMER_KEY:X_CONSUMER_SECRET:X_ACCESS_TOKEN:X_ACCESS_SECRET}}",
          ],
          ["Content-Type", "application/x-www-form-urlencoded; charset=UTF-8"],
        ],
        body: "status=Hello%20Ladies%20%2B%20Gentlemen%2C%20a%20signed%20OAuth%20request%21",
      },
    });

    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.secretsUsed).toEqual([
      "X_CONSUMER_KEY",
      "X_CONSUMER_SECRET",
      "X_ACCESS_TOKEN",
      "X_ACCESS_SECRET",
    ]);
    expect(seenAuth[0]).toContain(
      'oauth_signature="gyeQx3%2B%2FRDFBiFf66wd1ZScQ41A%3D"',
    );
  });

  it("signs GET requests with query parameters and generates nonce/timestamp automatically", async () => {
    const seenAuth: string[] = [];
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      seenAuth.push(new Headers(init?.headers).get("authorization") ?? "");
      return new Response("{}", { status: 200 });
    });

    const res = await executeVaultProxyRequest({
      vaultSecrets: X_SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://ads-api.x.com/12/accounts/18ce54d4x5t/campaigns?count=20&with_deleted=false",
        method: "GET",
        headers: {
          Authorization:
            "{{oauth1:X_CONSUMER_KEY:X_CONSUMER_SECRET:X_ACCESS_TOKEN:X_ACCESS_SECRET}}",
        },
      },
    });

    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.secretsUsed).toHaveLength(4);
    expect(seenAuth[0]).toMatch(
      /^OAuth oauth_consumer_key="xvz1evFS4wEEPTGEFPHBog", oauth_nonce="[0-9a-f]{32}", oauth_signature="[A-Za-z0-9%]+", oauth_signature_method="HMAC-SHA1", oauth_timestamp="\d+", oauth_token="370773112-GmHxMAgYyLbNEtIKZeRNFsMKPR9EyMZeS9weJAEb", oauth_version="1\.0"$/,
    );
  });

  it("excludes application/json and multipart/form-data bodies from the OAuth 1.0a signature per RFC 5849 §3.4.1.3.1", async () => {
    const seenAuth: string[] = [];
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      seenAuth.push(new Headers(init?.headers).get("authorization") ?? "");
      return new Response('{"ok":true}', { status: 200 });
    });

    const fixedOAuth = { nonce: "fixednonce123", timestamp: "1700000000" };
    const authPlaceholder =
      "{{oauth1:X_CONSUMER_KEY:X_CONSUMER_SECRET:X_ACCESS_TOKEN:X_ACCESS_SECRET}}";

    // Baseline POST with no body
    const noBodyRes = await executeVaultProxyRequest({
      vaultSecrets: X_SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      oauth1: fixedOAuth,
      request: {
        url: "https://ads-api.x.com/12/accounts/abc/cards?draft=true",
        method: "POST",
        headers: [["Authorization", authPlaceholder]],
      },
    });
    expect(noBodyRes.ok).toBe(true);

    // POST with application/json body -> MUST produce identical signature to no-body POST
    const jsonRes = await executeVaultProxyRequest({
      vaultSecrets: X_SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      oauth1: fixedOAuth,
      request: {
        url: "https://ads-api.x.com/12/accounts/abc/cards?draft=true",
        method: "POST",
        headers: [
          ["Authorization", authPlaceholder],
          ["Content-Type", "application/json"],
        ],
        body: JSON.stringify({ name: "Launch Campaign", daily_budget: 5000 }),
      },
    });
    expect(jsonRes.ok).toBe(true);

    // POST with multipart/form-data body -> MUST produce identical signature to no-body POST
    const multipartRes = await executeVaultProxyRequest({
      vaultSecrets: X_SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      oauth1: fixedOAuth,
      request: {
        url: "https://ads-api.x.com/12/accounts/abc/cards?draft=true",
        method: "POST",
        headers: [
          ["Authorization", authPlaceholder],
          ["Content-Type", "multipart/form-data; boundary=----xmedia"],
        ],
        body: '------xmedia\r\nContent-Disposition: form-data; name="media"\r\n\r\nbinarydata\r\n------xmedia--',
      },
    });
    expect(multipartRes.ok).toBe(true);

    // POST with application/x-www-form-urlencoded body -> MUST produce DIFFERENT signature
    const formRes = await executeVaultProxyRequest({
      vaultSecrets: X_SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      oauth1: fixedOAuth,
      request: {
        url: "https://ads-api.x.com/12/accounts/abc/cards?draft=true",
        method: "POST",
        headers: [
          ["Authorization", authPlaceholder],
          ["Content-Type", "application/x-www-form-urlencoded"],
        ],
        body: "name=Launch+Campaign",
      },
    });
    expect(formRes.ok).toBe(true);

    expect(seenAuth[1]).toBe(seenAuth[0]); // JSON body excluded
    expect(seenAuth[2]).toBe(seenAuth[0]); // multipart body excluded
    expect(seenAuth[3]).not.toBe(seenAuth[0]); // form-urlencoded body included
  });

  it("supports 2-legged OAuth 1.0a ({{oauth1:CONSUMER_KEY:CONSUMER_SECRET::}})", async () => {
    const seenAuth: string[] = [];
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      seenAuth.push(new Headers(init?.headers).get("authorization") ?? "");
      return new Response("ok", { status: 200 });
    });

    const res = await executeVaultProxyRequest({
      vaultSecrets: X_SECRETS,
      baseFetch: fetchMock as unknown as typeof fetch,
      oauth1: { nonce: "twoleggednonce", timestamp: "1700000001" },
      request: {
        url: "https://api.twitter.com/oauth/request_token",
        method: "POST",
        headers: [
          ["Authorization", "{{oauth1:X_CONSUMER_KEY:X_CONSUMER_SECRET::}}"],
        ],
      },
    });

    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.secretsUsed).toEqual(["X_CONSUMER_KEY", "X_CONSUMER_SECRET"]);
    expect(seenAuth[0]).not.toContain("oauth_token=");

    const expectedBase = buildOAuth1SignatureBaseString({
      method: "POST",
      url: "https://api.twitter.com/oauth/request_token",
      oauthParams: [
        ["oauth_consumer_key", "xvz1evFS4wEEPTGEFPHBog"],
        ["oauth_nonce", "twoleggednonce"],
        ["oauth_signature_method", "HMAC-SHA1"],
        ["oauth_timestamp", "1700000001"],
        ["oauth_version", "1.0"],
      ],
    });
    const expectedSig = await signOAuth1HmacSha1(
      expectedBase,
      "kAcSOqF21Fu85e7zjz7ZN2U4ZRhfV3W9PAoE3Z7kBw",
      "",
    );
    expect(seenAuth[0]).toContain(
      `oauth_signature="${percentEncodeRfc3986(expectedSig)}"`,
    );
  });

  it("rejects the request with 403 host_not_allowed if ANY of the 4 secrets disallows the target host", async () => {
    const fetchMock = vi.fn();
    for (const restrictedSecretName of [
      "X_CONSUMER_KEY",
      "X_CONSUMER_SECRET",
      "X_ACCESS_TOKEN",
      "X_ACCESS_SECRET",
    ]) {
      const secrets = X_SECRETS.map((s) =>
        s.name === restrictedSecretName
          ? { ...s, hosts: ["other.example.com"] }
          : s,
      );
      const res = await executeVaultProxyRequest({
        vaultSecrets: secrets,
        baseFetch: fetchMock as unknown as typeof fetch,
        request: {
          url: "https://ads-api.x.com/12/accounts",
          headers: [
            [
              "Authorization",
              "{{oauth1:X_CONSUMER_KEY:X_CONSUMER_SECRET:X_ACCESS_TOKEN:X_ACCESS_SECRET}}",
            ],
          ],
        },
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.status).toBe(403);
        expect(res.code).toBe("host_not_allowed");
        expect(res.secretName).toBe(restrictedSecretName);
      }
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("rejects malformed, misplaced, or missing-secret {{oauth1:...}} placeholders cleanly", async () => {
    const fetchMock = vi.fn();

    const invalidCases: Array<{
      headers?: Array<[string, string]>;
      url?: string;
      method?: string;
      body?: string;
      expectedCode: "invalid_request" | "missing_secret";
    }> = [
      // Wrong part count (3 instead of 4)
      {
        headers: [["Authorization", "{{oauth1:X_CONSUMER_KEY:X_CONSUMER_SECRET:X_ACCESS_TOKEN}}"]],
        expectedCode: "invalid_request",
      },
      // Empty consumer key
      {
        headers: [["Authorization", "{{oauth1::X_CONSUMER_SECRET:X_ACCESS_TOKEN:X_ACCESS_SECRET}}"]],
        expectedCode: "invalid_request",
      },
      // Token secret without access token
      {
        headers: [["Authorization", "{{oauth1:X_CONSUMER_KEY:X_CONSUMER_SECRET::X_ACCESS_SECRET}}"]],
        expectedCode: "invalid_request",
      },
      // Prefixed with "OAuth "
      {
        headers: [
          [
            "Authorization",
            "OAuth {{oauth1:X_CONSUMER_KEY:X_CONSUMER_SECRET:X_ACCESS_TOKEN:X_ACCESS_SECRET}}",
          ],
        ],
        expectedCode: "invalid_request",
      },
      // Unclosed placeholder
      {
        headers: [
          [
            "Authorization",
            "{{oauth1:X_CONSUMER_KEY:X_CONSUMER_SECRET:X_ACCESS_TOKEN:X_ACCESS_SECRET",
          ],
        ],
        expectedCode: "invalid_request",
      },
      // Non-Authorization header
      {
        headers: [
          [
            "X-Custom-Auth",
            "{{oauth1:X_CONSUMER_KEY:X_CONSUMER_SECRET:X_ACCESS_TOKEN:X_ACCESS_SECRET}}",
          ],
        ],
        expectedCode: "invalid_request",
      },
      // Duplicate Authorization headers with oauth1
      {
        headers: [
          [
            "Authorization",
            "{{oauth1:X_CONSUMER_KEY:X_CONSUMER_SECRET:X_ACCESS_TOKEN:X_ACCESS_SECRET}}",
          ],
          ["Authorization", "{{oauth1:X_CONSUMER_KEY:X_CONSUMER_SECRET::}}"],
        ],
        expectedCode: "invalid_request",
      },
      // In allowlisted query param
      {
        url: "https://ads-api.x.com/12/accounts?token={{oauth1:X_CONSUMER_KEY:X_CONSUMER_SECRET:X_ACCESS_TOKEN:X_ACCESS_SECRET}}",
        expectedCode: "invalid_request",
      },
      // In JSON auth body field
      {
        method: "POST",
        headers: [["Content-Type", "application/json"]],
        body: JSON.stringify({
          token:
            "{{oauth1:X_CONSUMER_KEY:X_CONSUMER_SECRET:X_ACCESS_TOKEN:X_ACCESS_SECRET}}",
        }),
        expectedCode: "invalid_request",
      },
      // Missing secret
      {
        headers: [
          [
            "Authorization",
            "{{oauth1:X_CONSUMER_KEY:DOES_NOT_EXIST:X_ACCESS_TOKEN:X_ACCESS_SECRET}}",
          ],
        ],
        expectedCode: "missing_secret",
      },
    ];

    for (const tc of invalidCases) {
      const res = await executeVaultProxyRequest({
        vaultSecrets: X_SECRETS,
        baseFetch: fetchMock as unknown as typeof fetch,
        request: {
          url: tc.url ?? "https://ads-api.x.com/12/accounts",
          method: tc.method,
          headers: tc.headers,
          body: tc.body,
        },
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.status).toBe(400);
        expect(res.code).toBe(tc.expectedCode);
      }
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("redacts all 4 OAuth 1.0a secrets (including RFC 3986 encoded forms) from responses and headers", async () => {
    const specialSecrets: VaultSecret[] = [
      { name: "CK", value: "ck_secret!value(1)", hosts: ["ads-api.x.com"] },
      { name: "CS", value: "cs_secret*value'2", hosts: ["ads-api.x.com"] },
      { name: "AT", value: "at_secret_value_3", hosts: ["ads-api.x.com"] },
      { name: "AS", value: "as_secret_value_4", hosts: ["ads-api.x.com"] },
    ];

    const fetchMock = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          raw: "ck_secret!value(1) cs_secret*value'2 at_secret_value_3 as_secret_value_4",
          rfc3986: `${percentEncodeRfc3986("ck_secret!value(1)")} ${percentEncodeRfc3986("cs_secret*value'2")}`,
        }),
        {
          status: 200,
          headers: {
            "content-type": "application/json",
            "x-leaked": "as_secret_value_4",
          },
        },
      );
    });

    const res = await executeVaultProxyRequest({
      vaultSecrets: specialSecrets,
      baseFetch: fetchMock as unknown as typeof fetch,
      request: {
        url: "https://ads-api.x.com/12/accounts",
        headers: [["Authorization", "{{oauth1:CK:CS:AT:AS}}"]],
      },
    });

    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const bodyText = new TextDecoder().decode(res.body);
    for (const s of specialSecrets) {
      expect(bodyText).not.toContain(s.value);
      expect(bodyText).not.toContain(percentEncodeRfc3986(s.value));
    }
    expect(bodyText).toContain(DEFAULT_REDACTION_MARKER);
    const leakedHeader = res.headers.find(([k]) => k.toLowerCase() === "x-leaked");
    expect(leakedHeader?.[1]).toBe(DEFAULT_REDACTION_MARKER);
  });
});
