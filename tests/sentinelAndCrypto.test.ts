import { describe, expect, it } from "vitest";
import {
  decryptSecretValue,
  encryptSecretValue,
  maskSecretValue,
  substituteSentinelRequest,
  verifyHmacSha256Hex,
  type SentinelSecret,
} from "../src/index.js";

const VIEW_CHAT_SENTINEL = "vlt_sec_11111111111111111111111111111111";
const GITHUB_SENTINEL = "vlt_sec_22222222222222222222222222222222";
const STRIPE_SENTINEL = "vlt_sec_33333333333333333333333333333333";
const TELEGRAM_SENTINEL = "vlt_sec_44444444444444444444444444444444";

const SENTINEL_MAP = new Map<string, SentinelSecret>([
  [
    VIEW_CHAT_SENTINEL,
    {
      name: "VIEW_CHAT_TOKEN",
      value: "vc_real_secret_token_123",
      hosts: ["api.view-chat.com"],
    },
  ],
  [
    GITHUB_SENTINEL,
    {
      name: "GITHUB_TOKEN",
      value: "ghp_real_token_abcdef",
      hosts: ["api.github.com", "github.com"],
    },
  ],
  [
    STRIPE_SENTINEL,
    {
      name: "STRIPE_API_KEY",
      value: "rk_live_real_stripe_key",
      hosts: ["api.stripe.com"],
    },
  ],
  [
    TELEGRAM_SENTINEL,
    {
      name: "TELEGRAM_BOT_TOKEN",
      value: "987654:REAL-TG-TOKEN",
      hosts: ["api.telegram.org"],
    },
  ],
]);

describe("substituteSentinelRequest", () => {
  it("swaps sentinels in headers, Basic auth, allowlisted query params, and /bot paths", () => {
    const basicInput = Buffer.from(`${STRIPE_SENTINEL}:`).toString("base64");
    const stripeRes = substituteSentinelRequest({
      targetHost: "api.stripe.com",
      url: "/v1/charges?app_id=" + STRIPE_SENTINEL,
      method: "GET",
      headers: {
        authorization: `Basic ${basicInput}`,
      },
      secretsByPlaceholder: SENTINEL_MAP,
    });
    expect(stripeRes.ok).toBe(true);
    if (!stripeRes.ok) return;
    expect(stripeRes.url).toBe("/v1/charges?app_id=rk_live_real_stripe_key");
    expect(stripeRes.headers[0][1]).toBe(
      `Basic ${Buffer.from("rk_live_real_stripe_key:").toString("base64")}`,
    );
    expect(stripeRes.secretsUsed).toEqual(["STRIPE_API_KEY"]);
    expect(stripeRes.unsubstitutedPlaceholders).toEqual([]);

    const tgRes = substituteSentinelRequest({
      targetHost: "api.telegram.org",
      url: `/bot${TELEGRAM_SENTINEL}/getMe`,
      method: "GET",
      secretsByPlaceholder: SENTINEL_MAP,
    });
    expect(tgRes.ok).toBe(true);
    if (!tgRes.ok) return;
    expect(tgRes.url).toBe("/bot987654:REAL-TG-TOKEN/getMe");
  });

  it("swaps top-level JSON and form-urlencoded auth fields while flagging non-auth sentinels", () => {
    const vcRes = substituteSentinelRequest({
      targetHost: "api.view-chat.com",
      url: "/",
      method: "POST",
      contentType: "application/json",
      body: JSON.stringify({
        endpoint: "getConversations",
        token: VIEW_CHAT_SENTINEL,
        payload: { nestedToken: VIEW_CHAT_SENTINEL },
      }),
      secretsByPlaceholder: SENTINEL_MAP,
    });
    expect(vcRes.ok).toBe(true);
    if (!vcRes.ok) return;
    expect(vcRes.bodyMutated).toBe(true);
    expect(JSON.parse(String(vcRes.body))).toEqual({
      endpoint: "getConversations",
      token: "vc_real_secret_token_123",
      payload: { nestedToken: VIEW_CHAT_SENTINEL },
    });
    expect(vcRes.secretsUsed).toEqual(["VIEW_CHAT_TOKEN"]);
    expect(vcRes.unsubstitutedPlaceholders).toEqual(["VIEW_CHAT_TOKEN"]);
    expect(vcRes.unsubstitutedLocations).toEqual(["request body"]);

    const formRes = substituteSentinelRequest({
      targetHost: "api.view-chat.com",
      url: "/oauth",
      method: "POST",
      contentType: "application/x-www-form-urlencoded",
      body: `client_secret=${VIEW_CHAT_SENTINEL}&key=${VIEW_CHAT_SENTINEL}&note=${GITHUB_SENTINEL}`,
      secretsByPlaceholder: SENTINEL_MAP,
    });
    expect(formRes.ok).toBe(true);
    if (!formRes.ok) return;
    expect(String(formRes.body)).toBe(
      `client_secret=vc_real_secret_token_123&key=${VIEW_CHAT_SENTINEL}&note=${GITHUB_SENTINEL}`,
    );
    expect(formRes.unsubstitutedPlaceholders).toEqual([
      "VIEW_CHAT_TOKEN",
      "GITHUB_TOKEN",
    ]);
  });

  it("blocks disallowed hosts and leaves prose-wrapped or nested sentinels untouched", () => {
    const blocked = substituteSentinelRequest({
      targetHost: "evil.example.com",
      url: "/",
      method: "POST",
      contentType: "application/json",
      body: JSON.stringify({ token: VIEW_CHAT_SENTINEL }),
      secretsByPlaceholder: SENTINEL_MAP,
    });
    expect(blocked.ok).toBe(false);
    if (!blocked.ok) {
      expect(blocked.status).toBe(403);
      expect(blocked.code).toBe("host_not_allowed");
      expect(blocked.secretName).toBe("VIEW_CHAT_TOKEN");
    }

    const proseBlocked = substituteSentinelRequest({
      targetHost: "api.view-chat.com",
      url: "/",
      method: "POST",
      contentType: "application/json",
      body: JSON.stringify({
        token: `prefix ${VIEW_CHAT_SENTINEL}`,
        key: VIEW_CHAT_SENTINEL,
      }),
      secretsByPlaceholder: SENTINEL_MAP,
    });
    expect(proseBlocked.ok).toBe(true);
    if (!proseBlocked.ok) return;
    expect(proseBlocked.bodyMutated).toBe(false);
    expect(proseBlocked.secretsUsed).toEqual([]);
    expect(proseBlocked.unsubstitutedPlaceholders).toEqual(["VIEW_CHAT_TOKEN"]);
  });
});

describe("crypto helpers", () => {
  it("encrypts and decrypts pq1: secrets with Web Crypto and supports custom hkdfInfo and v1 legacy", async () => {
    const master = "test-master-secret-for-vault-encryption";
    const encrypted = await encryptSecretValue(master, "super_secret_val");
    expect(encrypted.startsWith("pq1:")).toBe(true);
    expect(await decryptSecretValue(master, encrypted)).toBe("super_secret_val");

    const customEncrypted = await encryptSecretValue(master, "custom_val", {
      hkdfInfo: "declare-vault-pq1-aes256gcm",
    });
    expect(
      await decryptSecretValue(master, customEncrypted, {
        hkdfInfo: "declare-vault-pq1-aes256gcm",
      }),
    ).toBe("custom_val");
    await expect(decryptSecretValue(master, customEncrypted)).rejects.toThrow();

    // Legacy v1:<iv>:<cipher>
    const enc = new TextEncoder();
    const keyBytes = await crypto.subtle.digest(
      "SHA-256",
      enc.encode(`declare-vault-v1:${master}`),
    );
    const v1Key = await crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: "AES-GCM" },
      false,
      ["encrypt"],
    );
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const cipher = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        v1Key,
        enc.encode("legacy_val"),
      ),
    );
    const legacy = `v1:${Buffer.from(iv).toString("base64")}:${Buffer.from(cipher).toString("base64")}`;
    expect(
      await decryptSecretValue(master, legacy, {
        legacyV1Prefix: "declare-vault-v1:",
      }),
    ).toBe("legacy_val");
  });

  it("masks secret values and verifies HMAC-SHA-256 signatures", async () => {
    expect(maskSecretValue("123456")).toBe("••••");
    expect(maskSecretValue("rk_live_secret_qZ53")).toBe("rk_l…qZ53");

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode("whsec_test"),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    const payload = '{"event":"push"}';
    const sigBytes = new Uint8Array(
      await crypto.subtle.sign(
        "HMAC",
        key,
        new TextEncoder().encode(payload),
      ),
    );
    const hex = Buffer.from(sigBytes).toString("hex");
    expect(await verifyHmacSha256Hex("whsec_test", payload, hex)).toBe(true);
    expect(
      await verifyHmacSha256Hex("whsec_test", payload, `sha256=${hex}`),
    ).toBe(true);
    expect(await verifyHmacSha256Hex("wrong", payload, hex)).toBe(false);
    expect(await verifyHmacSha256Hex("whsec_test", payload, "bad")).toBe(false);
  });
});
