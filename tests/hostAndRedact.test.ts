import { describe, expect, it } from "vitest";
import {
  buildRedactionPatterns,
  DEFAULT_REDACTION_MARKER,
  hostAllowed,
  hostMatchesPattern,
  isBlockedPrivateHost,
  isPrivateIp,
  normalizeHost,
  redactString,
  sanitizeAuditPath,
  scrubBytes,
} from "../src/index.js";

describe("host normalization, matching, and SSRF checks", () => {
  it("normalizes hostnames, URLs, ports, brackets, and IPv6 literals", () => {
    expect(normalizeHost("https://API.GitHub.COM:443/v1/repos")).toBe(
      "api.github.com",
    );
    expect(normalizeHost("[::1]:8443")).toBe("::1");
    expect(normalizeHost("2001:db8::1")).toBe("2001:db8::1");
    expect(normalizeHost("api.example.com.")).toBe("api.example.com");
  });

  it("supports strict matching by default and optional matchSubdomains compatibility", () => {
    // Strict mode (default)
    expect(hostMatchesPattern("api.github.com", "api.github.com")).toBe(true);
    expect(hostMatchesPattern("api.github.com", "github.com")).toBe(false);
    expect(hostMatchesPattern("uploads.github.com", "*.github.com")).toBe(true);
    expect(hostMatchesPattern("github.com", "*.github.com")).toBe(false);
    expect(hostMatchesPattern("evil-github.com", "*.github.com")).toBe(false);
    expect(hostMatchesPattern("api.github.com", "*")).toBe(false);
    expect(hostMatchesPattern("api.github.com", "*.")).toBe(false);

    // Subdomain matching mode
    expect(
      hostMatchesPattern("api.github.com", "github.com", {
        matchSubdomains: true,
      }),
    ).toBe(true);
    expect(
      hostMatchesPattern("github.com", "github.com", { matchSubdomains: true }),
    ).toBe(true);
    expect(
      hostMatchesPattern("github.com", "*.github.com", {
        matchSubdomains: true,
      }),
    ).toBe(true);
    expect(
      hostMatchesPattern("evilgithub.com", "github.com", {
        matchSubdomains: true,
      }),
    ).toBe(false);
    expect(
      hostAllowed("api.stripe.com", ["github.com", "stripe.com"], {
        matchSubdomains: true,
      }),
    ).toBe(true);
  });

  it("blocks private, loopback, link-local, metadata, IPv6-mapped, and numeric IP hosts", () => {
    for (const host of [
      "",
      "localhost",
      "sub.localhost",
      "127.0.0.1",
      "0.0.0.0",
      "10.0.0.5",
      "100.64.0.1",
      "169.254.169.254",
      "172.16.0.1",
      "192.168.1.10",
      "224.0.0.1",
      "::1",
      "[::1]",
      "0:0:0:0:0:0:0:1",
      "fe80::1",
      "fc00::1",
      "fd12::1",
      "::ffff:127.0.0.1",
      "::ffff:7f00:1",
      "metadata.google.internal",
      "service.internal",
      "printer.local",
      "2130706433",
      "0x7f000001",
    ]) {
      expect(isBlockedPrivateHost(host)).toBe(true);
    }

    expect(isPrivateIp("8.8.8.8")).toBe(false);
    expect(isPrivateIp("172.32.0.1")).toBe(false);
    expect(isBlockedPrivateHost("api.view-chat.com")).toBe(false);
    expect(isBlockedPrivateHost("172.32.0.1")).toBe(false);
  });
});

describe("secret redaction patterns and byte scrubbing", () => {
  it("builds longest-first redaction variants including Basic secret: and git x-access-token", () => {
    const secret = "rk_live_secret_stripe_123456";
    const patterns = buildRedactionPatterns([{ value: secret }]);
    expect(patterns).toContain(secret);
    expect(patterns).toContain(encodeURIComponent(secret));
    expect(patterns).toContain(Buffer.from(secret).toString("base64"));
    expect(patterns).toContain(Buffer.from(`${secret}:`).toString("base64"));
    expect(patterns).toContain(
      Buffer.from(`x-access-token:${secret}`).toString("base64"),
    );

    const text = `raw=${secret} b64=${Buffer.from(`${secret}:`).toString("base64")}`;
    const scrubbed = redactString(text, patterns);
    expect(scrubbed).not.toContain(secret);
    expect(scrubbed).toBe(
      `raw=${DEFAULT_REDACTION_MARKER} b64=${DEFAULT_REDACTION_MARKER}`,
    );
  });

  it("scrubs secrets from both UTF-8 text and binary responses and masks /bot paths", () => {
    const secret = "sg_live_supersecret_987654";
    const patterns = buildRedactionPatterns([{ value: secret }]);

    const textBytes = new TextEncoder().encode(JSON.stringify({ leak: secret }));
    const scrubbedText = new TextDecoder().decode(
      scrubBytes(textBytes, patterns, "application/json"),
    );
    expect(scrubbedText).not.toContain(secret);
    expect(scrubbedText).toContain(DEFAULT_REDACTION_MARKER);

    const binBytes = new Uint8Array([
      0x00,
      0x01,
      ...new TextEncoder().encode(secret),
      0xff,
    ]);
    const scrubbedBin = new TextDecoder().decode(
      scrubBytes(binBytes, patterns, "application/octet-stream"),
    );
    expect(scrubbedBin).not.toContain(secret);
    expect(scrubbedBin).toContain(DEFAULT_REDACTION_MARKER);

    expect(sanitizeAuditPath("/bot123:abc/getMe", patterns)).toBe(
      "/bot[redacted]/getMe",
    );
    expect(sanitizeAuditPath(`/v1/items/${secret}`, patterns)).toBe(
      `/v1/items/${DEFAULT_REDACTION_MARKER}`,
    );
  });
});
