/** Options controlling how allowed host patterns match a target hostname. */
export interface HostMatchOptions {
  /**
   * When true, `example.com` also matches subdomains like `api.example.com`,
   * and leading `*.` is treated identically to the apex domain.
   * Defaults to `false` (strict exact match + explicit `*.domain` wildcard).
   */
  matchSubdomains?: boolean;
}

/** Normalize a hostname or URL/pattern fragment to lowercase host without scheme, path, port, brackets, or trailing dot. */
export const normalizeHost = (raw: string): string => {
  const base = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .split("/")[0];
  if (base.startsWith("[")) {
    const end = base.indexOf("]");
    if (end !== -1) {
      return base.slice(1, end).replace(/\.$/, "");
    }
  }
  const firstColon = base.indexOf(":");
  const lastColon = base.lastIndexOf(":");
  const withoutPort =
    firstColon !== -1 && firstColon === lastColon
      ? base.slice(0, firstColon)
      : base;
  return withoutPort.replace(/^\[|\]$/g, "").replace(/\.$/, "");
};

const isPrivateIpV4 = (host: string): boolean => {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => (/^\d+$/.test(p) ? Number(p) : -1));
  if (nums.some((n) => n < 0 || n > 255)) return false;
  const [a, b] = nums;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a >= 224
  );
};

/** Return true if `host` is an IPv4 or IPv6 literal in a loopback, private, link-local, or multicast range. */
export const isPrivateIp = (host: string): boolean => {
  const clean = host
    .toLowerCase()
    .trim()
    .replace(/^\[|\]$/g, "")
    .split("%")[0]
    .replace(/\.$/, "");
  if (isPrivateIpV4(clean)) return true;
  if (!clean.includes(":")) return false;
  if (
    clean === "::" ||
    clean === "::1" ||
    /^(0+:)+1$/.test(clean) ||
    /^fe[89ab][0-9a-f]?:/i.test(clean) ||
    /^f[cd]/i.test(clean)
  ) {
    return true;
  }
  const mappedHex = clean.match(
    /^(?:0*:)*ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/,
  );
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16);
    const lo = parseInt(mappedHex[2], 16);
    return isPrivateIpV4(
      `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`,
    );
  }
  if (clean.includes("ffff:")) {
    const tail = clean.slice(clean.lastIndexOf(":") + 1);
    if (isPrivateIpV4(tail)) return true;
  }
  return false;
};

/** Return true if `host` is a loopback, private IP, internal/local hostname, or numeric IP encoding. */
export const isBlockedPrivateHost = (host: string): boolean => {
  const h = normalizeHost(host);
  if (!h) return true;
  if (
    h === "localhost" ||
    h.endsWith(".localhost") ||
    h.endsWith(".local") ||
    h.endsWith(".internal") ||
    h === "metadata.google.internal"
  ) {
    return true;
  }
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return true;
  return isPrivateIp(h);
};

/** Check whether `host` matches an allowed host `pattern`, rejecting overly broad wildcards (`*`, `*.`). */
export const hostMatchesPattern = (
  host: string,
  pattern: string,
  options: HostMatchOptions = {},
): boolean => {
  const h = normalizeHost(host);
  const p = normalizeHost(pattern);
  if (!h || !p || p === "*" || p === "*.") return false;

  if (options.matchSubdomains) {
    const base = p.startsWith("*.") ? p.slice(2) : p;
    if (!base || base === "*") return false;
    return h === base || h.endsWith("." + base);
  }

  if (p.startsWith("*.")) {
    const suffix = p.slice(1); // ".example.com"
    return suffix.length > 1 && h.endsWith(suffix) && h.length > suffix.length;
  }
  return h === p;
};

/** Check whether `host` matches at least one pattern in `patterns`. */
export const hostAllowed = (
  host: string,
  patterns: readonly string[],
  options: HostMatchOptions = {},
): boolean => patterns.some((p) => hostMatchesPattern(host, p, options));
