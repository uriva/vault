import crypto from "node:crypto";
import net from "node:net";

export interface CertificateAuthorityOptions {
  /** Optional existing PEM-encoded CA certificate (must pair with `keyPem`). */
  certPem?: string;
  /** Optional existing PEM-encoded CA private key (EC or RSA). */
  keyPem?: string;
  /** Organization (`O`) name used when generating an ephemeral CA (defaults to `"Vault"`). */
  organization?: string;
  /** Common Name (`CN`) used when generating an ephemeral CA (defaults to `"Egress Vault CA"`). */
  commonName?: string;
  /** Maximum cached leaf certificates (defaults to `512`). */
  maxCachedLeafCerts?: number;
  /** Leaf certificate cache TTL in ms (defaults to 12 hours). */
  leafTtlMs?: number;
}

export interface CertificateAuthority {
  caCertPem: string;
  caFingerprint: string;
  getLeafCert: (rawHost: string) => { cert: string; key: string };
}

const encodeLength = (len: number): Buffer => {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
};

const derTag = (tag: number, content: Buffer): Buffer =>
  Buffer.concat([Buffer.from([tag]), encodeLength(content.length), content]);

const derSequence = (...items: Buffer[]): Buffer =>
  derTag(0x30, Buffer.concat(items));
const derSet = (...items: Buffer[]): Buffer => derTag(0x31, Buffer.concat(items));
const derOctetString = (buf: Buffer): Buffer => derTag(0x04, buf);
const derBitString = (buf: Buffer, unusedBits = 0): Buffer =>
  derTag(0x03, Buffer.concat([Buffer.from([unusedBits]), buf]));
const derBoolean = (val: boolean): Buffer =>
  derTag(0x01, Buffer.from([val ? 0xff : 0x00]));
const derNull = (): Buffer => Buffer.from([0x05, 0x00]);
const derUtf8String = (str: string): Buffer =>
  derTag(0x0c, Buffer.from(str, "utf8"));
const derContextExplicit = (num: number, content: Buffer): Buffer =>
  derTag(0xa0 | num, content);
const derContextImplicit = (num: number, content: Buffer): Buffer =>
  derTag(0x80 | num, content);

const derInteger = (input: number | Buffer): Buffer => {
  let buf =
    typeof input === "number" ? Buffer.from([input]) : Buffer.from(input);
  let i = 0;
  while (i < buf.length - 1 && buf[i] === 0) i += 1;
  buf = buf.subarray(i);
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0x00]), buf]);
  return derTag(0x02, buf);
};

const derOid = (oid: string): Buffer => {
  const parts = oid.split(".").map(Number);
  const out = [40 * parts[0] + parts[1]];
  for (let i = 2; i < parts.length; i += 1) {
    let v = parts[i];
    if (v === 0) {
      out.push(0);
      continue;
    }
    const stack: number[] = [];
    while (v > 0) {
      stack.unshift(v & 0x7f);
      v >>= 7;
    }
    for (let j = 0; j < stack.length - 1; j += 1) {
      out.push(stack[j] | 0x80);
    }
    out.push(stack[stack.length - 1]);
  }
  return derTag(0x06, Buffer.from(out));
};

const pad2 = (n: number): string => String(n).padStart(2, "0");

const derTime = (date: Date): Buffer => {
  const y = date.getUTCFullYear();
  const body = `${pad2(date.getUTCMonth() + 1)}${pad2(date.getUTCDate())}${pad2(date.getUTCHours())}${pad2(date.getUTCMinutes())}${pad2(date.getUTCSeconds())}Z`;
  if (y >= 1950 && y < 2050) {
    return derTag(0x17, Buffer.from(`${pad2(y % 100)}${body}`, "ascii"));
  }
  return derTag(
    0x18,
    Buffer.from(`${String(y).padStart(4, "0")}${body}`, "ascii"),
  );
};

const derAlgorithmIdentifier = (oid: string, includeNull = false): Buffer =>
  includeNull ? derSequence(derOid(oid), derNull()) : derSequence(derOid(oid));

const derName = (attrs: ReadonlyArray<[string, string]>): Buffer =>
  derSequence(
    ...attrs.map(([oid, value]) =>
      derSet(derSequence(derOid(oid), derUtf8String(value))),
    ),
  );

const derExtension = (
  oid: string,
  critical: boolean,
  valueDer: Buffer,
): Buffer =>
  derSequence(
    derOid(oid),
    ...(critical ? [derBoolean(true)] : []),
    derOctetString(valueDer),
  );

const randomSerial = (): Buffer => {
  const bytes = crypto.randomBytes(16);
  bytes[0] = (bytes[0] & 0x7f) || 0x01;
  return bytes;
};

const readTlv = (buf: Buffer, pos: number) => {
  const tag = buf[pos];
  const first = buf[pos + 1];
  let len: number;
  let valueStart: number;
  if (first < 0x80) {
    len = first;
    valueStart = pos + 2;
  } else {
    const count = first & 0x7f;
    len = 0;
    for (let i = 0; i < count; i += 1) len = (len << 8) | buf[pos + 2 + i];
    valueStart = pos + 2 + count;
  }
  const end = valueStart + len;
  return {
    tag,
    start: pos,
    valueStart,
    len,
    end,
    raw: buf.subarray(pos, end),
    value: buf.subarray(valueStart, end),
  };
};

// Extract the exact Subject DER TLV bytes from an X.509 certificate so leaf
// Issuer DNs match byte-for-byte per RFC 5280 regardless of RDN encoding/order.
const extractCertSubjectDer = (certDer: Buffer): Buffer => {
  const cert = readTlv(certDer, 0);
  const tbs = readTlv(certDer, cert.valueStart);
  let pos = tbs.valueStart;
  let field = readTlv(certDer, pos);
  if (field.tag === 0xa0) {
    pos = field.end;
    field = readTlv(certDer, pos);
  }
  pos = field.end; // after serialNumber
  pos = readTlv(certDer, pos).end; // after signature
  pos = readTlv(certDer, pos).end; // after issuer
  pos = readTlv(certDer, pos).end; // after validity
  const subject = readTlv(certDer, pos);
  return Buffer.from(subject.raw);
};

const extractSpkiPublicKeyBytes = (spkiDer: Buffer): Buffer => {
  const outer = readTlv(spkiDer, 0);
  const alg = readTlv(spkiDer, outer.valueStart);
  const bits = readTlv(spkiDer, alg.end);
  return spkiDer.subarray(bits.valueStart + 1, bits.end);
};

const sha1KeyId = (spkiDer: Buffer): Buffer =>
  crypto.createHash("sha1").update(extractSpkiPublicKeyBytes(spkiDer)).digest();

const derToPem = (der: Buffer, label: string): string => {
  const b64 = der.toString("base64");
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
};

const encodeSanEntry = (host: string): Buffer => {
  const ipVer = net.isIP(host);
  if (ipVer === 4) {
    return derContextImplicit(7, Buffer.from(host.split(".").map(Number)));
  }
  if (ipVer === 6) {
    const halves = host.split("::");
    const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
    const right = halves[1] ? halves[1].split(":").filter(Boolean) : [];
    const missing = 8 - left.length - right.length;
    const groups = [
      ...left,
      ...Array<string>(Math.max(0, missing)).fill("0"),
      ...right,
    ];
    const buf = Buffer.alloc(16);
    for (let i = 0; i < 8; i += 1) {
      buf.writeUInt16BE(parseInt(groups[i] || "0", 16), i * 2);
    }
    return derContextImplicit(7, buf);
  }
  return derContextImplicit(2, Buffer.from(host, "ascii"));
};

const OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2";
const OID_RSA_SHA256 = "1.2.840.113549.1.1.11";
const OID_CN = "2.5.4.3";
const OID_O = "2.5.4.10";
const OID_SKI = "2.5.29.14";
const OID_KEY_USAGE = "2.5.29.15";
const OID_SAN = "2.5.29.17";
const OID_BASIC_CONSTRAINTS = "2.5.29.19";
const OID_AKI = "2.5.29.35";
const OID_EKU = "2.5.29.37";
const OID_SERVER_AUTH = "1.3.6.1.5.5.7.3.1";

const sigAlgForKey = (signingKey: crypto.KeyObject): Buffer => {
  if (signingKey.asymmetricKeyType === "ec") {
    return derAlgorithmIdentifier(OID_ECDSA_SHA256, false);
  }
  if (signingKey.asymmetricKeyType === "rsa") {
    return derAlgorithmIdentifier(OID_RSA_SHA256, true);
  }
  throw new Error(
    `Unsupported CA key type "${signingKey.asymmetricKeyType}": expected "ec" or "rsa"`,
  );
};

const signCertificate = ({
  serial,
  issuerDer,
  subjectDer,
  notBefore,
  notAfter,
  subjectSpkiDer,
  extensions,
  signingKey,
}: {
  serial: Buffer;
  issuerDer: Buffer;
  subjectDer: Buffer;
  notBefore: Date;
  notAfter: Date;
  subjectSpkiDer: Buffer;
  extensions: Buffer[];
  signingKey: crypto.KeyObject;
}) => {
  const sigAlg = sigAlgForKey(signingKey);
  const tbs = derSequence(
    derContextExplicit(0, derInteger(2)),
    derInteger(serial),
    sigAlg,
    issuerDer,
    derSequence(derTime(notBefore), derTime(notAfter)),
    subjectDer,
    subjectSpkiDer,
    derContextExplicit(3, derSequence(...extensions)),
  );
  const sig = crypto.sign("sha256", tbs, signingKey);
  const certDer = derSequence(tbs, sigAlg, derBitString(sig, 0));
  return { certDer, certPem: derToPem(certDer, "CERTIFICATE") };
};

/** Create an ephemeral or configured X.509 certificate authority that mints cached TLS leaf certificates per host. */
export const createCertificateAuthority = ({
  certPem: providedCertPem,
  keyPem: providedKeyPem,
  organization = "Vault",
  commonName = "Egress Vault CA",
  maxCachedLeafCerts = 512,
  leafTtlMs = 12 * 60 * 60 * 1000,
}: CertificateAuthorityOptions = {}): CertificateAuthority => {
  let caCertPem: string;
  let caCertDer: Buffer;
  let caPrivateKey: crypto.KeyObject;
  let caSubjectDer: Buffer;
  let caSki: Buffer;

  const defaultCaSubject = derName([
    [OID_O, organization],
    [OID_CN, commonName],
  ]);

  if (providedCertPem && providedKeyPem) {
    caCertPem = providedCertPem;
    caPrivateKey = crypto.createPrivateKey(providedKeyPem);
    sigAlgForKey(caPrivateKey);
    const x509 = new crypto.X509Certificate(caCertPem);
    caCertDer = Buffer.from(x509.raw);
    const pubSpki = x509.publicKey.export({ type: "spki", format: "der" });
    caSki = sha1KeyId(pubSpki);
    caSubjectDer = extractCertSubjectDer(caCertDer);
  } else {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
      namedCurve: "P-256",
    });
    caPrivateKey = privateKey;
    caSubjectDer = defaultCaSubject;
    const spkiDer = publicKey.export({ type: "spki", format: "der" });
    caSki = sha1KeyId(spkiDer);
    const now = Date.now();
    const { certDer, certPem } = signCertificate({
      serial: randomSerial(),
      issuerDer: caSubjectDer,
      subjectDer: caSubjectDer,
      notBefore: new Date(now - 10 * 60 * 1000),
      notAfter: new Date(now + 365 * 24 * 60 * 60 * 1000),
      subjectSpkiDer: spkiDer,
      extensions: [
        derExtension(OID_BASIC_CONSTRAINTS, true, derSequence(derBoolean(true))),
        derExtension(OID_KEY_USAGE, true, derBitString(Buffer.from([0x06]), 1)),
        derExtension(OID_SKI, false, derOctetString(caSki)),
      ],
      signingKey: caPrivateKey,
    });
    caCertDer = certDer;
    caCertPem = certPem;
  }

  const caFingerprint = crypto
    .createHash("sha256")
    .update(caCertDer)
    .digest("hex");

  const leafCache = new Map<
    string,
    { cert: string; key: string; expiresAt: number }
  >();

  const getLeafCert = (rawHost: string) => {
    const host = rawHost.toLowerCase().replace(/^\[|\]$/g, "");
    const now = Date.now();
    const cached = leafCache.get(host);
    if (cached && cached.expiresAt > now) {
      return { cert: cached.cert, key: cached.key };
    }
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
      namedCurve: "P-256",
    });
    const spkiDer = publicKey.export({ type: "spki", format: "der" });
    const leafSki = sha1KeyId(spkiDer);
    // RFC 5280 ub-common-name is 64 chars; SAN carries the full hostname.
    const cn = host.slice(0, 64);
    const { certPem } = signCertificate({
      serial: randomSerial(),
      issuerDer: caSubjectDer,
      subjectDer: derName([[OID_CN, cn]]),
      notBefore: new Date(now - 10 * 60 * 1000),
      notAfter: new Date(now + 24 * 60 * 60 * 1000),
      subjectSpkiDer: spkiDer,
      extensions: [
        derExtension(OID_BASIC_CONSTRAINTS, true, derSequence()),
        derExtension(OID_KEY_USAGE, true, derBitString(Buffer.from([0x80]), 7)),
        derExtension(OID_EKU, false, derSequence(derOid(OID_SERVER_AUTH))),
        derExtension(OID_SAN, false, derSequence(encodeSanEntry(host))),
        derExtension(OID_SKI, false, derOctetString(leafSki)),
        derExtension(
          OID_AKI,
          false,
          derSequence(derContextImplicit(0, caSki)),
        ),
      ],
      signingKey: caPrivateKey,
    });
    const keyPem = String(
      privateKey.export({ type: "pkcs8", format: "pem" }),
    );
    if (leafCache.size >= maxCachedLeafCerts) {
      const oldestKey = leafCache.keys().next().value;
      if (oldestKey !== undefined) leafCache.delete(oldestKey);
    }
    leafCache.set(host, {
      cert: certPem,
      key: keyPem,
      expiresAt: now + leafTtlMs,
    });
    return { cert: certPem, key: keyPem };
  };

  return {
    caCertPem,
    caFingerprint,
    getLeafCert,
  };
};
