import crypto from 'node:crypto';
import net from 'node:net';
import type { Pool } from 'pg';

export interface SignedCertificateResult {
  certificatePem: string;
  caCertificatePem: string;
  serialNumber: string;
  fingerprintSha256: string;
  subjectCn: string;
  notBefore: Date;
  notAfter: Date;
}

export interface AgentCaBundle {
  caCertPem: string;
  serverCertPem: string;
  serverKeyPem: string;
}

const OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1';
const OID_ECDSA_SHA256 = '1.2.840.10045.4.3.2';
const OID_ECDSA_SHA384 = '1.2.840.10045.4.3.3';
const OID_ECDSA_SHA512 = '1.2.840.10045.4.3.4';
const OID_SHA256_RSA = '1.2.840.113549.1.1.11';
const OID_CN = '2.5.4.3';
const OID_ORG = '2.5.4.10';
const OID_BASIC_CONSTRAINTS = '2.5.29.19';
const OID_KEY_USAGE = '2.5.29.15';
const OID_EXT_KEY_USAGE = '2.5.29.37';
const OID_SUBJECT_KEY_ID = '2.5.29.14';
const OID_AUTHORITY_KEY_ID = '2.5.29.35';
const OID_SUBJECT_ALT_NAME = '2.5.29.17';
const OID_EKU_SERVER_AUTH = '1.3.6.1.5.5.7.3.1';
const OID_EKU_CLIENT_AUTH = '1.3.6.1.5.5.7.3.2';

function encodeLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let v = len;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), encodeLength(content.length), content]);
}

function derSequence(items: Buffer[]): Buffer {
  return tlv(0x30, Buffer.concat(items));
}

function derSet(items: Buffer[]): Buffer {
  return tlv(0x31, Buffer.concat(items));
}

function derExplicit(tagNum: number, content: Buffer): Buffer {
  return tlv(0xa0 | tagNum, content);
}

function derIntegerBytes(raw: Buffer): Buffer {
  let buf = raw;
  while (buf.length > 1 && buf[0] === 0 && (buf[1]! & 0x80) === 0) {
    buf = buf.subarray(1);
  }
  if (buf.length === 0) buf = Buffer.from([0]);
  if ((buf[0]! & 0x80) !== 0) {
    buf = Buffer.concat([Buffer.from([0]), buf]);
  }
  return tlv(0x02, buf);
}

function derSmallInt(val: number): Buffer {
  return derIntegerBytes(Buffer.from([val]));
}

function derBoolean(val: boolean): Buffer {
  return tlv(0x01, Buffer.from([val ? 0xff : 0x00]));
}

function derBitString(content: Buffer, unusedBits = 0): Buffer {
  return tlv(0x03, Buffer.concat([Buffer.from([unusedBits]), content]));
}

function derOctetString(content: Buffer): Buffer {
  return tlv(0x04, content);
}

function derOid(oid: string): Buffer {
  const parts = oid.split('.').map(Number);
  if (parts.length < 2) throw new Error(`Invalid OID: ${oid}`);
  const out: number[] = [parts[0]! * 40 + parts[1]!];
  for (let i = 2; i < parts.length; i += 1) {
    let val = parts[i]!;
    if (val === 0) {
      out.push(0);
      continue;
    }
    const octets: number[] = [];
    while (val > 0) {
      octets.unshift(val & 0x7f);
      val >>= 7;
    }
    for (let j = 0; j < octets.length - 1; j += 1) {
      octets[j]! |= 0x80;
    }
    out.push(...octets);
  }
  return tlv(0x06, Buffer.from(out));
}

function derUtf8String(value: string): Buffer {
  return tlv(0x0c, Buffer.from(value, 'utf8'));
}

function derTime(date: Date): Buffer {
  const pad = (n: number) => String(n).padStart(2, '0');
  const year = date.getUTCFullYear();
  const body =
    `${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}` +
    `${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  if (year >= 1950 && year < 2050) {
    return tlv(0x17, Buffer.from(`${pad(year % 100)}${body}`, 'ascii'));
  }
  return tlv(0x18, Buffer.from(`${String(year).padStart(4, '0')}${body}`, 'ascii'));
}

function derName(org: string, commonName: string): Buffer {
  const orgRdn = derSet([derSequence([derOid(OID_ORG), derUtf8String(org)])]);
  const cnRdn = derSet([derSequence([derOid(OID_CN), derUtf8String(commonName)])]);
  return derSequence([orgRdn, cnRdn]);
}

function derExtension(oid: string, critical: boolean, valueDer: Buffer): Buffer {
  const items = [derOid(oid)];
  if (critical) items.push(derBoolean(true));
  items.push(derOctetString(valueDer));
  return derSequence(items);
}

function derSanExtension(dnsNames: string[], ipAddresses: string[], uris: string[]): Buffer {
  const entries: Buffer[] = [];
  for (const dns of dnsNames) {
    entries.push(tlv(0x82, Buffer.from(dns, 'ascii')));
  }
  for (const uri of uris) {
    entries.push(tlv(0x86, Buffer.from(uri, 'utf8')));
  }
  for (const ip of ipAddresses) {
    if (net.isIPv4(ip)) {
      entries.push(tlv(0x87, Buffer.from(ip.split('.').map(Number))));
    } else if (net.isIPv6(ip)) {
      const hex = expandIpv6(ip);
      entries.push(tlv(0x87, Buffer.from(hex, 'hex')));
    }
  }
  return derExtension(OID_SUBJECT_ALT_NAME, false, derSequence(entries));
}

function expandIpv6(ip: string): string {
  const halves = ip.split('::');
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves[1] ? halves[1].split(':') : [];
  const missing = 8 - (left.length + right.length);
  const full = [...left, ...Array<string>(Math.max(0, missing)).fill('0'), ...right];
  return full.map((part) => part.padStart(4, '0')).join('');
}

function derKeyUsage(bits: number[]): Buffer {
  let byte0 = 0;
  let maxBit = 0;
  for (const bit of bits) {
    if (bit > maxBit) maxBit = bit;
    byte0 |= 1 << (7 - bit);
  }
  const unusedBits = 7 - maxBit;
  return derExtension(OID_KEY_USAGE, true, derBitString(Buffer.from([byte0]), unusedBits));
}

function readTlv(
  buf: Buffer,
  offset: number,
): { tag: number; headerLen: number; contentOffset: number; contentLen: number; totalLen: number } {
  if (offset >= buf.length) throw new Error('Unexpected end of ASN.1 DER');
  const tag = buf[offset]!;
  const firstLen = buf[offset + 1]!;
  let contentLen = 0;
  let headerLen = 2;
  if ((firstLen & 0x80) === 0) {
    contentLen = firstLen;
  } else {
    const numOctets = firstLen & 0x7f;
    if (numOctets === 0 || numOctets > 4) throw new Error('Invalid ASN.1 length');
    for (let i = 0; i < numOctets; i += 1) {
      contentLen = (contentLen << 8) | buf[offset + 2 + i]!;
    }
    headerLen = 2 + numOctets;
  }
  const contentOffset = offset + headerLen;
  const totalLen = headerLen + contentLen;
  if (contentOffset + contentLen > buf.length) throw new Error('Truncated ASN.1 TLV');
  return { tag, headerLen, contentOffset, contentLen, totalLen };
}

function decodeOid(bytes: Buffer): string {
  if (bytes.length === 0) return '';
  const first = bytes[0]!;
  const out = [Math.floor(first / 40), first % 40];
  let val = 0;
  for (let i = 1; i < bytes.length; i += 1) {
    const b = bytes[i]!;
    val = (val << 7) | (b & 0x7f);
    if ((b & 0x80) === 0) {
      out.push(val);
      val = 0;
    }
  }
  return out.join('.');
}

function pemToDer(pem: string, expectedLabel: string): Buffer {
  const re = new RegExp(
    `-----BEGIN ${expectedLabel}-----([\\s\\S]+?)-----END ${expectedLabel}-----`,
  );
  const match = re.exec(pem.trim());
  if (!match?.[1]) throw new Error(`Invalid PEM: missing ${expectedLabel}`);
  return Buffer.from(match[1].replace(/\s+/g, ''), 'base64');
}

function derToPem(der: Buffer, label: string): string {
  const b64 = der.toString('base64');
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

function spkiKeyIdentifier(spkiDer: Buffer): Buffer {
  const seq = readTlv(spkiDer, 0);
  const alg = readTlv(spkiDer, seq.contentOffset);
  const bitStr = readTlv(spkiDer, seq.contentOffset + alg.totalLen);
  if (bitStr.tag !== 0x03) throw new Error('Invalid SPKI BIT STRING');
  const keyBytes = spkiDer.subarray(
    bitStr.contentOffset + 1,
    bitStr.contentOffset + bitStr.contentLen,
  );
  return crypto.createHash('sha1').update(keyBytes).digest();
}

export function verifyAndExtractCsrSpki(csrPem: string): {
  spkiDer: Buffer;
  publicKey: crypto.KeyObject;
} {
  const csrDer = pemToDer(csrPem, 'CERTIFICATE REQUEST');
  const outer = readTlv(csrDer, 0);
  if (outer.tag !== 0x30) throw new Error('CSR must be an ASN.1 SEQUENCE');

  const reqInfo = readTlv(csrDer, outer.contentOffset);
  const reqInfoDer = csrDer.subarray(outer.contentOffset, outer.contentOffset + reqInfo.totalLen);
  if (reqInfo.tag !== 0x30) throw new Error('CSR CertificationRequestInfo must be a SEQUENCE');

  const sigAlgSeq = readTlv(csrDer, outer.contentOffset + reqInfo.totalLen);
  const sigAlgOidTlv = readTlv(csrDer, sigAlgSeq.contentOffset);
  const sigAlgOid = decodeOid(
    csrDer.subarray(
      sigAlgOidTlv.contentOffset,
      sigAlgOidTlv.contentOffset + sigAlgOidTlv.contentLen,
    ),
  );

  const sigBitStr = readTlv(csrDer, outer.contentOffset + reqInfo.totalLen + sigAlgSeq.totalLen);
  if (sigBitStr.tag !== 0x03) throw new Error('CSR signature must be a BIT STRING');
  const signature = csrDer.subarray(
    sigBitStr.contentOffset + 1,
    sigBitStr.contentOffset + sigBitStr.contentLen,
  );

  // CertificationRequestInfo: version, subject, subjectPKInfo
  const versionTlv = readTlv(reqInfoDer, reqInfo.headerLen);
  const subjectTlv = readTlv(reqInfoDer, reqInfo.headerLen + versionTlv.totalLen);
  const spkiTlv = readTlv(
    reqInfoDer,
    reqInfo.headerLen + versionTlv.totalLen + subjectTlv.totalLen,
  );
  const spkiOffset = reqInfo.headerLen + versionTlv.totalLen + subjectTlv.totalLen;
  const spkiDer = reqInfoDer.subarray(spkiOffset, spkiOffset + spkiTlv.totalLen);

  const hashAlg =
    sigAlgOid === OID_ECDSA_SHA384
      ? 'sha384'
      : sigAlgOid === OID_ECDSA_SHA512
        ? 'sha512'
        : sigAlgOid === OID_ECDSA_SHA256 || sigAlgOid === OID_SHA256_RSA
          ? 'sha256'
          : null;
  if (!hashAlg) throw new Error(`Unsupported CSR signature algorithm: ${sigAlgOid}`);

  const publicKey = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
  const valid = crypto.verify(hashAlg, reqInfoDer, publicKey, signature);
  if (!valid) throw new Error('Invalid CSR signature');

  return { spkiDer: Buffer.from(spkiDer), publicKey };
}

function buildAndSignCertificate(options: {
  serialBytes: Buffer;
  issuerCn: string;
  subjectCn: string;
  subjectSpkiDer: Buffer;
  notBefore: Date;
  notAfter: Date;
  extensions: Buffer[];
  signingKeyPem: string;
}): Buffer {
  const sigAlg = derSequence([derOid(OID_ECDSA_SHA256)]);
  const tbs = derSequence([
    derExplicit(0, derSmallInt(2)), // v3
    derIntegerBytes(options.serialBytes),
    sigAlg,
    derName('ServerHub', options.issuerCn),
    derSequence([derTime(options.notBefore), derTime(options.notAfter)]),
    derName('ServerHub', options.subjectCn),
    options.subjectSpkiDer,
    derExplicit(3, derSequence(options.extensions)),
  ]);
  const keyObj = crypto.createPrivateKey(options.signingKeyPem);
  const signature = crypto.sign('sha256', tbs, keyObj);
  return derSequence([tbs, sigAlg, derBitString(signature, 0)]);
}

function generateEcKeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return {
    privateKeyPem: privateKey.export({ format: 'pem', type: 'pkcs8' }) as string,
    spkiDer: publicKey.export({ format: 'der', type: 'spki' }) as Buffer,
  };
}

function randomSerialBytes(): Buffer {
  const buf = crypto.randomBytes(16);
  buf[0] = (buf[0]! & 0x7f) | 0x01;
  return buf;
}

export function createSelfSignedCa(commonName = 'ServerHub Agent CA', ttlDays = 3650) {
  const { privateKeyPem, spkiDer } = generateEcKeyPair();
  const ski = spkiKeyIdentifier(spkiDer);
  const now = new Date();
  const notBefore = new Date(now.getTime() - 60_000);
  const notAfter = new Date(now.getTime() + ttlDays * 86_400_000);
  const certDer = buildAndSignCertificate({
    serialBytes: randomSerialBytes(),
    issuerCn: commonName,
    subjectCn: commonName,
    subjectSpkiDer: spkiDer,
    notBefore,
    notAfter,
    signingKeyPem: privateKeyPem,
    extensions: [
      derExtension(OID_BASIC_CONSTRAINTS, true, derSequence([derBoolean(true)])),
      derKeyUsage([5, 6]), // keyCertSign, cRLSign
      derExtension(OID_SUBJECT_KEY_ID, false, derOctetString(ski)),
      derExtension(OID_AUTHORITY_KEY_ID, false, derSequence([tlv(0x80, ski)])),
    ],
  });
  return {
    caCertPem: derToPem(certDer, 'CERTIFICATE'),
    caKeyPem: privateKeyPem,
    caSki: ski,
  };
}

export function issueServerCertificate(options: {
  caCertPem: string;
  caKeyPem: string;
  dnsNames: string[];
  ipAddresses: string[];
  ttlDays?: number;
}) {
  const caCert = new crypto.X509Certificate(options.caCertPem);
  const caSpkiDer = caCert.publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
  const caSki = spkiKeyIdentifier(caSpkiDer);
  const { privateKeyPem, spkiDer } = generateEcKeyPair();
  const leafSki = spkiKeyIdentifier(spkiDer);
  const now = new Date();
  const notBefore = new Date(now.getTime() - 60_000);
  const notAfter = new Date(now.getTime() + (options.ttlDays ?? 365) * 86_400_000);

  const certDer = buildAndSignCertificate({
    serialBytes: randomSerialBytes(),
    issuerCn: 'ServerHub Agent CA',
    subjectCn: 'serverhub-api',
    subjectSpkiDer: spkiDer,
    notBefore,
    notAfter,
    signingKeyPem: options.caKeyPem,
    extensions: [
      derExtension(OID_BASIC_CONSTRAINTS, true, derSequence([])),
      derKeyUsage([0, 2]), // digitalSignature, keyEncipherment
      derExtension(OID_EXT_KEY_USAGE, false, derSequence([derOid(OID_EKU_SERVER_AUTH)])),
      derExtension(OID_SUBJECT_KEY_ID, false, derOctetString(leafSki)),
      derExtension(OID_AUTHORITY_KEY_ID, false, derSequence([tlv(0x80, caSki)])),
      derSanExtension(options.dnsNames, options.ipAddresses, []),
    ],
  });

  return {
    serverCertPem: derToPem(certDer, 'CERTIFICATE'),
    serverKeyPem: privateKeyPem,
  };
}

export function issueClientCertificateFromCsr(options: {
  caCertPem: string;
  caKeyPem: string;
  csrPem: string;
  tenantId: string;
  serverId: string;
  ttlDays: number;
}): SignedCertificateResult {
  const { spkiDer } = verifyAndExtractCsrSpki(options.csrPem);
  const caCert = new crypto.X509Certificate(options.caCertPem);
  const caSpkiDer = caCert.publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
  const caSki = spkiKeyIdentifier(caSpkiDer);
  const leafSki = spkiKeyIdentifier(spkiDer);

  const serialBytes = randomSerialBytes();
  const subjectCn = `server:${options.serverId}`;
  const now = new Date();
  const notBefore = new Date(now.getTime() - 60_000);
  const notAfter = new Date(now.getTime() + options.ttlDays * 86_400_000);

  const certDer = buildAndSignCertificate({
    serialBytes,
    issuerCn: 'ServerHub Agent CA',
    subjectCn,
    subjectSpkiDer: spkiDer,
    notBefore,
    notAfter,
    signingKeyPem: options.caKeyPem,
    extensions: [
      derExtension(OID_BASIC_CONSTRAINTS, true, derSequence([])),
      derKeyUsage([0]), // digitalSignature
      derExtension(OID_EXT_KEY_USAGE, false, derSequence([derOid(OID_EKU_CLIENT_AUTH)])),
      derExtension(OID_SUBJECT_KEY_ID, false, derOctetString(leafSki)),
      derExtension(OID_AUTHORITY_KEY_ID, false, derSequence([tlv(0x80, caSki)])),
      derSanExtension(
        [`server-${options.serverId}.agent.serverhub.local`],
        [],
        [`urn:serverhub:agent:${options.tenantId}:${options.serverId}`],
      ),
    ],
  });

  const certificatePem = derToPem(certDer, 'CERTIFICATE');
  const parsed = new crypto.X509Certificate(certificatePem);
  return {
    certificatePem,
    caCertificatePem: options.caCertPem,
    serialNumber: parsed.serialNumber.toUpperCase(),
    fingerprintSha256: parsed.fingerprint256.toUpperCase(),
    subjectCn,
    notBefore,
    notAfter,
  };
}

function sealSecret(plaintext: string, secretMaterial: string): string {
  const key = crypto.scryptSync(secretMaterial, 'serverhub-agent-ca-v1', 32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  key.fill(0);
  return JSON.stringify({
    ciphertext: ciphertext.toString('base64'),
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
  });
}

function unsealSecret(sealed: string, secretMaterial: string): string {
  const envelope = JSON.parse(sealed) as { ciphertext: string; iv: string; tag: string };
  const key = crypto.scryptSync(secretMaterial, 'serverhub-agent-ca-v1', 32);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(envelope.iv, 'base64'));
  decipher.setAuthTag(Buffer.from(envelope.tag, 'base64'));
  try {
    const out = Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, 'base64')),
      decipher.final(),
    ]);
    return out.toString('utf8');
  } finally {
    key.fill(0);
  }
}

export class AgentPkiService {
  private caCertPem = '';
  private caKeyPem = '';
  private serverCertPem = '';
  private serverKeyPem = '';

  constructor(
    private readonly pool: Pool,
    private readonly sealingSecret: string,
    private readonly publicHost?: string,
  ) {}

  private desiredSanLists() {
    const dnsNames = new Set(['localhost', 'api', 'serverhub-api', 'host.docker.internal']);
    const ipAddresses = new Set(['127.0.0.1', '::1']);
    if (this.publicHost) {
      if (net.isIP(this.publicHost)) ipAddresses.add(this.publicHost);
      else dnsNames.add(this.publicHost);
    }
    return { dnsNames: [...dnsNames], ipAddresses: [...ipAddresses] };
  }

  async ensureInitialized(): Promise<AgentCaBundle> {
    if (this.caCertPem && this.serverCertPem && this.serverKeyPem) {
      return {
        caCertPem: this.caCertPem,
        serverCertPem: this.serverCertPem,
        serverKeyPem: this.serverKeyPem,
      };
    }

    const existing = await this.pool.query(
      'SELECT ca_cert_pem, ca_key_encrypted, server_cert_pem, server_key_encrypted FROM agent_ca WHERE id = 1',
    );
    const { dnsNames, ipAddresses } = this.desiredSanLists();

    if (existing.rows[0]) {
      this.caCertPem = String(existing.rows[0].ca_cert_pem);
      this.caKeyPem = unsealSecret(String(existing.rows[0].ca_key_encrypted), this.sealingSecret);
      this.serverCertPem = String(existing.rows[0].server_cert_pem);
      this.serverKeyPem = unsealSecret(
        String(existing.rows[0].server_key_encrypted),
        this.sealingSecret,
      );

      // Re-issue server cert if publicHost isn't in SAN or server cert is near expiry.
      const parsed = new crypto.X509Certificate(this.serverCertPem);
      const needsHost =
        this.publicHost &&
        (net.isIP(this.publicHost)
          ? !parsed.checkIP(this.publicHost)
          : !parsed.checkHost(this.publicHost));
      const expiresSoon = new Date(parsed.validTo).getTime() - Date.now() < 7 * 86_400_000;
      if (needsHost || expiresSoon) {
        const reissued = issueServerCertificate({
          caCertPem: this.caCertPem,
          caKeyPem: this.caKeyPem,
          dnsNames,
          ipAddresses,
        });
        this.serverCertPem = reissued.serverCertPem;
        this.serverKeyPem = reissued.serverKeyPem;
        await this.pool.query(
          'UPDATE agent_ca SET server_cert_pem=$1, server_key_encrypted=$2, updated_at=now() WHERE id=1',
          [this.serverCertPem, sealSecret(this.serverKeyPem, this.sealingSecret)],
        );
      }
    } else {
      const ca = createSelfSignedCa();
      const srv = issueServerCertificate({
        caCertPem: ca.caCertPem,
        caKeyPem: ca.caKeyPem,
        dnsNames,
        ipAddresses,
      });
      this.caCertPem = ca.caCertPem;
      this.caKeyPem = ca.caKeyPem;
      this.serverCertPem = srv.serverCertPem;
      this.serverKeyPem = srv.serverKeyPem;

      await this.pool.query(
        `INSERT INTO agent_ca (id, ca_cert_pem, ca_key_encrypted, server_cert_pem, server_key_encrypted)
         VALUES (1, $1, $2, $3, $4)
         ON CONFLICT (id) DO NOTHING`,
        [
          this.caCertPem,
          sealSecret(this.caKeyPem, this.sealingSecret),
          this.serverCertPem,
          sealSecret(this.serverKeyPem, this.sealingSecret),
        ],
      );
      // Reload in case another instance won the race.
      const row = (
        await this.pool.query(
          'SELECT ca_cert_pem, ca_key_encrypted, server_cert_pem, server_key_encrypted FROM agent_ca WHERE id = 1',
        )
      ).rows[0];
      if (row) {
        this.caCertPem = String(row.ca_cert_pem);
        this.caKeyPem = unsealSecret(String(row.ca_key_encrypted), this.sealingSecret);
        this.serverCertPem = String(row.server_cert_pem);
        this.serverKeyPem = unsealSecret(String(row.server_key_encrypted), this.sealingSecret);
      }
    }

    return {
      caCertPem: this.caCertPem,
      serverCertPem: this.serverCertPem,
      serverKeyPem: this.serverKeyPem,
    };
  }

  async getCaCertificatePem(): Promise<string> {
    const bundle = await this.ensureInitialized();
    return bundle.caCertPem;
  }

  async signClientCsr(
    csrPem: string,
    tenantId: string,
    serverId: string,
    ttlDays = 30,
  ): Promise<SignedCertificateResult> {
    await this.ensureInitialized();
    return issueClientCertificateFromCsr({
      caCertPem: this.caCertPem,
      caKeyPem: this.caKeyPem,
      csrPem,
      tenantId,
      serverId,
      ttlDays,
    });
  }
}

export { OID_EC_PUBLIC_KEY };
