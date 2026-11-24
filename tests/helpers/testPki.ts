import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { AsnParser, AsnSerializer, OctetString } from "@peculiar/asn1-schema";
import * as x509 from "@peculiar/asn1-x509";
import type { Collateral } from "@phala/dcap-qvl";

const ecdsaWithSha256 = "1.2.840.10045.4.3.2";
const intelSgxExtension = "1.2.840.113741.1.13.1";
const quoteBodyEnd = 48 + 584;

interface Issuer {
  cn: string;
  key: KeyObject;
}

interface CertificateOptions {
  ca?: boolean;
  extensions?: x509.Extension[];
  notBefore?: Date;
  notAfter?: Date;
}

export interface QeIdentity {
  mrsigner: string;
  isvprodid: number;
  tcbLevels: { tcb: { isvsvn: number } }[];
  [field: string]: unknown;
}

export interface CollateralOptions {
  qeIdentity?: QeIdentity;
  revokePck?: boolean;
  crlThisUpdate?: Date;
}

export interface TestPki {
  rootDer: Uint8Array;
  quote: Uint8Array;
  qeIdentity: QeIdentity;
  collateral: (options?: CollateralOptions) => Collateral;
}

const algorithm = () =>
  new x509.AlgorithmIdentifier({ algorithm: ecdsaWithSha256 });

function commonName(value: string): x509.Name {
  return new x509.Name([
    new x509.RelativeDistinguishedName([
      new x509.AttributeTypeAndValue({
        type: "2.5.4.3",
        value: new x509.AttributeValue({ printableString: value }),
      }),
    ]),
  ]);
}

function extension(id: string, value: object): x509.Extension {
  return new x509.Extension({
    extnID: id,
    critical: true,
    extnValue: new OctetString(AsnSerializer.serialize(value)),
  });
}

function arrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return new Uint8Array(bytes).buffer;
}

function signDer(key: KeyObject, data: ArrayBuffer): ArrayBuffer {
  return arrayBuffer(
    sign("sha256", new Uint8Array(data), { key, dsaEncoding: "der" }),
  );
}

function pem(der: Uint8Array): string {
  const lines =
    Buffer.from(der)
      .toString("base64")
      .match(/.{1,64}/g) ?? [];
  return `-----BEGIN CERTIFICATE-----\n${lines.join("\n")}\n-----END CERTIFICATE-----\n`;
}


/**
 * A test PKI around the recorded quote, so that the real verifier can be checked
 * on collateral that is validly signed but says something else: a QE Identity
 * whose policy the quote's QE does not meet, a PCK CRL that revokes the PCK
 * certificate. The quote keeps its real TD report and attestation-key signature;
 * its PCK chain is replaced by one issued under a test root that copies the real
 * PCK certificate's Intel extension (FMSPC, TCB), and its real QE report is signed
 * again with the test PCK key. Verify with `QuoteVerifier.newWithRootCa(rootDer)`.
 */
export function testPki(
  quote: Uint8Array,
  tcbBody: string,
  qeIdentityBody: string,
  pckNotAfter?: Date,
): TestPki {
  let serial = 0;
  const issue = (
    subject: string,
    issuer: Issuer,
    publicKey: KeyObject,
    options: CertificateOptions = {},
  ) => {
    serial += 1;
    const extensions = new x509.Extensions([
      extension(
        x509.id_ce_basicConstraints,
        new x509.BasicConstraints({ cA: options.ca ?? false }),
      ),
      ...(options.extensions ?? []),
    ]);
    if (options.ca) {
      extensions.push(
        extension(
          x509.id_ce_keyUsage,
          new x509.KeyUsage(
            x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign,
          ),
        ),
      );
    }
    const tbs = new x509.TBSCertificate({
      version: x509.Version.v3,
      serialNumber: arrayBuffer(new Uint8Array([serial])),
      signature: algorithm(),
      issuer: commonName(issuer.cn),
      validity: new x509.Validity({
        notBefore: options.notBefore ?? new Date("2020-01-01T00:00:00Z"),
        notAfter: options.notAfter ?? new Date("2040-01-01T00:00:00Z"),
      }),
      subject: commonName(subject),
      subjectPublicKeyInfo: AsnParser.parse(
        publicKey.export({ type: "spki", format: "der" }),
        x509.SubjectPublicKeyInfo,
      ),
      extensions,
    });
    const certificate = new x509.Certificate({
      tbsCertificate: tbs,
      signatureAlgorithm: algorithm(),
      signatureValue: signDer(issuer.key, AsnSerializer.serialize(tbs)),
    });
    return {
      der: new Uint8Array(AsnSerializer.serialize(certificate)),
      serial: new Uint8Array([serial]),
    };
  };
  const crl = (issuer: Issuer, thisUpdate: Date, revoked: Uint8Array[]) => {
    const tbs = new x509.TBSCertList({
      version: 1,
      signature: algorithm(),
      issuer: commonName(issuer.cn),
      thisUpdate: new x509.Time(thisUpdate),
      nextUpdate: new x509.Time(
        new Date(thisUpdate.getTime() + 365 * 86_400_000),
      ),
    });
    if (revoked.length > 0) {
      tbs.revokedCertificates = revoked.map(
        (entry) =>
          new x509.RevokedCertificate({
            userCertificate: arrayBuffer(entry),
            revocationDate: new x509.Time(thisUpdate),
          }),
      );
    }
    const list = new x509.CertificateList({
      tbsCertList: tbs,
      signatureAlgorithm: algorithm(),
      signature: signDer(issuer.key, AsnSerializer.serialize(tbs)),
    });
    return Array.from(new Uint8Array(AsnSerializer.serialize(list)));
  };

  const keys = () => generateKeyPairSync("ec", { namedCurve: "P-256" });
  const rootKeys = keys();
  const caKeys = keys();
  const pckKeys = keys();
  const tcbKeys = keys();
  const root: Issuer = { cn: "Intel SGX Root CA", key: rootKeys.privateKey };
  const ca: Issuer = {
    cn: "Intel SGX PCK Platform CA",
    key: caKeys.privateKey,
  };
  const rootCert = issue(root.cn, root, rootKeys.publicKey, { ca: true });
  const caCert = issue(ca.cn, root, caKeys.publicKey, { ca: true });
  const tcbCert = issue("Intel SGX TCB Signing", root, tcbKeys.publicKey);

  const text = Buffer.from(quote).toString("latin1");
  const realPckBase64 =
    /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/.exec(
      text,
    )?.[1] ?? "";
  const realPck = AsnParser.parse(
    Buffer.from(realPckBase64.replace(/\s/g, ""), "base64"),
    x509.Certificate,
  );
  const intel = realPck.tbsCertificate.extensions?.find(
    (entry) => entry.extnID === intelSgxExtension,
  );
  if (!intel)
    throw new Error("the recorded PCK certificate has no Intel SGX extension");
  const pckCert = issue("Intel SGX PCK Certificate", ca, pckKeys.publicKey, {
    extensions: [intel],
    notAfter: pckNotAfter,
  });

  const view = Buffer.from(quote);
  const auth = quoteBodyEnd + 4;
  const outer = auth + 128;
  const qeReport = outer + 6;
  const qeSignature = qeReport + 384;
  const qeAuthData = qeSignature + 64;
  const inner = qeAuthData + 2 + view.readUInt16LE(qeAuthData);
  const head = Buffer.from(view.subarray(0, inner));
  sign("sha256", head.subarray(qeReport, qeReport + 384), {
    key: pckKeys.privateKey,
    dsaEncoding: "ieee-p1363",
  }).copy(head, qeSignature);
  const chain = Buffer.from(
    pem(pckCert.der) + pem(caCert.der) + pem(rootCert.der),
    "latin1",
  );
  const certificationData = Buffer.alloc(6);
  certificationData.writeUInt16LE(5, 0);
  certificationData.writeUInt32LE(chain.length, 2);
  const forged = Buffer.concat([head, certificationData, chain]);
  forged.writeUInt32LE(forged.length - outer - 6, outer + 2);
  forged.writeUInt32LE(forged.length - auth, quoteBodyEnd);

  const tcbInfo = (JSON.parse(tcbBody) as { tcbInfo: object }).tcbInfo;
  const qeIdentity = (
    JSON.parse(qeIdentityBody) as { enclaveIdentity: QeIdentity }
  ).enclaveIdentity;
  const signJson = (document: object) =>
    Array.from(
      sign("sha256", Buffer.from(JSON.stringify(document)), {
        key: tcbKeys.privateKey,
        dsaEncoding: "ieee-p1363",
      }),
    );
  const signerChain = pem(tcbCert.der) + pem(rootCert.der);

  return {
    rootDer: rootCert.der,
    quote: new Uint8Array(forged),
    qeIdentity,
    collateral: (options = {}) => {
      const identity = options.qeIdentity ?? qeIdentity;
      const thisUpdate =
        options.crlThisUpdate ?? new Date("2026-11-01T00:00:00Z");
      const revoked: Uint8Array[] = [];
      if (options.revokePck) revoked.push(pckCert.serial);
      return {
        pck_crl_issuer_chain: pem(caCert.der) + pem(rootCert.der),
        root_ca_crl: crl(root, thisUpdate, []),
        pck_crl: crl(ca, thisUpdate, revoked),
        tcb_info_issuer_chain: signerChain,
        tcb_info: JSON.stringify(tcbInfo),
        tcb_info_signature: signJson(tcbInfo),
        qe_identity_issuer_chain: signerChain,
        qe_identity: JSON.stringify(identity),
        qe_identity_signature: signJson(identity),
      };
    },
  };
}

