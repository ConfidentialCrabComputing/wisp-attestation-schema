import { AsnConvert } from "@peculiar/asn1-schema";
import { AlgorithmIdentifier, CertificateList, Name, TBSCertList, Time } from "@peculiar/asn1-x509";
import type { Collateral } from "@phala/dcap-qvl";

const ecdsaWithSha256 = "1.2.840.10045.4.3.2";

export function crl(thisUpdate: string): number[] {
  const algorithm = new AlgorithmIdentifier({ algorithm: ecdsaWithSha256 });
  const list = new CertificateList({
    tbsCertList: new TBSCertList({ signature: algorithm, issuer: new Name(), thisUpdate: new Time(new Date(thisUpdate)) }),
    signatureAlgorithm: algorithm,
    signature: new ArrayBuffer(1),
  });
  return Array.from(new Uint8Array(AsnConvert.serialize(list)));
}

export interface IssueDates {
  tcbInfo?: string;
  qeIdentity?: string;
  pckCrl?: string;
  rootCaCrl?: string;
}

const older = "2026-06-01T00:00:00Z";

export function collateral(dates: IssueDates = {}): Collateral {
  return {
    pck_crl_issuer_chain: "pck-crl-chain",
    root_ca_crl: crl(dates.rootCaCrl ?? older),
    pck_crl: crl(dates.pckCrl ?? older),
    tcb_info_issuer_chain: "tcb-chain",
    tcb_info: JSON.stringify({ issueDate: dates.tcbInfo ?? older, nextUpdate: "2026-07-01T00:00:00Z" }),
    tcb_info_signature: [1],
    qe_identity_issuer_chain: "qe-chain",
    qe_identity: JSON.stringify({ issueDate: dates.qeIdentity ?? older, nextUpdate: "2026-07-01T00:00:00Z" }),
    qe_identity_signature: [1],
  };
}

export const quoteParser = {
  Quote: { parse: () => ({ rawCertChain: () => new Uint8Array(0) }) },
  intel: { getFmspc: () => new Uint8Array(6) },
  utils: { extractCerts: () => [new Uint8Array(1), new Uint8Array(1)] },
};
