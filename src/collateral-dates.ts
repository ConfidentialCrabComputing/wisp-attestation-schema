import { AsnConvert } from "@peculiar/asn1-schema";
import { CertificateList } from "@peculiar/asn1-x509";
import type { Collateral } from "@phala/dcap-qvl";

/**
 * The newest of the TCB Info and QE Identity `issueDate` and the PCK CRL and
 * root CA CRL `thisUpdate`, in milliseconds. Throws when one cannot be read, a
 * refusal: the caller must never fall back to the device clock for malformed
 * collateral.
 */
export function newestIssueDate(collateral: Collateral): number {
  return Math.max(
    documentIssueDate(collateral.tcb_info, "TCB Info"),
    documentIssueDate(collateral.qe_identity, "QE Identity"),
    crlThisUpdate(collateral.pck_crl, "PCK CRL"),
    crlThisUpdate(collateral.root_ca_crl, "root CA CRL"),
  );
}

function documentIssueDate(json: string, name: string): number {
  const issueDate: unknown = (
    JSON.parse(json) as { issueDate?: unknown } | null
  )?.issueDate;
  if (typeof issueDate !== "string" || !Number.isFinite(Date.parse(issueDate))) {
    throw new Error(`${name} has no readable issueDate`);
  }
  return Date.parse(issueDate);
}

function crlBytes(crl: number[] | string, name: string): Uint8Array {
  if (typeof crl === "string") return hexBytes(crl, name);
  return Uint8Array.from(crl);
}

function crlThisUpdate(crl: number[] | string, name: string): number {
  const der = crlBytes(crl, name);
  const time = AsnConvert.parse(der, CertificateList)
    .tbsCertList.thisUpdate.getTime()
    .getTime();
  if (!Number.isFinite(time))
    throw new Error(`${name} has no readable thisUpdate`);
  return time;
}

function hexBytes(hex: string, name: string): Uint8Array {
  if (!/^(?:[0-9a-fA-F]{2})*$/.test(hex)) throw new Error(`${name} is not hex`);
  return Uint8Array.from(hex.match(/../g) ?? [], (byte) => parseInt(byte, 16));
}

