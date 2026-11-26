/**
 * The mr_config_id binding against a quote recorded from a live dstack 0.6.5
 * CVM on the Base on-chain KMS (`fixtures/onchain-kms-cvm.json`). That CVM
 * writes the version 3 layout, which hashes a document instead of the compose
 * hash alone. The version 1 layout is covered through verifyAttestation in
 * verifier.test.ts.
 */
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { mrConfigBindsCompose, type EventLogEntry } from "../src/verifier.js";
import recorded from "./fixtures/onchain-kms-cvm.json";

const QUOTE_HEADER_LEN = 48;
const MR_CONFIG = [184, 232];

const quote = Buffer.from(recorded.quoteHex, "hex");
const mrConfig = new Uint8Array(
  quote.subarray(QUOTE_HEADER_LEN + MR_CONFIG[0], QUOTE_HEADER_LEN + MR_CONFIG[1]),
);
const appCompose = recorded.appCompose;
const composeHash = createHash("sha256").update(appCompose).digest("hex");
const events = recorded.eventLog as EventLogEntry[];

function withPayload(name: string, payload: string): EventLogEntry[] {
  return events.map((e) => (e.event === name ? { ...e, event_payload: payload } : e));
}

function withCompose(change: (compose: Record<string, unknown>) => void): string {
  const compose = JSON.parse(appCompose) as Record<string, unknown>;
  change(compose);
  return JSON.stringify(compose);
}

describe("mrConfigBindsCompose on the recorded on-chain KMS quote", () => {
  it("is a version 3 mr_config_id, and binds the recorded compose", () => {
    expect(mrConfig[0]).toBe(3);
    expect(Buffer.from(mrConfig.subarray(1, 33)).toString("hex")).not.toBe(composeHash);
    expect(mrConfigBindsCompose(mrConfig, appCompose, composeHash, events)).toBe(true);
  });

  it("refuses another compose hash, app id, instance id, key provider or init script", () => {
    const otherHash = "ab".repeat(32);
    expect(mrConfigBindsCompose(mrConfig, appCompose, otherHash, events)).toBe(false);
    expect(mrConfigBindsCompose(mrConfig, appCompose, composeHash, withPayload("app-id", "11".repeat(20)))).toBe(false);
    expect(mrConfigBindsCompose(mrConfig, appCompose, composeHash, withPayload("instance-id", "22".repeat(20)))).toBe(false);
    const changes: ((compose: Record<string, unknown>) => void)[] = [
      (compose) => (compose.key_provider = "local"),
      (compose) => (compose.key_provider_id = "33".repeat(91)),
      (compose) => (compose.init_script = ["echo extra"]),
      (compose) => (compose.manifest_version = 2),
    ];
    for (const change of changes) {
      expect(mrConfigBindsCompose(mrConfig, withCompose(change), composeHash, events)).toBe(false);
    }
  });

  it("refuses a compose that is not JSON, and a changed register", () => {
    expect(mrConfigBindsCompose(mrConfig, "not json", composeHash, events)).toBe(false);
    const padded = Uint8Array.from(mrConfig);
    padded[47] = 1;
    expect(mrConfigBindsCompose(padded, appCompose, composeHash, events)).toBe(false);
    const versionOne = Uint8Array.from(mrConfig);
    versionOne[0] = 1;
    expect(mrConfigBindsCompose(versionOne, appCompose, composeHash, events)).toBe(false);
  });

  it("still accepts the version 1 layout", () => {
    const versionOne = new Uint8Array(48);
    versionOne[0] = 1;
    versionOne.set(Buffer.from(composeHash, "hex"), 1);
    expect(mrConfigBindsCompose(versionOne, appCompose, composeHash, [])).toBe(true);
  });
});
