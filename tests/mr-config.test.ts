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

  // No recorded quote covers these two shapes, so the register is built here
  // from the document dstack would write (dstack-types `MrConfigV3`).
  function registerFor(change: (document: Record<string, unknown>) => void): Uint8Array {
    const payload = (name: string) => events.find((e) => e.event === name)!.event_payload;
    const compose = JSON.parse(appCompose) as Record<string, string>;
    const document: Record<string, unknown> = {
      app_id: payload("app-id"),
      compose_hash: composeHash,
      init_script_hashes: [],
      instance_id: payload("instance-id"),
      key_provider: compose.key_provider,
      key_provider_id: compose.key_provider_id,
      version: 3,
    };
    change(document);
    const digest = createHash("sha256")
      .update("dstack-mr-config-v3:\0" + JSON.stringify(document))
      .digest();
    return new Uint8Array(Buffer.concat([Buffer.of(3), digest, Buffer.alloc(15)]));
  }

  it("builds the register of the recorded quote from the recorded document", () => {
    expect(registerFor(() => {})).toEqual(mrConfig);
  });

  it("derives an absent key provider from the older flags, as dstack does", () => {
    const cases: [Record<string, unknown>, string][] = [
      [{ kms_enabled: true, local_key_provider_enabled: true }, "kms"],
      [{ kms_enabled: false, local_key_provider_enabled: true }, "local"],
      [{}, "none"],
    ];
    for (const [flags, kind] of cases) {
      const compose = withCompose((c) => {
        delete c.key_provider;
        delete c.kms_enabled;
        delete c.local_key_provider_enabled;
        Object.assign(c, flags);
      });
      for (const other of ["kms", "local", "none"]) {
        const register = registerFor((d) => (d.key_provider = other));
        expect(mrConfigBindsCompose(register, compose, composeHash, events)).toBe(other === kind);
      }
    }
    // A key provider that is set wins over the flags.
    const explicit = withCompose((c) => {
      c.key_provider = "local";
      c.kms_enabled = true;
    });
    const local = registerFor((d) => (d.key_provider = "local"));
    expect(mrConfigBindsCompose(local, explicit, composeHash, events)).toBe(true);
  });

  it("reads a lone init script as a list of one, as dstack does", () => {
    const hashOf = (s: string) => createHash("sha256").update(s).digest("hex");
    const one = registerFor((d) => (d.init_script_hashes = [hashOf("echo hi")]));
    for (const init of ["echo hi", ["echo hi"]]) {
      const compose = withCompose((c) => (c.init_script = init));
      expect(mrConfigBindsCompose(one, compose, composeHash, events)).toBe(true);
    }
    const other = withCompose((c) => (c.init_script = "echo other"));
    expect(mrConfigBindsCompose(one, other, composeHash, events)).toBe(false);
    const none = withCompose((c) => (c.init_script = null));
    expect(mrConfigBindsCompose(registerFor(() => {}), none, composeHash, events)).toBe(true);
  });

  it("matches the register dstack-types computes for a lone init script and no key_provider", () => {
    // Computed by dstack-types at 883ffd1 for the recorded compose without
    // `key_provider` and with `init_script: "echo hi"`: parsed as `AppCompose`,
    // then `MrConfigV3::new(.., compose.key_provider(), ..)
    // .with_init_script_hashes(..).to_tdx_mr_config_id()`.
    const fromDstack =
      "03239c7de6d6abdc71b32b17c71681e547e94b30eddfc7dba502f0f0767daf9ed1" + "00".repeat(15);
    const compose = withCompose((c) => {
      delete c.key_provider;
      c.init_script = "echo hi";
    });
    const hash = createHash("sha256").update(compose).digest("hex");
    expect(hash).toBe("302730b0f41a65909aa581b707aa5a836df4c287bb70e382740547064206fc36");
    const register = new Uint8Array(Buffer.from(fromDstack, "hex"));
    expect(mrConfigBindsCompose(register, compose, hash, events)).toBe(true);
    expect(mrConfigBindsCompose(register, appCompose, composeHash, events)).toBe(false);
  });

  it("still accepts the version 1 layout", () => {
    const versionOne = new Uint8Array(48);
    versionOne[0] = 1;
    versionOne.set(Buffer.from(composeHash, "hex"), 1);
    expect(mrConfigBindsCompose(versionOne, appCompose, composeHash, [])).toBe(true);
  });
});
