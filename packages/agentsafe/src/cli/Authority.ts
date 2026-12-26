/**
 * `agentsafe authority`: the bound path of the Decionis execution-authority
 * API, answered on your own signed policy, for an application whose SDK asks
 * for a grant before it acts (Java, .NET, Node). Nothing is sent to Decionis.
 *
 *   --policy-bundle   the signed bundle (`policy sign`)
 *   --trust-jwks      the JWKS its key is trusted through
 *   --tenant          the organisation the bundle was signed for (DECIONIS_TENANT_ID)
 *   --mode            SHADOW or ENFORCEMENT (AGENTSAFE_MODE); SHADOW when unset
 *   --listen          host:port (AGENTSAFE_LISTEN); 127.0.0.1:8080 when unset
 *   --api-key-file    the key callers present (AGENTSAFE_AUTHORITY_API_KEY_FILE)
 *   --evidence-dir    where the evidence chain is kept (AGENTSAFE_EVIDENCE_DIR)
 *
 * Exit 0 on SIGTERM or SIGINT, 1 when it could not start, 2 when a setting
 * is missing or wrong.
 */
import { appendFileSync, closeSync, fstatSync, mkdirSync, openSync, readSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import type { DecisionEvaluationMode, JsonValue } from "@decionis/agent-safe-pipeline";
import { HashChain, type ChainHead } from "../audit/HashChain.js";
import { AuthorityHttpServer } from "../http/AuthorityHttpServer.js";
import { AuthorityService } from "../authority/AuthorityService.js";
import { OwnPolicyRefused, startOwnPolicy } from "../edge/OwnPolicy.js";
import type { EdgeEngine, KernelJwks } from "@decionis/agent-safe-pipeline";
import { LOCAL_TENANT_ID, parseListen, GatewayConfigError } from "../gateway/GatewayConfig.js";
import { SecurityEvents } from "../incident/SecurityEvents.js";
import { FileSecretStore } from "../secrets/FileSecretStore.js";
import { SecretError } from "../secrets/SecretStore.js";
import { ArgumentError, optionValue, parseArguments } from "./Arguments.js";
import type { CliProcess } from "./CliProcess.js";

/** The chain the authority's lines are linked on. */
export const AUTHORITY_STREAM = "agent-safe.authority-events/1";

const API_KEY = "AGENTSAFE_AUTHORITY_API_KEY";

const SPEC = {
  valued: [
    "policy-bundle",
    "trust-jwks",
    "tenant",
    "mode",
    "listen",
    "api-key-file",
    "evidence-dir",
  ],
  flags: [],
} as const;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface AuthorityDependencies {
  /** Builds the kernel; `@decionis/policy-kernel` unless a test hands in its own. */
  readonly loadKernel?: (trustAnchors: KernelJwks) => EdgeEngine;
  /** Whether a key file must be this user's alone; on unless a test turns it off. */
  readonly enforceKeyPermissions?: boolean;
  /** Told where the process listens, once it does. */
  readonly listening?: (url: string) => void;
}

/** A setting that stops the start: which one, and why, never its value. */
class Refusal extends Error {
  public constructor(
    public readonly code: string,
    public readonly setting: string,
    public readonly detail: string | null = null,
  ) {
    super(code);
  }
}

export async function runAuthority(
  io: CliProcess,
  argv: readonly string[],
  dependencies: AuthorityDependencies = {},
): Promise<void> {
  const refuse = (refusal: Refusal, exitCode: number): void => {
    io.stderr(
      `${JSON.stringify({
        event: "REFUSED_TO_START",
        reason: refusal.code,
        setting: refusal.setting,
        ...(refusal.detail === null ? {} : { detail: refusal.detail }),
      })}\n`,
    );
    io.exit(exitCode);
  };

  let settings: Settings;
  try {
    settings = readSettings(io, argv);
  } catch (error) {
    if (error instanceof Refusal) return refuse(error, 2);
    if (error instanceof ArgumentError)
      return refuse(new Refusal("ARGUMENT_INVALID", error.message), 2);
    throw error;
  }

  // The key callers present, from a file only this process can read.
  const events = new SecurityEvents((line) => io.stderr(`${line}\n`));
  let keys: FileSecretStore;
  try {
    keys = FileSecretStore.open({
      files: { [API_KEY]: settings.apiKeyFile },
      events,
      ...(dependencies.enforceKeyPermissions === false ? { enforcePermissions: false } : {}),
    });
  } catch (error) {
    if (error instanceof SecretError) return refuse(new Refusal(error.code, "--api-key-file"), 2);
    throw error;
  }

  // The evidence chain, going on from the last line the directory kept.
  const evidenceFile =
    settings.evidenceDir === null ? null : join(settings.evidenceDir, "evidence.jsonl");
  if (settings.evidenceDir !== null) mkdirSync(settings.evidenceDir, { recursive: true });
  let head: ChainHead | null = null;
  try {
    head = evidenceFile === null ? null : lastHead(evidenceFile);
  } catch (error) {
    keys.close();
    if (error instanceof Refusal) return refuse(error, 1);
    throw error;
  }
  const chain = new HashChain(AUTHORITY_STREAM, head, null);
  const write = (line: string): void => {
    if (evidenceFile !== null) appendFileSync(evidenceFile, `${line}\n`, { mode: 0o600 });
    else io.stdout(`${line}\n`);
  };
  const link = (fields: Readonly<Record<string, JsonValue>>): void => {
    chain.link({ at: new Date().toISOString(), ...fields }, write);
  };

  let service: AuthorityService | null = null;
  let own;
  try {
    own = await startOwnPolicy({
      bundleFile: settings.policyBundle,
      jwksFile: settings.trustJwks,
      mode: settings.mode,
      orgId: settings.tenant,
      record: (record) => {
        link(JSON.parse(JSON.stringify(record)) as Record<string, JsonValue>);
        service?.observe(record);
      },
      ...(dependencies.loadKernel === undefined ? {} : { loadKernel: dependencies.loadKernel }),
    });
  } catch (error) {
    keys.close();
    if (error instanceof OwnPolicyRefused) {
      return refuse(new Refusal(error.reason, error.setting, error.detail), 1);
    }
    throw error;
  }
  service = new AuthorityService({ own, mode: settings.mode, orgId: settings.tenant, link });
  let stopping = false;
  const server = new AuthorityHttpServer(service, {
    keyDigest: () => keys.get(API_KEY).digestBytes(),
    ready: () => !stopping,
  });
  let address;
  try {
    address = await server.listen(settings.listen.port, settings.listen.host);
  } catch (error) {
    own.stop();
    keys.close();
    const code = (error as { code?: string }).code ?? "LISTEN_FAILED";
    return refuse(new Refusal(code, "--listen"), 1);
  }
  const host = address.address.includes(":") ? `[${address.address}]` : address.address;
  const url = `http://${host}:${address.port}`;
  link({
    event: "AUTHORITY_STARTED",
    mode: settings.mode,
    org_id: settings.tenant,
    kids: [...own.kids],
  });
  io.stderr(
    `${JSON.stringify({ event: "AUTHORITY_LISTENING", url, mode: settings.mode, org_id: settings.tenant })}\n`,
  );
  dependencies.listening?.(url);

  const stop = (signal: string): void => {
    if (stopping) return;
    stopping = true;
    link({ event: "AUTHORITY_STOPPED", signal });
    void server.close().then(() => {
      own.stop();
      keys.close();
      io.exit(0);
    });
  };
  io.onSignal("SIGTERM", () => stop("SIGTERM"));
  io.onSignal("SIGINT", () => stop("SIGINT"));
}

interface Settings {
  readonly policyBundle: string;
  readonly trustJwks: string;
  readonly tenant: string;
  readonly mode: DecisionEvaluationMode;
  readonly listen: { readonly host: string; readonly port: number };
  readonly apiKeyFile: string;
  readonly evidenceDir: string | null;
}

function readSettings(io: CliProcess, argv: readonly string[]): Settings {
  const parsed = parseArguments(argv, SPEC);
  const env = io.env;
  const named = (flag: string, variable: string | null): string | undefined => {
    const value = optionValue(parsed, flag) ?? (variable === null ? undefined : env[variable]);
    const trimmed = value?.trim();
    return trimmed === undefined || trimmed === "" ? undefined : trimmed;
  };
  const policyBundle = named("policy-bundle", null);
  const trustJwks = named("trust-jwks", null);
  if (policyBundle === undefined || trustJwks === undefined) {
    throw new Refusal(
      "AUTHORITY_POLICY_REQUIRED",
      policyBundle === undefined ? "--policy-bundle" : "--trust-jwks",
      "the authority decides on your own policy: its signed bundle and the JWKS that trusts its key",
    );
  }
  const tenant = named("tenant", "DECIONIS_TENANT_ID") ?? LOCAL_TENANT_ID;
  if (!UUID.test(tenant)) {
    throw new Refusal(
      "AUTHORITY_TENANT_INVALID",
      "--tenant or DECIONIS_TENANT_ID",
      "the organization your policy was signed for (policy sign --org), a UUID",
    );
  }
  const modeText = (named("mode", "AGENTSAFE_MODE") ?? "SHADOW").toUpperCase();
  if (modeText !== "SHADOW" && modeText !== "ENFORCEMENT") {
    throw new Refusal(
      "AUTHORITY_MODE_INVALID",
      "--mode or AGENTSAFE_MODE",
      "SHADOW or ENFORCEMENT",
    );
  }
  const listenText = named("listen", "AGENTSAFE_LISTEN");
  let listen = { host: "127.0.0.1", port: 8080 };
  if (listenText !== undefined) {
    try {
      listen = parseListen(listenText, "--listen or AGENTSAFE_LISTEN");
    } catch (error) {
      if (error instanceof GatewayConfigError) {
        throw new Refusal("AUTHORITY_LISTEN_INVALID", "--listen or AGENTSAFE_LISTEN", "host:port");
      }
      throw error;
    }
  }
  const apiKeyFile = named("api-key-file", "AGENTSAFE_AUTHORITY_API_KEY_FILE");
  if (apiKeyFile === undefined) {
    throw new Refusal(
      "AUTHORITY_API_KEY_REQUIRED",
      "--api-key-file or AGENTSAFE_AUTHORITY_API_KEY_FILE",
      "a file holding the key your application presents as a bearer, readable by this user alone",
    );
  }
  const evidenceDir = named("evidence-dir", "AGENTSAFE_EVIDENCE_DIR") ?? null;
  if (evidenceDir !== null && !isAbsolute(evidenceDir)) {
    throw new Refusal(
      "AUTHORITY_EVIDENCE_DIR_INVALID",
      "--evidence-dir or AGENTSAFE_EVIDENCE_DIR",
      "an absolute path",
    );
  }
  return {
    policyBundle: resolve(io.cwd, policyBundle),
    trustJwks: resolve(io.cwd, trustJwks),
    tenant: tenant.toLowerCase(),
    mode: modeText,
    listen,
    apiKeyFile: resolve(io.cwd, apiKeyFile),
    evidenceDir,
  };
}

/** How much of the end of the evidence file is read for the head it last recorded. */
const TAIL_BYTES = 64 * 1024;

/**
 * The head of the authority chain the file last recorded, or null to start
 * from genesis. A last line that cannot be read is a refusal: going on from
 * an earlier one would fork the chain.
 */
export function lastHead(file: string): ChainHead | null {
  let text: string;
  try {
    const descriptor = openSync(file, "r");
    try {
      const size = fstatSync(descriptor).size;
      const length = Math.min(size, TAIL_BYTES);
      const buffer = Buffer.alloc(length);
      readSync(descriptor, buffer, 0, length, size - length);
      text = buffer.toString("utf8");
    } finally {
      closeSync(descriptor);
    }
  } catch {
    return null;
  }
  const last = text.trimEnd().split("\n").at(-1) ?? "";
  if (last === "") return null;
  let fields: Record<string, unknown> | null = null;
  try {
    fields = JSON.parse(last) as Record<string, unknown> | null;
  } catch {
    fields = null;
  }
  const seq = fields?.["seq"];
  const hash = fields?.["hash"];
  if (
    fields?.["stream"] !== AUTHORITY_STREAM ||
    typeof seq !== "number" ||
    !Number.isInteger(seq) ||
    seq < 1 ||
    typeof hash !== "string" ||
    !/^sha256:[0-9a-f]{64}$/.test(hash)
  ) {
    throw new Refusal(
      "AUTHORITY_EVIDENCE_CHAIN_INVALID",
      "--evidence-dir or AGENTSAFE_EVIDENCE_DIR",
      "the last line of evidence.jsonl is not this chain's; move the file aside to start a new chain",
    );
  }
  return { seq, hash };
}
