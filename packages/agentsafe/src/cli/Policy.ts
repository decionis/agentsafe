import { isAbsolute, resolve } from "node:path";
import {
  MAX_POLICY_DAYS,
  newPolicyKeyPem,
  PolicyFileInvalid,
  policyJwks,
  policySigningKey,
  readPolicyFile,
  signPolicy,
} from "../edge/PolicyBundle.js";
import {
  DEFAULT_POLICY_PRESET,
  isPolicyPreset,
  POLICY_PRESET_SUMMARIES,
  POLICY_PRESETS,
  presetPolicy,
  type PolicyPreset,
} from "../edge/PolicyPresets.js";
import { LOCAL_TENANT_ID } from "../gateway/GatewayConfig.js";
import { ArgumentError, optionValue, parseArguments } from "./Arguments.js";
import type { CliProcess } from "./CliProcess.js";

/** The files `policy init` and `policy sign` read and write when none is named. */
export const POLICY_FILE = "policy.yaml";
export const POLICY_KEY_FILE = "policy.key";
export const POLICY_BUNDLE_FILE = "policy.jws";
export const POLICY_JWKS_FILE = "policy.jwks.json";

/** How long a signed bundle is valid when `--days` says nothing. */
export const DEFAULT_POLICY_DAYS = 90;

const INIT_ARGUMENTS = { valued: ["out", "preset"], flags: ["force"] } as const;
const SIGN_ARGUMENTS = { valued: ["key", "out", "jwks", "days", "org"], flags: ["json"] } as const;
const UUID = /^[\da-f]{8}-[\da-f]{4}-[1-8][\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/i;

/** One refusal line on stderr, naming the setting and the reason; never a key. */
function refuse(io: CliProcess, event: string, detail: Record<string, unknown>, code = 2): void {
  io.stderr(`${JSON.stringify({ event, ...detail })}\n`);
  io.exit(code);
}

/**
 * `agentsafe policy init` writes a starter policy; `agentsafe policy sign`
 * signs one for the policy kernel with a key of yours, and writes the JWKS a
 * gateway trusts it through. Nothing here talks to Decionis.
 */
export function runPolicy(io: CliProcess, argv: readonly string[]): void {
  const [sub, ...rest] = argv;
  if (sub === "init") {
    policyInit(io, rest);
    return;
  }
  if (sub === "sign") {
    policySign(io, rest);
    return;
  }
  refuse(io, "POLICY_COMMAND_UNKNOWN", { detail: "agentsafe policy init | policy sign <file>" });
}

/** How to run on a signed policy, in shadow: each command starts as printed, once its blanks are filled. */
function runOn(bundle: string, jwks: string): readonly string[] {
  return [
    "In front of an MCP server, list its tools, sort them, then run it in shadow:",
    "  agentsafe mcp --discover -- <your MCP server> > server.mcp.json",
    `  agentsafe mcp --mode shadow --profile server.mcp.json --policy-bundle ${bundle} --trust-jwks ${jwks} -- <your MCP server>`,
    "In front of an HTTP service, in shadow:",
    `  agentsafe proxy --upstream <url> --policy-bundle ${bundle} --trust-jwks ${jwks}`,
    "In shadow nothing is refused; --mode enforcement enforces the policy.",
  ];
}

function policyInit(io: CliProcess, argv: readonly string[]): void {
  let out: string;
  let force: boolean;
  let preset: PolicyPreset | null;
  try {
    const parsed = parseArguments(argv, INIT_ARGUMENTS);
    out = resolve(io.cwd, optionValue(parsed, "out") ?? POLICY_FILE);
    force = parsed.options.get("force") === true;
    const named = optionValue(parsed, "preset");
    if (named !== undefined && !isPolicyPreset(named)) {
      refuse(io, "POLICY_PRESET_UNKNOWN", { preset: named, presets: POLICY_PRESETS });
      return;
    }
    preset = named ?? null;
  } catch (error) {
    const failed = error as ArgumentError;
    refuse(io, "POLICY_ARGUMENTS_INVALID", { code: failed.code, option: failed.option });
    return;
  }
  if (io.files.exists(out) && !force) {
    refuse(io, "POLICY_FILE_EXISTS", { file: out, detail: "pass --force to replace it" }, 1);
    return;
  }
  io.files.write(out, presetPolicy(preset ?? DEFAULT_POLICY_PRESET));
  const wrote =
    preset === null
      ? `Wrote ${out}: the demo's thresholds as rules you can change.`
      : `Wrote ${out}: the ${preset} preset, ${POLICY_PRESET_SUMMARIES[preset]}. Change it to fit.`;
  io.stdout(
    [
      wrote,
      ...(preset === null
        ? [
            `Other presets: ${POLICY_PRESETS.filter((name) => name !== DEFAULT_POLICY_PRESET).join(", ")} (--preset <name>).`,
          ]
        : []),
      "",
      "Sign it:",
      `  agentsafe policy sign ${optionPath(io, out)}`,
      "",
      ...runOn(POLICY_BUNDLE_FILE, POLICY_JWKS_FILE),
      "",
    ].join("\n"),
  );
  io.exit(0);
}

function policySign(io: CliProcess, argv: readonly string[]): void {
  let source: string;
  let keyPath: string;
  let out: string;
  let jwksPath: string;
  let days = DEFAULT_POLICY_DAYS;
  let orgId = LOCAL_TENANT_ID;
  let json: boolean;
  try {
    const parsed = parseArguments(argv, SIGN_ARGUMENTS);
    if (parsed.positionals.length > 1) throw new ArgumentError("VALUE_INVALID", "file");
    source = resolve(io.cwd, parsed.positionals[0] ?? POLICY_FILE);
    keyPath = resolve(io.cwd, optionValue(parsed, "key") ?? POLICY_KEY_FILE);
    out = resolve(io.cwd, optionValue(parsed, "out") ?? POLICY_BUNDLE_FILE);
    jwksPath = resolve(io.cwd, optionValue(parsed, "jwks") ?? POLICY_JWKS_FILE);
    const daysText = optionValue(parsed, "days");
    if (daysText !== undefined) {
      if (
        !/^\d{1,3}$/.test(daysText) ||
        Number(daysText) < 1 ||
        Number(daysText) > MAX_POLICY_DAYS
      ) {
        throw new ArgumentError("VALUE_INVALID", "days");
      }
      days = Number(daysText);
    }
    const org = optionValue(parsed, "org");
    if (org !== undefined) {
      if (!UUID.test(org)) throw new ArgumentError("VALUE_INVALID", "org");
      orgId = org.toLowerCase();
    }
    json = parsed.options.get("json") === true;
  } catch (error) {
    const failed = error as ArgumentError;
    refuse(io, "POLICY_ARGUMENTS_INVALID", { code: failed.code, option: failed.option });
    return;
  }
  const text = io.files.read(source);
  if (text === null) {
    refuse(io, "POLICY_FILE_UNREADABLE", { file: source }, 1);
    return;
  }
  let policy: ReturnType<typeof readPolicyFile>;
  try {
    policy = readPolicyFile(text);
  } catch (error) {
    if (!(error instanceof PolicyFileInvalid)) throw error;
    refuse(io, "POLICY_INVALID", { file: source, reason: error.reason }, 1);
    return;
  }
  // A key is made once, readable by its owner only, and never printed.
  let pem = io.files.read(keyPath);
  const created = pem === null;
  if (pem === null) {
    pem = newPolicyKeyPem();
    io.files.write(keyPath, pem, 0o600);
  }
  let key: ReturnType<typeof policySigningKey>;
  try {
    key = policySigningKey(pem);
  } catch (error) {
    if (!(error instanceof PolicyFileInvalid)) throw error;
    refuse(io, "POLICY_KEY_INVALID", { file: keyPath, reason: error.reason }, 1);
    return;
  }
  const signed = signPolicy({
    policy,
    key,
    orgId,
    issuedAt: Date.now() / 1_000,
    days,
  });
  io.files.write(out, `${signed.token}\n`);
  io.files.write(jwksPath, `${JSON.stringify(policyJwks(key), null, 2)}\n`);
  const summary = {
    event: "POLICY_SIGNED",
    bundle: out,
    jwks: jwksPath,
    key: keyPath,
    key_created: created,
    kid: signed.kid,
    bundle_id: signed.bundleId,
    policy_version: signed.version,
    org_id: orgId,
    rules: policy.rules.length,
    expires_at: signed.expiresAt,
    bundle_digest: signed.digest,
  };
  if (json) {
    io.stdout(`${JSON.stringify(summary)}\n`);
  } else {
    io.stdout(
      [
        `Signed ${String(policy.rules.length)} rule${policy.rules.length === 1 ? "" : "s"} from ${source}`,
        `  bundle   ${out} (version ${signed.version}, valid until ${signed.expiresAt})`,
        `  trust    ${jwksPath} (kid ${signed.kid})`,
        `  key      ${keyPath}${created ? " (new; keep it private, readable by you only)" : ""}`,
        "",
        ...runOn(optionPath(io, out), optionPath(io, jwksPath)),
        "",
      ].join("\n"),
    );
  }
  io.exit(0);
}

/** A path as the next command line should name it: relative to here when it is under here. */
function optionPath(io: CliProcess, path: string): string {
  const prefix = io.cwd.endsWith("/") ? io.cwd : `${io.cwd}/`;
  return path.startsWith(prefix) && !isAbsolute(path.slice(prefix.length))
    ? path.slice(prefix.length)
    : path;
}
