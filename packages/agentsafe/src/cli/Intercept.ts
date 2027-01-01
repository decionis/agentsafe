import { join } from "node:path";
import { Gateway, type GatewayDependencies } from "../gateway/Gateway.js";
import {
  GatewayConfigError,
  GatewayConfigLoader,
  type GatewayConfig,
  type GatewayConfigInput,
  type InterceptHost,
} from "../gateway/GatewayConfig.js";
import { GatewayHttpServer } from "../http/GatewayHttpServer.js";
import {
  GOVERN_DEFAULTS,
  InterceptGovernor,
  type UnlistedPolicy,
} from "../http/InterceptGovernor.js";
import {
  INTERCEPT_DEFAULTS,
  Interceptor,
  type InterceptEvent,
  type InterceptorDependencies,
  type InterceptorOptions,
} from "../http/InterceptServer.js";
import type { InterceptProtocol } from "../intercept/Destination.js";
import { LeafIssuer, LeafIssuerError } from "../intercept/LeafIssuer.js";
import { parseAuthority } from "../intercept/RequestHead.js";
import { packageVersion } from "../Version.js";
import {
  ArgumentError,
  optionPort,
  optionValue,
  parseArguments,
  type ParsedArguments,
} from "./Arguments.js";
import type { CliProcess } from "./CliProcess.js";
import { ConfigFileError, loadConfigFile } from "./ConfigFile.js";
import { readCredentials } from "./Credentials.js";
import { demoEnforcementRefusal, refusalLine, speaksJson } from "./Proxy.js";

export const INTERCEPT_ARGUMENTS = {
  valued: [
    "http-port",
    "https-port",
    "bind",
    "govern",
    "unlisted",
    "ca-cert",
    "ca-key",
    "mode",
    "failure-policy",
    "authority",
    "config",
  ],
  flags: ["json", "verbose"],
} as const;

/** The variables the sidecar is configured with; the flags win over them. */
export const INTERCEPT_ENVIRONMENT = {
  httpPort: "AGENTSAFE_INTERCEPT_HTTP_PORT",
  httpsPort: "AGENTSAFE_INTERCEPT_HTTPS_PORT",
  bind: "AGENTSAFE_INTERCEPT_BIND",
  /** The destinations to govern, comma-separated host names; empty observes everything. */
  govern: "AGENTSAFE_INTERCEPT_GOVERN",
  /** `passthrough` or `refuse` for a destination not governed. */
  unlisted: "AGENTSAFE_INTERCEPT_UNLISTED",
  /** The operator authority's certificate, PEM, that governed TLS is terminated under. */
  caCertificateFile: "AGENTSAFE_INTERCEPT_CA_CERT_FILE",
  /** The operator authority's private key, PEM. */
  caKeyFile: "AGENTSAFE_INTERCEPT_CA_KEY_FILE",
} as const;

export class InterceptConfigError extends Error {
  public constructor(
    public readonly code: "CONFIG_INVALID" | "CONFIG_MISSING",
    public readonly setting: string,
    detail?: string,
  ) {
    super(detail === undefined ? `${code}: ${setting}` : `${code}: ${setting} (${detail})`);
    this.name = "InterceptConfigError";
  }
}

/** What an operator asked the interceptor to govern, before any file is read. */
export interface GovernSettings {
  readonly hosts: ReadonlySet<string>;
  readonly unlisted: UnlistedPolicy;
  /** Where the operator authority's certificate and key are; null when governed TLS is not to be terminated. */
  readonly authority: { readonly certificateFile: string; readonly keyFile: string } | null;
}

export interface InterceptSettings {
  readonly listeners: InterceptorOptions;
  /** Null when nothing is governed and nothing is refused: the observe phase alone. */
  readonly govern: GovernSettings | null;
}

function portFrom(
  flag: number | undefined,
  env: Readonly<Record<string, string | undefined>>,
  variable: string,
  fallback: number,
): number {
  if (flag !== undefined) return flag;
  const value = env[variable];
  if (value === undefined || value === "") return fallback;
  if (!/^\d{1,5}$/.test(value) || Number(value) < 1 || Number(value) > 65_535) {
    throw new InterceptConfigError("CONFIG_INVALID", variable);
  }
  return Number(value);
}

/** A governed destination is a host name: the name a TLS hello or a Host header carries. */
function governedHost(value: string, setting: string): string {
  const authority = parseAuthority(value.trim());
  if (
    authority === null ||
    authority.port !== null ||
    authority.host.startsWith("[") ||
    // What a URL reads differently, such as `0x7f.1`, would be governed as one host and sent to another.
    !URL.canParse(`https://${authority.host}`) ||
    new URL(`https://${authority.host}`).hostname !== authority.host ||
    /^[\d.]+$/.test(authority.host)
  ) {
    throw new InterceptConfigError("CONFIG_INVALID", setting, "a host name, no port, no address");
  }
  return authority.host;
}

/** The interceptor's settings from the flags and the environment, each named when refused. */
export function resolveIntercept(
  parsed: ParsedArguments,
  env: Readonly<Record<string, string | undefined>>,
): InterceptSettings {
  const httpPort = portFrom(
    optionPort(parsed, "http-port"),
    env,
    INTERCEPT_ENVIRONMENT.httpPort,
    INTERCEPT_DEFAULTS.httpPort,
  );
  const httpsPort = portFrom(
    optionPort(parsed, "https-port"),
    env,
    INTERCEPT_ENVIRONMENT.httpsPort,
    INTERCEPT_DEFAULTS.httpsPort,
  );
  if (httpPort === httpsPort) throw new InterceptConfigError("CONFIG_INVALID", "https-port");
  const bind =
    optionValue(parsed, "bind") ?? env[INTERCEPT_ENVIRONMENT.bind] ?? INTERCEPT_DEFAULTS.bind;
  if (!/^[\d.:a-f]+$/i.test(bind)) throw new InterceptConfigError("CONFIG_INVALID", "bind");
  const listeners: InterceptorOptions = {
    bind,
    listeners: [
      { port: httpPort, destinationPort: 80 },
      { port: httpsPort, destinationPort: 443 },
    ],
    peekTimeoutMs: INTERCEPT_DEFAULTS.peekTimeoutMs,
    connectTimeoutMs: INTERCEPT_DEFAULTS.connectTimeoutMs,
    idleTimeoutMs: INTERCEPT_DEFAULTS.idleTimeoutMs,
    maxConnections: INTERCEPT_DEFAULTS.maxConnections,
  };

  const governFlag = optionValue(parsed, "govern");
  const governRaw = governFlag ?? env[INTERCEPT_ENVIRONMENT.govern] ?? "";
  const governSetting = governFlag === undefined ? INTERCEPT_ENVIRONMENT.govern : "govern";
  const hosts = new Set(
    governRaw
      .split(",")
      .map((entry) => entry.trim())
      .filter((entry) => entry !== "")
      .map((entry) => governedHost(entry, governSetting)),
  );
  const unlistedFlag = optionValue(parsed, "unlisted");
  const unlisted = (unlistedFlag ?? env[INTERCEPT_ENVIRONMENT.unlisted] ?? GOVERN_DEFAULTS.unlisted)
    .trim()
    .toLowerCase();
  if (unlisted !== "passthrough" && unlisted !== "refuse") {
    throw new InterceptConfigError(
      "CONFIG_INVALID",
      unlistedFlag === undefined ? INTERCEPT_ENVIRONMENT.unlisted : "unlisted",
      "passthrough or refuse",
    );
  }
  const certificateFile =
    optionValue(parsed, "ca-cert") ?? env[INTERCEPT_ENVIRONMENT.caCertificateFile] ?? null;
  const keyFile = optionValue(parsed, "ca-key") ?? env[INTERCEPT_ENVIRONMENT.caKeyFile] ?? null;
  if ((certificateFile === null) !== (keyFile === null)) {
    throw new InterceptConfigError(
      "CONFIG_MISSING",
      certificateFile === null
        ? INTERCEPT_ENVIRONMENT.caCertificateFile
        : INTERCEPT_ENVIRONMENT.caKeyFile,
      "the authority's certificate and key come together",
    );
  }
  if (hosts.size === 0 && unlisted === "passthrough") return { listeners, govern: null };
  return {
    listeners,
    govern: {
      hosts,
      unlisted,
      authority: certificateFile === null || keyFile === null ? null : { certificateFile, keyFile },
    },
  };
}

/** One line per event for a terminal; the JSON form is the event itself. */
export function describe(event: InterceptEvent, version: string): string {
  switch (event.event) {
    case "INTERCEPT_STARTED":
      return `AgentSafe intercept ${version} listening on ${event.listeners
        .map((listener) => `${listener.listen} (for :${listener.for_port})`)
        .join(" and ")}.`;
    case "INTERCEPT_GOVERNING":
      return event.hosts.length === 0
        ? `Governing nothing; destinations are ${event.unlisted === "refuse" ? "refused" : "observed"}.`
        : `Governing ${event.hosts.join(", ")}${event.tls ? ", TLS terminated under the operator's authority" : ", plaintext only"}; other destinations are ${event.unlisted === "refuse" ? "refused" : "observed"}.`;
    case "INTERCEPT_OBSERVED": {
      const governed = event.governed ? "  governed" : "";
      return event.protocol === "HTTP"
        ? `${`-> HTTP ${event.method ?? ""} ${event.host}:${event.port} ${event.target ?? ""}`.trimEnd()}${governed}`
        : `-> TLS ${event.host}:${event.port}${event.alpn === undefined ? "" : ` (${event.alpn.join(", ")})`}${governed}`;
    }
    case "INTERCEPT_REFUSED": {
      const where = event.host === undefined ? "" : ` ${event.host}:${event.port ?? ""}`;
      const detail = event.detail === undefined ? "" : ` (${event.detail})`;
      return `x  refused${where}: ${event.reason}${detail}`;
    }
    case "INTERCEPT_REPORT": {
      const summary = event.intercept;
      const lines = [
        `Intercept report: ${summary.connections} connection(s), ${summary.placed} placed, ${Object.values(summary.refused).reduce((a, b) => a + b, 0)} refused${summary.since === null ? "" : `, ${summary.since} to ${summary.until}`}.`,
      ];
      for (const [destination, counts] of Object.entries(summary.destinations)) {
        const methods = Object.entries(counts.methods)
          .map(([method, count]) => `${method} x${count}`)
          .join(", ");
        const tail = methods === "" ? "" : `  ${methods}`;
        if (!counts.governed) {
          lines.push(
            `  ${destination}  ${counts.protocol}  ${counts.connections} connection(s), ${counts.bytes_to_destination} B out, ${counts.bytes_from_destination} B in${tail}`,
          );
          continue;
        }
        // The gateway's account of a governed destination: what it was handed
        // and what became of it, in its own names.
        const account =
          counts.gateway === null
            ? "no request reached the gateway"
            : `gateway ${counts.gateway.mode}: ${
                Object.entries(counts.gateway.requests)
                  .map(([name, count]) => `${name} x${count}`)
                  .join(", ") || "no request"
              }`;
        lines.push(
          `  ${destination}  ${counts.protocol}  governed  ${counts.connections} connection(s), ${account}${tail}`,
        );
      }
      for (const [reason, count] of Object.entries(summary.refused)) {
        lines.push(`  refused ${reason} x${count}`);
      }
      lines.push(event.next);
      return lines.join("\n");
    }
    case "INTERCEPT_STOPPED":
      return `Stopped on ${event.signal}.`;
  }
}

/** What a test hands in beneath the command: the sockets, the clock, and the gateways' own seams. */
export interface InterceptDependencies extends Partial<
  Omit<InterceptorDependencies, "emit" | "governor">
> {
  readonly gateway?: GatewayDependencies;
}

/** A gateway and its listener for one governed destination. */
interface GovernedGateway {
  readonly gateway: Gateway;
  readonly server: GatewayHttpServer;
}

/**
 * The gateways of governed destinations, one for each host and protocol
 * however many connections arrive at once: a second would keep a rate and
 * holds of its own.
 */
class GovernedGateways {
  /** Those a connection has reached, which are the ones started and reported. */
  public readonly reached = new Map<string, GovernedGateway>();
  private readonly opened = new Map<string, Promise<GovernedGateway>>();

  public constructor(
    private readonly settings: GovernedSettings,
    private readonly create: (config: GatewayConfig) => Promise<Gateway>,
  ) {}

  /** Opens each gateway that presents a secret, so one it cannot read or use is a refusal to start. */
  public async prepare(hosts: ReadonlySet<string>): Promise<void> {
    for (const host of hosts) {
      if (upstreamSecret(this.configOf(host)) === null) continue;
      try {
        await this.open(host, "TLS");
      } catch (error) {
        await this.close();
        if (error instanceof GatewayConfigError && this.settings.hosts.has(host)) {
          throw inHost(error, `intercept.hosts.${host}`);
        }
        const reason = error instanceof Error ? error.message : "UNKNOWN";
        throw new Error(`${reason} (for ${host})`, { cause: error });
      }
    }
  }

  public async reach(host: string, protocol: InterceptProtocol): Promise<GatewayHttpServer> {
    const governed = await this.open(host, protocol);
    const key = `${protocol} ${host}`;
    if (!this.reached.has(key)) {
      this.reached.set(key, governed);
      governed.gateway.started(governed.gateway.config.upstream.url);
    }
    return governed.server;
  }

  public async close(): Promise<void> {
    const opened = await Promise.allSettled(this.opened.values());
    const governed = opened.flatMap((result) =>
      result.status === "fulfilled" ? [result.value] : [],
    );
    await Promise.all(governed.map(({ server }) => server.close()));
    await Promise.all(governed.map(({ gateway }) => gateway.close()));
  }

  private configOf(host: string): GatewayConfig {
    return this.settings.hosts.get(host) ?? this.settings.shared;
  }

  private open(host: string, protocol: InterceptProtocol): Promise<GovernedGateway> {
    const key = `${protocol} ${host}`;
    const existing = this.opened.get(key);
    if (existing !== undefined) return existing;
    const opening = (async () => {
      const gateway = await this.create(governedConfig(this.configOf(host), host, protocol));
      return { gateway, server: new GatewayHttpServer(gateway) };
    })();
    this.opened.set(key, opening);
    // One that could not be opened is tried again by the next connection.
    opening.catch(() => this.opened.delete(key));
    return opening;
  }
}

/** What governed destinations are configured with, resolved before a listener is bound. */
interface GovernedSettings {
  /** For a host with no secret of its own in `intercept.hosts`. */
  readonly shared: GatewayConfig;
  /** For each host that has one. */
  readonly hosts: ReadonlyMap<string, GatewayConfig>;
  readonly env: Readonly<Record<string, string | undefined>>;
}

/**
 * Resolves the gateway configuration governed destinations share, the way
 * `agentsafe proxy` resolves its own: flags, environment, file, stored login.
 * The upstream is a placeholder here, replaced per governed host. A host in
 * `intercept.hosts` has a configuration of its own, loaded and checked the
 * same way with that host's secrets and no other's.
 *
 * A governed destination is always a real host, never a stand-in on this
 * machine, so the demo authority's synthetic policy does not enforce here:
 * with no mode named it observes in shadow, and enforcement asked for by
 * name is refused, as `agentsafe proxy` refuses it in front of a real host.
 */
function resolveGovernedGateways(
  io: CliProcess,
  parsed: ParsedArguments,
  govern: GovernSettings,
): GovernedSettings {
  const file = loadConfigFile(io, optionValue(parsed, "config"));
  const credentials = readCredentials(io);
  const failurePolicy = optionValue(parsed, "failure-policy");
  const authority = optionValue(parsed, "authority");
  const input = (mode: string | undefined): GatewayConfigInput => ({
    flags: {
      upstream: "https://governed.invalid",
      ...(mode === undefined ? {} : { mode }),
      ...(failurePolicy === undefined ? {} : { failurePolicy }),
      ...(authority === undefined ? {} : { authority }),
      ...(parsed.options.get("verbose") === true ? { verbose: true } : {}),
      ...(parsed.options.get("json") === true ? { json: true } : {}),
    },
    env: io.env,
    file: file.document,
    credentials,
    version: packageVersion(),
  });
  let chosen = input(optionValue(parsed, "mode"));
  let shared = GatewayConfigLoader.load(chosen);
  if (shared.authority.kind === "LOCAL" && shared.sources["authority.mode"] === "default") {
    chosen = input("shadow");
    shared = GatewayConfigLoader.load(chosen);
  }
  const demo = demoEnforcementRefusal(shared);
  if (demo !== null) throw demo;
  const entries = Object.entries(GatewayConfigLoader.interceptHosts(file.document));
  refuseSharedSecret(shared, govern, entries.length > 0);
  const hosts = new Map<string, GatewayConfig>();
  for (const [name, entry] of entries) {
    const setting = `intercept.hosts.${name}`;
    const host = governedHost(name, setting);
    if (hosts.has(host)) {
      throw new GatewayConfigError("CONFIG_INVALID", setting, "named twice");
    }
    // A misspelled host would otherwise be governed without its credential.
    if (!govern.hosts.has(host)) {
      throw new GatewayConfigError("CONFIG_INVALID", setting, "not a host that is governed");
    }
    requireTls(govern, setting);
    hosts.set(host, hostConfig(chosen, entry, setting));
  }
  const keyFromLogin =
    credentials !== null &&
    shared.authority.kind !== "LOCAL" &&
    !shared.authority.ownPolicy &&
    io.env["DECIONIS_API_KEY"] === undefined &&
    io.env["DECIONIS_API_KEY_FILE"] === undefined;
  const env = keyFromLogin ? { ...io.env, DECIONIS_API_KEY: credentials.apiKey } : io.env;
  return { shared, hosts, env };
}

/** One host's configuration; what is wrong with it is named where the file says it. */
function hostConfig(input: GatewayConfigInput, entry: InterceptHost, setting: string) {
  try {
    return GatewayConfigLoader.load(GatewayConfigLoader.forInterceptHost(input, entry));
  } catch (error) {
    throw error instanceof GatewayConfigError ? inHost(error, setting) : error;
  }
}

/** A refusal of the loader's, naming the setting as `intercept.hosts` spells it. */
function inHost(error: GatewayConfigError, setting: string): GatewayConfigError {
  const name = error.setting
    .replace(/^upstream\.credential/, "upstreamCredential")
    .replace(/^(?:upstream|gateway)\./, "");
  return new GatewayConfigError(error.code, `${setting}: ${name}`, error.detail);
}

/** The setting that has the gateway present a secret of its own to its upstream, or null when none does. */
function upstreamSecret(config: GatewayConfig): string | null {
  if (config.upstream.credential !== null) return "gateway.upstreamCredential";
  if (config.upstream.token !== undefined) return "gateway.upstreamToken";
  return config.upstream.gatewayToken === null ? null : "gateway.gatewayToken";
}

function requireTls(govern: GovernSettings, setting: string): void {
  if (govern.authority !== null) return;
  throw new GatewayConfigError(
    "CONFIG_INVALID",
    setting,
    `it is sent over TLS only: govern the host's TLS (${INTERCEPT_ENVIRONMENT.caCertificateFile}), or leave it out`,
  );
}

/**
 * A secret the gateway presents is for one upstream. `intercept` runs a
 * gateway for each governed host, so one given for the whole gateway is
 * accepted when it governs that upstream alone, and over TLS alone: another
 * host, or anyone on a plaintext hop, the workload beside it included, would
 * otherwise be handed it. Several hosts name theirs in `intercept.hosts`.
 */
function refuseSharedSecret(config: GatewayConfig, govern: GovernSettings, perHost: boolean): void {
  const setting = upstreamSecret(config);
  if (setting === null) return;
  if (govern.hosts.size !== 1 || perHost) {
    throw new GatewayConfigError(
      "CONFIG_INVALID",
      setting,
      "it is for one upstream: name each host's own in intercept.hosts",
    );
  }
  requireTls(govern, setting);
}

/** The configuration for one governed destination: the shared settings, with that host as the upstream. */
export function governedConfig(
  base: GatewayConfig,
  host: string,
  protocol: InterceptProtocol,
): GatewayConfig {
  const secret = upstreamSecret(base);
  if (secret !== null && protocol !== "TLS") {
    throw new GatewayConfigError("CONFIG_INVALID", secret, "never sent over plain HTTP");
  }
  // Each gateway keeps its own holds, retry records and evidence chain: an
  // approval or a retry is for one host, and two chains in one file do not verify.
  const own = (dir: string) => join(dir, protocol === "TLS" ? "https" : "http", host);
  const { holds, evidence } = base;
  return {
    ...base,
    holds: holds === null ? null : { ...holds, dir: own(holds.dir) },
    evidence: {
      ...evidence,
      journalDir: evidence.journalDir === null ? null : own(evidence.journalDir),
    },
    upstream: {
      ...base.upstream,
      url: protocol === "TLS" ? `https://${host}` : `http://${host}`,
      // A workload that spoke plain HTTP to this host is not made safer by the
      // hop refusing to; the request is forwarded as it was addressed.
      insecure: protocol === "HTTP",
      system: host,
    },
    sources: { ...base.sources, upstream: "environment" },
  };
}

function refusal(error: unknown): string {
  if (
    error instanceof ArgumentError ||
    error instanceof InterceptConfigError ||
    error instanceof GatewayConfigError
  ) {
    return error.message;
  }
  if (error instanceof ConfigFileError) return `${error.code}: ${error.path}`;
  if (error instanceof LeafIssuerError) {
    return `${error.code}: ${INTERCEPT_ENVIRONMENT.caCertificateFile}`;
  }
  return error instanceof Error ? error.message : "UNKNOWN";
}

/**
 * `agentsafe intercept`: the transparent interceptor as a process, the
 * sidecar the redirect rules point at. It binds its listeners, reports every
 * destination it places, governs or refuses as one line, and on `SIGTERM` or
 * `SIGINT` prints the ledger's report, stops, and exits 0. With nothing to
 * govern it holds no key and asks no authority; with governed destinations it
 * runs the gateway for each, under the configuration `agentsafe proxy`
 * takes, and terminates their TLS under the operator's authority.
 */
export async function runIntercept(
  io: CliProcess,
  argv: readonly string[],
  dependencies: InterceptDependencies = {},
): Promise<void> {
  const json = speaksJson(io, argv);
  const version = packageVersion();
  const refuse = (error: unknown): string =>
    json
      ? refusalLine(new Error(refusal(error)))
      : `AgentSafe refused to start.\n\n${refusal(error)}\n`;
  let settings: InterceptSettings;
  let governor: InterceptGovernor | null = null;
  let gateways: GovernedGateways | null = null;
  const gatewayIo = {
    stdout: (line: string) => io.stdout(`${line}\n`),
    stderr: (line: string) => io.stderr(`${line}\n`),
    color: false,
  };
  try {
    const parsed = parseArguments(argv, INTERCEPT_ARGUMENTS);
    settings = resolveIntercept(parsed, io.env);
    if (settings.govern !== null) {
      const govern = settings.govern;
      let issuer: LeafIssuer | null = null;
      if (govern.authority !== null) {
        const certificatePem = io.files.read(govern.authority.certificateFile);
        const keyPem = io.files.read(govern.authority.keyFile);
        if (certificatePem === null) {
          throw new InterceptConfigError(
            "CONFIG_INVALID",
            INTERCEPT_ENVIRONMENT.caCertificateFile,
            "unreadable",
          );
        }
        if (keyPem === null) {
          throw new InterceptConfigError(
            "CONFIG_INVALID",
            INTERCEPT_ENVIRONMENT.caKeyFile,
            "unreadable",
          );
        }
        issuer = new LeafIssuer({ certificatePem, keyPem });
      }
      // The gateway's configuration is resolved now, so a missing key or a
      // refused setting is a refusal to start rather than a first request that fails.
      if (govern.hosts.size > 0) {
        const resolved = resolveGovernedGateways(io, parsed, govern);
        gateways = new GovernedGateways(
          resolved,
          async (config) =>
            await Gateway.create(config, {
              env: resolved.env,
              io: gatewayIo,
              version,
              ...dependencies.gateway,
            }),
        );
        await gateways.prepare(govern.hosts);
      }
      const running = gateways;
      governor = new InterceptGovernor(
        {
          hosts: govern.hosts,
          unlisted: govern.unlisted,
          issuer,
          handshakeTimeoutMs: GOVERN_DEFAULTS.handshakeTimeoutMs,
        },
        {
          gatewayFor: async (host, protocol) => {
            if (running === null) throw new Error("NOTHING_GOVERNED");
            return await running.reach(host, protocol);
          },
        },
      );
    }
  } catch (error) {
    io.stderr(refuse(error));
    io.exit(2);
    return;
  }
  const emit = (event: InterceptEvent): void => {
    io.stdout(json ? `${JSON.stringify(event)}\n` : `${describe(event, version)}\n`);
  };
  const interceptor = new Interceptor(settings.listeners, {
    ...(dependencies.dial === undefined ? {} : { dial: dependencies.dial }),
    ...(dependencies.now === undefined ? {} : { now: dependencies.now }),
    emit,
    governor,
    // The report gives a governed destination its gateway's account of it.
    governedCounts: (host, protocol) => {
      const status = gateways?.reached.get(`${protocol} ${host}`)?.gateway.status();
      return status === undefined ? null : { mode: status.mode, requests: status.counts };
    },
  });
  try {
    await interceptor.listen();
  } catch (error) {
    await gateways?.close();
    const code = (error as { code?: string }).code ?? "LISTEN_FAILED";
    const ports = settings.listeners.listeners.map((listener) => listener.port).join(",");
    io.stderr(
      json
        ? refusalLine(new Error(`${code}: ${settings.listeners.bind}:${ports}`))
        : `AgentSafe refused to start.\n\n${code}: ${settings.listeners.bind}:${ports}${
            code === "EADDRINUSE"
              ? "\n\nAnother process holds a port; choose with --http-port and --https-port."
              : ""
          }\n`,
    );
    io.exit(1);
    return;
  }
  if (governor !== null) {
    emit({
      event: "INTERCEPT_GOVERNING",
      at: new Date().toISOString(),
      hosts: [...governor.hosts].sort(),
      unlisted: governor.unlisted,
      tls: settings.govern?.authority !== null,
    });
  }
  let stopping = false;
  const stop = (signal: string): void => {
    if (stopping) return;
    stopping = true;
    emit(interceptor.report());
    for (const { gateway } of gateways?.reached.values() ?? []) gateway.stopped(signal);
    emit({ event: "INTERCEPT_STOPPED", at: new Date().toISOString(), signal });
    void interceptor
      .close()
      .then(() => gateways?.close())
      .then(() => io.exit(0));
  };
  io.onSignal("SIGTERM", () => stop("SIGTERM"));
  io.onSignal("SIGINT", () => stop("SIGINT"));
}
