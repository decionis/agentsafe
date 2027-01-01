import type { VerificationMethod } from "../../config/ExecutorConfig.js";
import { GatewayConfigError } from "./GatewayConfigError.js";
import type {
  AuthorityKind,
  ConfigSource,
  FailurePolicy,
  GatewayMode,
  PrivacyMode,
  UnmatchedPolicy,
} from "./GatewayTerms.js";

/**
 * One value with where it came from. The layers are consulted highest first
 * and the first one that has the setting wins; a layer that has it but
 * cannot parse it is a refusal, not a fall-through, so a typo never lands on
 * a default silently.
 */
interface Resolved<T> {
  readonly value: T;
  readonly source: ConfigSource;
}

export type Layer<T> = { readonly source: ConfigSource; readonly raw: T | undefined };

function pick<T>(layers: readonly Layer<T>[], fallback: T): Resolved<T> {
  for (const layer of layers) {
    if (layer.raw !== undefined) return { value: layer.raw, source: layer.source };
  }
  return { value: fallback, source: "default" };
}

/** Resolves one setting from its layers, and records in `sources` which layer it came from. */
export type Resolve = <T>(name: string, layers: readonly Layer<T>[], fallback: T) => T;

/** The resolver every section of settings is read through, writing to one `sources`. */
export function settingResolver(sources: Record<string, ConfigSource>): Resolve {
  return <T>(name: string, layers: readonly Layer<T>[], fallback: T): T => {
    const picked = pick(layers, fallback);
    sources[name] = picked.source;
    return picked.value;
  };
}

/** `host:port`, `:port` (every interface) or a bare port; anything else is refused by setting. */
export function parseListen(value: string, setting: string): { host: string; port: number } {
  const trimmed = value.trim();
  const separator = trimmed.lastIndexOf(":");
  const host = separator === -1 ? "" : trimmed.slice(0, separator).replace(/^\[|\]$/g, "");
  const port = Number(separator === -1 ? trimmed : trimmed.slice(separator + 1));
  if (!Number.isInteger(port) || port < 1 || port > 65_535) {
    throw new GatewayConfigError("CONFIG_INVALID", setting, "host:port");
  }
  return { host: host === "" ? "0.0.0.0" : host, port };
}

/** A boolean setting as every variable is read: true, 1 or yes; false, 0 or no; anything else refused. */
export function parseBoolean(value: string | undefined, setting: string): boolean | undefined {
  if (value === undefined) return undefined;
  const lower = value.trim().toLowerCase();
  if (lower === "true" || lower === "1" || lower === "yes") return true;
  if (lower === "false" || lower === "0" || lower === "no") return false;
  throw new GatewayConfigError("CONFIG_INVALID", setting, "true or false");
}

export function parseInteger(
  value: string | undefined,
  setting: string,
  max: number,
): number | undefined {
  if (value === undefined) return undefined;
  if (!/^\d{1,9}$/.test(value.trim())) {
    throw new GatewayConfigError("CONFIG_INVALID", setting, `an integer up to ${max}`);
  }
  const parsed = Number(value.trim());
  if (parsed < 1 || parsed > max) {
    throw new GatewayConfigError("CONFIG_INVALID", setting, `an integer up to ${max}`);
  }
  return parsed;
}

export function parseMode(value: string | undefined, setting: string): GatewayMode | undefined {
  if (value === undefined) return undefined;
  const upper = value.trim().toUpperCase();
  if (upper === "SHADOW") return "SHADOW";
  if (upper === "ENFORCE" || upper === "ENFORCEMENT") return "ENFORCEMENT";
  throw new GatewayConfigError("CONFIG_INVALID", setting, "shadow or enforcement");
}

export function parseFailurePolicy(
  value: string | undefined,
  setting: string,
): FailurePolicy | undefined {
  if (value === undefined) return undefined;
  const lower = value.trim().toLowerCase().replace(/[_-]/g, "");
  if (lower === "failclosed") return "FAIL_CLOSED";
  if (lower === "failopen") return "FAIL_OPEN";
  throw new GatewayConfigError("CONFIG_INVALID", setting, "failClosed or failOpen");
}

export function parseAuthority(
  value: string | undefined,
  setting: string,
): AuthorityKind | undefined {
  if (value === undefined) return undefined;
  const lower = value.trim().toLowerCase();
  if (lower === "local" || lower === "demo") return "LOCAL";
  if (lower === "decionis" || lower === "hosted") return "DECIONIS";
  if (lower === "edge") return "EDGE";
  throw new GatewayConfigError("CONFIG_INVALID", setting, "local, decionis or edge");
}

export function parseUnmatched(
  value: string | undefined,
  setting: string,
): UnmatchedPolicy | undefined {
  if (value === undefined) return undefined;
  const lower = value.trim().toLowerCase();
  if (lower === "govern") return "GOVERN";
  if (lower === "passthrough") return "PASSTHROUGH";
  throw new GatewayConfigError("CONFIG_INVALID", setting, "govern or passthrough");
}

export function parsePrivacy(value: string | undefined, setting: string): PrivacyMode | undefined {
  if (value === undefined) return undefined;
  const lower = value.trim().toLowerCase();
  if (lower === "full") return "FULL";
  if (lower === "facts") return "FACTS";
  throw new GatewayConfigError("CONFIG_INVALID", setting, "full or facts");
}

export function parseMethods(
  value: string | undefined,
  setting: string,
): readonly VerificationMethod[] | undefined {
  if (value === undefined) return undefined;
  const methods = value
    .split(",")
    .map((entry) => entry.trim().toUpperCase())
    .filter((entry) => entry !== "");
  for (const entry of methods) {
    if (entry !== "WEBAUTHN" && entry !== "ACTIVE_LIVENESS") {
      throw new GatewayConfigError("CONFIG_INVALID", setting, "WEBAUTHN, ACTIVE_LIVENESS");
    }
  }
  if (methods.length === 0) throw new GatewayConfigError("CONFIG_INVALID", setting);
  return methods as VerificationMethod[];
}
