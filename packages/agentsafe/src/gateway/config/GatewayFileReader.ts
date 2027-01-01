import type { z } from "zod";
import { GatewayConfigError } from "./GatewayConfigError.js";
import {
  GatewayFileSchema,
  GatewayFileV2Schema,
  type GatewayFile,
  type IdentitySection,
  type InterceptHost,
} from "./GatewayFileSchema.js";
import type { ConfigDeprecation } from "./SectionTypes.js";

/** A file of either version, in the one shape the loader reads. */
export interface ParsedGatewayFile {
  readonly document: GatewayFile | null;
  readonly version: 1 | 2 | null;
  /** `version: 2` named your own policy, so no key in the environment can make it anything else. */
  readonly namesPolicy: boolean;
  readonly identity: IdentitySection | null;
  readonly interceptHosts: Readonly<Record<string, InterceptHost>>;
}

/** Reads `agentsafe.yaml`, of either version, into the one shape the settings are read from. */
export class GatewayFileReader {
  /** The file's shape, in either version, refused by the name of the first key that is wrong. */
  public static read(raw: unknown): ParsedGatewayFile {
    if (raw === null || raw === undefined) {
      return {
        document: null,
        version: null,
        namesPolicy: false,
        identity: null,
        interceptHosts: {},
      };
    }
    if (typeof raw === "object" && (raw as { version?: unknown }).version === 2) {
      const parsed = GatewayFileV2Schema.safeParse(raw);
      if (!parsed.success) return GatewayFileReader.refuseFile(parsed.error);
      const { identity, authority, intercept, ...sections } = parsed.data;
      // A name the parser passes over, such as `__proto__`, is refused, not ignored.
      const named = (raw as { intercept?: { hosts: object } }).intercept?.hosts ?? {};
      const passed = Object.keys(named).find(
        (name) => !Object.hasOwn(intercept?.hosts ?? {}, name),
      );
      if (passed !== undefined) {
        throw new GatewayConfigError("CONFIG_INVALID", `intercept.hosts.${passed}`, "a host name");
      }
      const kind =
        authority?.kind === "policy"
          ? "edge"
          : authority?.kind === "demo"
            ? "local"
            : authority?.kind;
      return {
        document: {
          ...sections,
          version: 1,
          ...(authority === undefined ? {} : { authority: { ...authority, kind } }),
        },
        version: 2,
        namesPolicy: authority?.kind === "policy",
        identity: identity ?? null,
        interceptHosts: intercept?.hosts ?? {},
      };
    }
    const parsed = GatewayFileSchema.safeParse(raw);
    if (!parsed.success) return GatewayFileReader.refuseFile(parsed.error);
    return {
      document: parsed.data,
      version: 1,
      namesPolicy: false,
      identity: null,
      interceptHosts: {},
    };
  }

  private static refuseFile(error: z.ZodError): never {
    const issue = error.issues[0];
    const path = issue === undefined || issue.path.length === 0 ? "version" : issue.path.join(".");
    throw new GatewayConfigError("CONFIG_INVALID", path, issue?.message ?? null);
  }

  /** What this configuration relies on that the next major release removes. */
  public static deprecations(
    version: 1 | 2 | null,
    kindNamed: boolean,
  ): readonly ConfigDeprecation[] {
    return [
      ...(version === 1
        ? [
            {
              setting: "version" as const,
              detail: "version: 1",
              replacement: "version: 2",
            },
          ]
        : []),
      ...(kindNamed
        ? []
        : [
            {
              setting: "authority.kind" as const,
              detail: "inferred",
              replacement: "authority.kind, AGENTSAFE_AUTHORITY or --authority",
            },
          ]),
    ];
  }
}
