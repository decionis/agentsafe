import { z } from "zod";
import {
  ASSERTION_ALGORITHMS,
  CLIENT_AUTH_METHODS,
  TOKEN_GRANTS,
} from "../../credential/OAuthTokenSource.js";
import { RouteExposureSchema } from "../../exposure/ExposureDeclaration.js";
import {
  MAX_GUARDRAIL_MAX_CHARS,
  MAX_GUARDRAIL_TIMEOUT_MS,
} from "../../guardrail/GuardrailCheck.js";
import { IDENTITY_PROVIDERS } from "../../identity/AgentIdentity.js";
import { PolicyIdSchema, PolicyVersionSchema } from "../PolicySelector.js";
import {
  ACTION_NAME,
  AWS_REGION,
  CONSEQUENTIAL_METHODS,
  MAX_BODY_BYTES,
  MAX_HOLD_TTL_SECONDS,
  MAX_REFUSAL_WINDOW_MS,
  MAX_SHADOW_VERDICT_WAIT_MS,
} from "./GatewayTerms.js";

const lowerEnum = <T extends readonly [string, ...string[]]>(values: T) =>
  z.preprocess(
    (value) => (typeof value === "string" ? value.trim().toLowerCase() : value),
    z.enum(values),
  );
const routePath = z.string().trim().min(1).max(500).regex(/^\//, "a route path starts with /");
const actionName = z.string().trim().min(1).max(120).regex(ACTION_NAME);
const method = z.preprocess(
  (value) => (typeof value === "string" ? value.trim().toUpperCase() : value),
  z.enum(CONSEQUENTIAL_METHODS),
);
const positiveInt = z.number().int().positive();
/** The most agent sessions one gateway's `/mcp` holds, and the longest one lives unused. */
const MAX_MCP_SESSIONS = 10_000;
const MAX_MCP_SESSION_IDLE_SECONDS = 86_400;
/** The longest a sealed `/mcp` session can be continued: a week. */
const MAX_MCP_SESSION_MAX_AGE_SECONDS = 604_800;
const url = z.string().trim().min(1).max(500);

const RouteSchema = z.strictObject({
  path: routePath,
  action: actionName,
  methods: z.array(method).min(1).max(4).optional(),
  policyId: z.string().trim().toLowerCase().pipe(PolicyIdSchema).optional(),
  policyVersion: z.string().trim().pipe(PolicyVersionSchema).optional(),
  exposure: RouteExposureSchema.optional(),
  failurePolicy: lowerEnum(["failclosed", "failopen"]).optional(),
  xml: z
    .strictObject({
      namespaces: z
        .record(z.string().trim().min(1).max(64), z.string().trim().min(1).max(500))
        .refine((names) => Object.keys(names).length <= 32, "at most 32 namespaces")
        .optional(),
    })
    .optional(),
});

/** An access token the gateway mints for its upstream (ADR 0018). */
export const UpstreamTokenSchema = z.strictObject({
  tokenUrl: url,
  grant: z.enum(TOKEN_GRANTS),
  clientId: z.string().trim().min(1).max(500),
  clientAuth: z.enum(CLIENT_AUTH_METHODS),
  keyFile: z.string().trim().regex(/^\//, "an absolute path").max(500),
  keyId: z.string().trim().min(1).max(200).optional(),
  algorithm: z.enum(ASSERTION_ALGORITHMS).optional(),
  certificateThumbprint: z
    .string()
    .trim()
    .regex(/^[\w-]{43}$/)
    .optional(),
  assertionAudience: z.string().trim().min(1).max(500).optional(),
  scope: z.string().trim().min(1).max(1_000).optional(),
  resource: z.string().trim().min(1).max(500).optional(),
  audience: z.string().trim().min(1).max(500).optional(),
});

const AuthoritySchema = z.strictObject({
  kind: lowerEnum(["local", "decionis", "edge"]).optional(),
  endpoint: z.union([z.literal("local"), url]).optional(),
  mode: lowerEnum(["shadow", "enforcement"]).optional(),
  failurePolicy: lowerEnum(["failclosed", "failopen"]).optional(),
  tenantId: z.string().uuid().optional(),
  timeoutMs: positiveInt.max(15_000).optional(),
  allowInsecureLoopback: z.boolean().optional(),
  /** Your own signed policy and the JWKS that trusts its key: absolute paths. */
  policyBundle: z.string().trim().regex(/^\//, "an absolute path").optional(),
  trustJwks: z.string().trim().regex(/^\//, "an absolute path").optional(),
});

const PresenceSchema = z.strictObject({
  managed: z.boolean().optional(),
  approverId: z.string().trim().min(1).max(200).optional(),
  approverRole: z.string().trim().min(1).max(200).optional(),
  level: lowerEnum(["standard", "high_confidence"]).optional(),
  methods: z
    .array(lowerEnum(["webauthn", "active_liveness"]))
    .min(1)
    .max(2)
    .optional(),
});

/** A header and the file holding its value, which the gateway presents to its upstream. */
const UpstreamCredentialSchema = z.strictObject({
  header: z.string().trim().min(1).max(64),
  file: z.string().trim().min(1).max(500),
});
const GatewayTokenSchema = z.strictObject({ file: z.string().trim().min(1).max(500) });

/** What `agentsafe intercept` presents to one governed host, and to no other. */
const InterceptHostSchema = z
  .strictObject({
    upstreamCredential: UpstreamCredentialSchema.optional(),
    upstreamToken: UpstreamTokenSchema.optional(),
    gatewayToken: GatewayTokenSchema.optional(),
  })
  .refine(
    (host) => Object.values(host).some((value) => value !== undefined),
    "upstreamCredential, upstreamToken or gatewayToken",
  );
export type InterceptHost = z.infer<typeof InterceptHostSchema>;

/** The file, `agentsafe.yaml`, as `version: 1` (deprecated) writes it: any of these sections; an unknown key is refused by name. */
export const GatewayFileSchema = z.strictObject({
  version: z.literal(1),
  gateway: z
    .strictObject({
      listen: z.string().trim().min(1).max(64).optional(),
      upstream: url.optional(),
      upstreamInsecure: z.boolean().optional(),
      upstreamPublicOnly: z.boolean().optional(),
      upstreamCredential: UpstreamCredentialSchema.optional(),
      upstreamToken: UpstreamTokenSchema.optional(),
      gatewayToken: GatewayTokenSchema.optional(),
      hosted: z.boolean().optional(),
      tenantKeyDigests: z.array(z.string()).optional(),
      rateLimit: z
        .strictObject({
          requestsPerSecond: z.number().positive().max(10_000),
          burst: z.number().int().min(1).max(100_000),
        })
        .optional(),
      upstreamTimeoutMs: positiveInt.max(120_000).optional(),
      system: z.string().trim().min(1).max(200).optional(),
      environment: z.string().trim().min(1).max(200).optional(),
    })
    .optional(),
  authority: AuthoritySchema.optional(),
  /** The same section under the name the first quickstart used. */
  decionis: AuthoritySchema.optional(),
  interception: z
    .strictObject({
      http: z.boolean().optional(),
      routes: z.array(RouteSchema).max(200).optional(),
      unmatched: lowerEnum(["govern", "passthrough"]).optional(),
      maxBodyBytes: positiveInt.max(MAX_BODY_BYTES).optional(),
      // 0 embeds no body at all: the authority sees its digest, size and type only.
      maxEmbeddedBodyBytes: z.number().int().min(0).max(MAX_BODY_BYTES).optional(),
      principalHeader: z
        .string()
        .trim()
        .min(1)
        .max(128)
        .regex(/^[\w!#$%&'*+.^`|~-]+$/)
        .optional(),
      profile: z.string().trim().min(1).max(120).optional(),
      // facts: the authority receives the profile's operation and facts, never the request.
      privacy: lowerEnum(["full", "facts"]).optional(),
      // facts only: the custody file the keyed digests are derived from, the same on every replica.
      digestKeyFile: z.string().trim().min(1).max(500).optional(),
      // true: a read no profile operation names is refused; needs subject and a profile.
      refuseUnknownReads: z.boolean().optional(),
      // false: a refused write's target is not read again; on by default.
      observeRefusals: z.boolean().optional(),
      refusalWindowMs: z.number().int().min(0).max(MAX_REFUSAL_WINDOW_MS).optional(),
    })
    .optional(),
  mcp: z
    .strictObject({
      upstream: url,
      upstreamInsecure: z.boolean().optional(),
      profile: z.string().trim().min(1).max(500),
      read: z.array(z.string().trim().min(1).max(128)).max(500).optional(),
      upstreamCredential: z
        .strictObject({
          header: z.string().trim().min(1).max(64),
          file: z.string().trim().min(1).max(500),
        })
        .optional(),
      allowedOrigins: z.array(z.string().trim().min(1).max(200)).max(50).optional(),
      maxSessions: positiveInt.max(MAX_MCP_SESSIONS).optional(),
      sessionIdleSeconds: positiveInt.max(MAX_MCP_SESSION_IDLE_SECONDS).optional(),
      sessionKeyFile: z.string().trim().min(1).max(500).optional(),
      sessionMaxAgeSeconds: positiveInt.max(MAX_MCP_SESSION_MAX_AGE_SECONDS).optional(),
      forwardHeader: z.string().trim().min(1).max(64).optional(),
      upstreamToken: UpstreamTokenSchema.optional(),
      oauth: z
        .strictObject({
          resource: url,
          scopes: z
            .array(z.string().regex(/^[\x21\x23-\x5b\x5d-\x7e]{1,200}$/))
            .max(20)
            .optional(),
        })
        .optional(),
      profileSha256: z
        .string()
        .regex(/^[0-9a-f]{64}$/)
        .optional(),
    })
    .optional(),
  subject: z
    .strictObject({
      issuer: z.string().trim().min(1).max(500),
      audience: z.string().trim().min(1).max(500),
      jwksFile: z.string().trim().min(1).max(500).optional(),
      jwksUrl: url.optional(),
      claim: z
        .string()
        .trim()
        .min(1)
        .max(200)
        .regex(/^[^\s"\\]+$/)
        .optional(),
      sessionTtlSeconds: z.number().int().min(60).max(3_600).optional(),
      taskClaims: z.boolean().optional(),
    })
    .optional(),
  containment: z
    .strictObject({
      // `name=host:port`, as probe-containment takes them.
      targets: z.array(z.string().trim().min(1).max(300)).max(64).optional(),
    })
    .optional(),
  acceptance: z
    .strictObject({
      key: z.strictObject({ file: z.string().trim().min(1).max(500) }).optional(),
      operatorToken: z.strictObject({ file: z.string().trim().min(1).max(500) }).optional(),
      kid: z
        .string()
        .trim()
        .regex(/^[\w.-]{1,128}$/)
        .optional(),
    })
    .optional(),
  actor: z
    .strictObject({
      id: z.string().trim().min(1).max(200).optional(),
      type: z.string().trim().min(1).max(200).optional(),
    })
    .optional(),
  boundary: z
    .strictObject({
      id: z
        .string()
        .trim()
        .min(1)
        .max(200)
        .regex(/^[a-z0-9][\w.:/-]*$/i)
        .optional(),
    })
    .optional(),
  intentTtlSeconds: positiveInt.max(300).optional(),
  guardrail: z
    .strictObject({
      provider: lowerEnum(["aws-bedrock"]),
      guardrailId: z.string().trim().min(1).max(2048),
      guardrailVersion: z.string().trim().min(1).max(20),
      region: z.string().trim().regex(AWS_REGION).optional(),
      webIdentity: z
        .strictObject({
          roleArn: z.string().trim().min(1).max(2048),
          tokenFile: z.string().trim().min(1).max(500),
        })
        .optional(),
      timeoutMs: positiveInt.max(MAX_GUARDRAIL_TIMEOUT_MS).optional(),
      maxChars: positiveInt.max(MAX_GUARDRAIL_MAX_CHARS).optional(),
    })
    .optional(),
  shadow: z
    .strictObject({
      verdictWaitMs: z.number().int().min(0).max(MAX_SHADOW_VERDICT_WAIT_MS).optional(),
    })
    .optional(),
  holds: z
    .strictObject({
      dir: z.string().trim().min(1).max(500),
      keyFile: z.string().trim().min(1).max(500),
      /** How long a captured intent, and so a hold, lives; over 300 only for a hold the policy routes. */
      ttlSeconds: positiveInt.max(MAX_HOLD_TTL_SECONDS).optional(),
    })
    .optional(),
  presence: PresenceSchema.optional(),
  evidence: z
    .strictObject({
      enabled: z.boolean().optional(),
      journalDir: z.string().trim().min(1).max(500).optional(),
      observer: z.string().trim().min(1).max(500).optional(),
    })
    .optional(),
  output: z
    .strictObject({
      format: lowerEnum(["human", "json"]).optional(),
      verbose: z.boolean().optional(),
    })
    .optional(),
});

export type GatewayFile = z.infer<typeof GatewayFileSchema>;

/** Who decides, as `version: 2` names it. `policy` is your own signed policy; `demo` the synthetic one. */
export const AUTHORITY_KINDS_V2 = ["policy", "decionis", "edge", "demo"] as const;

/**
 * The file as `version: 2` writes it: the same sections, with two things said
 * rather than inferred. `authority.kind` names who decides, and an enforcing
 * gateway states in `identity.required` whether an agent must present a
 * verified identity. The `decionis:` spelling of the section, and
 * `endpoint: local`, are gone: each named the authority by implication.
 */
export const GatewayFileV2Schema = GatewayFileSchema.omit({
  version: true,
  authority: true,
  decionis: true,
}).extend({
  version: z.literal(2),
  authority: AuthoritySchema.omit({ kind: true, endpoint: true })
    .extend({
      kind: lowerEnum(AUTHORITY_KINDS_V2).optional(),
      endpoint: url.refine((value) => value !== "local", "name it: kind demo").optional(),
    })
    .optional(),
  identity: z
    .strictObject({
      required: z.boolean(),
      issuers: z
        .array(
          z.strictObject({
            issuer: z.string().trim().min(1).max(500),
            audience: z.string().trim().min(1).max(500),
            jwksFile: z.string().trim().min(1).max(500).optional(),
            jwksUrl: url.optional(),
            agentClaim: z
              .string()
              .trim()
              .min(1)
              .max(200)
              .regex(/^[^\s"\\]+$/)
              .optional(),
            agentToken: z
              .strictObject({
                claim: z.string().trim().min(1).max(200),
                value: z.string().trim().min(1).max(200),
              })
              .optional(),
            clientClaim: z.string().trim().min(1).max(200).optional(),
            provider: z.enum(IDENTITY_PROVIDERS).optional(),
          }),
        )
        .min(1)
        .max(10)
        .optional(),
      agents: z.string().trim().regex(/^\//, "an absolute path").max(500).optional(),
    })
    .optional(),
  /** Read by `agentsafe intercept` alone: what it presents to each host it governs. */
  intercept: z
    .strictObject({
      hosts: z
        .record(z.string().min(1).max(253), InterceptHostSchema)
        .refine((hosts) => Object.keys(hosts).length <= 100, "at most 100 hosts"),
    })
    .optional(),
});

export type IdentitySection = NonNullable<z.infer<typeof GatewayFileV2Schema>["identity"]>;
