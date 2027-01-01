// What the live identity checks share: settings kept outside the repository, a stand-in upstream, the built
// gateway in front of it, and results that never hold a token, an id or a secret.
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = dirname(dirname(dirname(fileURLToPath(import.meta.url))));
const HOST = "127.0.0.1";

export function fail(text) {
  console.error(text);
  process.exit(2);
}

/** The settings file, and every file it names: absolute, and outside the repository. */
export function readSettings(path, usage) {
  if (path === undefined) fail(usage);
  const outside = (file) => relative(realpathSync(ROOT), realpathSync(file)).startsWith("..");
  if (!isAbsolute(path) || !outside(path)) {
    fail("The settings file is an absolute path outside the repository.");
  }
  const settings = JSON.parse(readFileSync(path, "utf8"));
  for (const [section, values] of Object.entries(settings)) {
    if (typeof values !== "object" || values === null) continue;
    for (const [name, file] of Object.entries(values)) {
      if (name.endsWith("File") && !(isAbsolute(file) && outside(file))) {
        fail(`${section}.${name}: an absolute path outside the repository`);
      }
    }
  }
  return settings;
}

export const secret = (file) => readFileSync(file, "utf8").trim();
export const claimsOf = (token) =>
  JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString());

/** Asks until a person has signed in, or the code runs out. `ask` is one request for the token. */
export async function afterSignIn(started, ask) {
  const until = Date.now() + started.expires_in * 1_000;
  while (Date.now() < until) {
    await new Promise((resolve) => setTimeout(resolve, (started.interval ?? 5) * 1_000));
    const body = await ask();
    if (typeof body.access_token === "string") return body.access_token;
    if (!["authorization_pending", "slow_down"].includes(body.error)) {
      throw new Error(String(body.error ?? "refused"));
    }
  }
  throw new Error("nobody signed in");
}

/** Whether the person's token is made for the gateway. One for a planner's own API is not sent to it. */
export const isPersonForGateway = ({ audience, signIn }) =>
  signIn !== undefined && (signIn.audience ?? audience) === audience;

export const admitted = ({ status, sent }) => status === 201 && sent.length === 1;
export const why = ({ status, codes }) => `${status} ${codes}`.trim();

export class LiveGateway {
  results = [];
  seen = [];
  directory = mkdtempSync(join(tmpdir(), "identity-live-"));
  agentsFile = join(this.directory, "agents.json");

  async start() {
    this.upstream = createServer((request, response) => {
      request.resume();
      request.on("end", () => {
        this.seen.push(request.headers.authorization ?? null);
        response.writeHead(201, { "content-type": "application/json" }).end('{"ok":true}');
      });
    });
    await new Promise((resolve) => this.upstream.listen(0, HOST, resolve));
  }

  record(name, passed, detail = "") {
    this.results.push(passed);
    console.log(`${passed ? "PASS" : "FAIL"}  ${name}${detail === "" ? "" : `: ${detail}`}`);
  }

  /** A token, and which claims it has; null, and a failure, when there is none. */
  async obtain(name, get, describe = () => "") {
    try {
      const token = await get();
      const claims = claimsOf(token);
      const minutes = Math.round((claims.exp - claims.iat) / 60);
      console.log(`\n${name}: ${describe(claims)}lives ${minutes} minutes`);
      console.log(`  claims: ${Object.keys(claims).sort().join(" ")}`);
      return token;
    } catch (error) {
      this.record(name, false, `no token. ${error.message}`);
      return null;
    }
  }

  /** The agents file: each agent's id, how its tokens name it, and what differs from active and allowed all. */
  writeAgents(issuer, agents) {
    writeFileSync(
      this.agentsFile,
      JSON.stringify({
        version: "agent-safe.agents/1",
        agents: agents.map(({ id, names, status = "active", actions = ["*"] }) => ({
          id,
          owner: "live-check",
          tokens: names.map((name) => ({ issuer, ...name })),
          allowed_actions: actions,
          status,
        })),
      }),
    );
  }

  /** The built command in front of the stand-in, for as long as `use` takes. */
  async run(name, { issuer, gateway = {} }, use) {
    const config = join(this.directory, "gateway.json");
    writeFileSync(
      config,
      JSON.stringify({
        version: 2,
        gateway: { upstream: `http://${HOST}:${this.upstream.address().port}`, ...gateway },
        authority: { kind: "demo", mode: "enforcement" },
        identity: { required: true, issuers: [issuer], agents: this.agentsFile },
        interception: {
          routes: [{ path: "/payments", action: "payment.create", methods: ["POST"] }],
        },
      }),
    );
    const port = await new Promise((resolve) => {
      const probe = createServer().listen(0, HOST, () => {
        const { port: free } = probe.address();
        probe.close(() => resolve(free));
      });
    });
    const child = spawn(
      process.execPath,
      [join(ROOT, "packages/agentsafe/dist/Cli.js"), "proxy", "--config", config, "--port", port],
      {
        env: {
          PATH: process.env.PATH,
          HOME: this.directory,
          // For an issuer whose certificate is your own authority's.
          ...(process.env.NODE_EXTRA_CA_CERTS === undefined
            ? {}
            : { NODE_EXTRA_CA_CERTS: process.env.NODE_EXTRA_CA_CERTS }),
        },
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    let said = "";
    for (const stream of [child.stdout, child.stderr]) stream.on("data", (text) => (said += text));
    const send = async (token) => {
      const before = this.seen.length;
      const response = await fetch(`http://${HOST}:${port}/payments`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...(token === null ? {} : { "agentsafe-agent-token": token }),
        },
        body: JSON.stringify({ amount_minor: 500, currency: "USD" }),
      });
      const body = await response.json();
      return {
        status: response.status,
        codes: (body.reason_codes ?? []).join(" "),
        sent: this.seen.slice(before),
      };
    };
    try {
      for (let attempt = 0; ; attempt += 1) {
        try {
          await send(null);
          break;
        } catch {
          if (child.exitCode !== null || attempt === 50) throw new Error(said.trim().slice(-400));
          await new Promise((resolve) => setTimeout(resolve, 200));
        }
      }
      await use(send);
    } catch (error) {
      this.record(name, false, error.message);
    } finally {
      child.kill("SIGTERM");
      if (child.exitCode === null) await new Promise((resolve) => child.once("exit", resolve));
    }
  }

  /** Stops everything, and the exit code: 0 when something was checked and all of it passed. */
  finish() {
    this.upstream.close();
    this.upstream.closeAllConnections();
    rmSync(this.directory, { recursive: true, force: true });
    return this.results.length > 0 && this.results.every(Boolean) ? 0 : 1;
  }
}
