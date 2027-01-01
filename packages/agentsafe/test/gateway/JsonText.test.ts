import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { LOCAL_AUTHORITY_API_KEY, LocalAuthority } from "@decionis/agent-safe-pipeline/testing";
import { jsonBody } from "../../src/gateway/BodyText.js";
import { Gateway } from "../../src/gateway/Gateway.js";
import type { InterceptedRequest } from "../../src/gateway/InterceptedRequest.js";
import { repeatsName, scanJson } from "../../src/gateway/JsonText.js";
import { collectedIo, testConfig, UpstreamDouble } from "../support/GatewayHarness.js";

describe("a name given twice", () => {
  it.each([
    '{"amount":900,"amount":1}',
    '{"amount":900,"am\\u006funt":1}',
    '\uFEFF {"a":[{"b":1},{"b":1,"c":{},"b":2}]}',
    '{"a":{"x":1},"b":"\\"","a":2}',
    '{"":1,"":2}',
    '{"__proto__":1,"__proto__":2}',
  ])("is found in %s", (text) => {
    expect(repeatsName(Buffer.from(text))).toBe(true);
  });

  it.each([
    '{"a":1,"b":{"a":2},"c":[{"a":3},{"a":4}]}',
    '{"a":"a","b":"a","c":["a","a"]}',
    '{"a":"{\\"a\\":1,\\"a\\":2}"}',
    '{"a\\\\":1,"a":2}',
    '{"a":1,"A":2}',
    '["a","a"]',
    '{"a":1,"a":2',
    "a=1&a=2",
    '"a"',
    "",
  ])("is not seen in %s", (text) => {
    expect(repeatsName(Buffer.from(text))).toBe(false);
  });

  it("is found in random JSON exactly when it is there, with every string", () => {
    let seed = 7;
    const next = (below: number) => (seed = (seed * 48_271) % 2_147_483_647) % below;
    const words = ["a", "b", "\\", '"', "{", "}", "[", ",", ":", "\u2028", "é", ""];
    for (let round = 0; round < 3_000; round += 1) {
      const strings: string[] = [];
      let repeated = false;
      const write = (depth: number): string => {
        const kind = next(depth > 4 ? 3 : 5);
        if (kind === 0) return String(next(100));
        if (kind === 1) return ["true", "null", "-1.5e3"][next(3)]!;
        if (kind === 2) {
          const word = words[next(words.length)]!;
          strings.push(word);
          return JSON.stringify(word);
        }
        const size = next(4);
        if (kind === 3) return `[${Array.from({ length: size }, () => write(depth + 1)).join()}]`;
        const names = Array.from({ length: size }, () => words[next(words.length)]!);
        if (new Set(names).size < size) repeated = true;
        const members = names.map((name) => `${JSON.stringify(name)} : ${write(depth + 1)}`);
        return `{ ${members.join(" , ")} }`;
      };
      const text = write(0);
      const seen: string[] = [];
      const note = (value: string, isName: boolean) => isName || seen.push(value);
      expect(scanJson(text, note).repeated, text).toBe(repeated);
      expect(seen, text).toEqual(strings);
    }
  });
});

describe("a gateway given a body that names a field twice", () => {
  const upstream = new UpstreamDouble();
  const asked: unknown[] = [];
  const authority = new LocalAuthority({
    policy: (request) => {
      asked.push(request);
      return "ALLOW";
    },
  });
  const gateways: Gateway[] = [];

  beforeAll(async () => {
    await upstream.start();
    await authority.start();
  });
  afterAll(async () => {
    for (const gateway of gateways) await gateway.close();
    await authority.stop();
    await upstream.stop();
  });

  async function create(mode: "enforcement" | "shadow"): Promise<Gateway> {
    const env = {
      DECIONIS_API_KEY: LOCAL_AUTHORITY_API_KEY,
      DECIONIS_ALLOW_INSECURE_LOOPBACK: "true",
      DECIONIS_TENANT_ID: "00000000-0000-4000-8000-000000000009",
      DECIONIS_API_URL: authority.baseUrl,
      AGENTSAFE_MODE: mode,
    };
    const config = testConfig(upstream.baseUrl, { env });
    const gateway = await Gateway.create(config, { env, io: collectedIo(), version: "9.9.9" });
    gateways.push(gateway);
    return gateway;
  }

  const request = (body: string, type = "application/json"): InterceptedRequest => ({
    method: "POST",
    path: "/refunds",
    search: "",
    headers: { host: "gateway.example", "content-type": type },
    body: Buffer.from(body),
    remoteAddress: "127.0.0.1",
    encrypted: false,
  });

  it("refuses it before policy is asked, whatever its type says", async () => {
    const gateway = await create("enforcement");
    for (const type of ["application/json", "text/plain"]) {
      const answer = await gateway.govern(request('{"amount":900,"amount":1}', type), "http.post");
      expect(answer.status).toBe(400);
      expect(String(answer.body)).toContain("BODY_FIELD_REPEATED");
    }
    expect(asked).toHaveLength(0);
    expect(upstream.seen).toHaveLength(0);
    expect((await gateway.govern(request('{"amount":1}'), "http.post")).status).toBe(201);
    expect(asked).toHaveLength(1);
  });

  it("forwards it in shadow, which refuses nothing", async () => {
    const before = upstream.seen.length;
    const gateway = await create("shadow");
    const answer = await gateway.govern(request('{"amount":900,"amount":1}'), "http.post");
    expect(answer.status).toBe(201);
    expect(upstream.seen).toHaveLength(before + 1);
  });

  it("shows policy no body it would read otherwise than the upstream", async () => {
    const gateway = await create("enforcement");
    const shown = async (body: string | Buffer, type: string) => {
      const answer = await gateway.govern(
        {
          ...request(""),
          body: Buffer.from(body),
          headers: { host: "gateway.example", "content-type": type },
        },
        "http.post",
      );
      expect(answer.status).toBe(201);
      return JSON.stringify(asked.at(-1));
    };
    const utf7 = await shown('{"amount":1,"+AGE-mount":900}', "application/json; charset=utf-7");
    expect(utf7).toContain('"body_embedded":false');
    expect(utf7).not.toContain('"amount"');
    const invalid = Buffer.concat([Buffer.from('{"to":"'), Buffer.from([0xe9]), Buffer.from('"}')]);
    expect(await shown(invalid, "application/json")).toContain('"body_embedded":false');
    expect(await shown('\uFEFF{"amount":7}', "application/json")).toContain('"amount":7');
    const untyped = { ...request('{"amount":7}').headers, connection: "content-type" };
    await gateway.govern({ ...request('{"amount":7}'), headers: untyped }, "http.post");
    expect(JSON.stringify(asked.at(-1))).toContain('"body_embedded":false');
    expect(JSON.stringify(asked.at(-1))).toContain('"content_type":null');
  });
});

describe("the JSON of a body", () => {
  const read = (body: string, headers: Record<string, string> = {}) =>
    jsonBody({
      body: Buffer.from(body),
      headers: { "content-type": "application/json", ...headers },
    });
  const typed = (charset: string) => ({ "content-type": `application/json; charset=${charset}` });

  it("is read once for policy, the profile and payment facts", () => {
    expect(read('{"a":1}')).toEqual({ a: 1 });
    expect(read('\uFEFF{"a":1}', typed("UTF-8"))).toEqual({ a: 1 });
    expect(read('{"a":1}', typed('"iso-8859-1"'))).toEqual({ a: 1 });
    expect(read('{"a":1}', { "content-encoding": "identity" })).toEqual({ a: 1 });
  });

  it("is there only when the upstream is told it is JSON", () => {
    for (const type of [
      "application/vnd.acme+json",
      "application/x-amz-json-1.1",
      "text/json; a=b",
      " Application/JSON ;charset=utf-8",
    ]) {
      expect(read('{"a":1}', { "content-type": type }), type).toEqual({ a: 1 });
    }
    for (const type of [
      "text/plain",
      "",
      "application/json charset=utf-7",
      "application/json, text/plain",
      "a/b; x=json",
    ]) {
      expect(read('{"a":1}', { "content-type": type }), type).toBeUndefined();
    }
    expect(read('{"a":1}', { connection: "close, Content-Type" })).toBeUndefined();
  });

  it("is nothing when the body can be read another way, or not at all", () => {
    expect(read("")).toBeUndefined();
    expect(read("{")).toBeUndefined();
    expect(read('{"a":1,"a":2}')).toBeUndefined();
    expect(read('{"a":1}', typed("utf-7"))).toBeUndefined();
    expect(read('{"a":1}', typed(""))).toBeUndefined();
    expect(read('{"a":1}', typed("utf-8; charset=utf-16"))).toBeUndefined();
    expect(read('{"a":"é"}', typed("iso-8859-1"))).toBeUndefined();
    expect(read('{"a":1}', { "content-encoding": "gzip" })).toBeUndefined();
  });
});
