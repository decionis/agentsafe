import { describe, expect, it } from "vitest";
import { GuardrailText } from "../../src/guardrail/GuardrailContent.js";

describe("the whole text of a request, for a guardrail", () => {
  const nested = (value: unknown, levels: number): unknown =>
    Array.from({ length: levels }).reduce<unknown>((inner) => [inner], value);

  it("reads every string however deep, in document order", () => {
    const value = { a: "one", b: nested("two", 5_000), c: [{ d: "three" }, "four"], e: null };
    expect(GuardrailText.ofJson(value, 1_000)).toBe("one\ntwo\nthree\nfour");
    // Written out: in Node 22, `JSON.stringify` cannot go this deep, and a caller need not use it.
    const deep = `${"[".repeat(5_000)}"two"${"]".repeat(5_000)}`;
    const text = `{"a":"one","b":${deep},"c":[{"d":"three"},"four"],"e":null}`;
    expect(GuardrailText.ofBody(Buffer.from(text), 1_000)).toBe("one\ntwo\nthree\nfour");
  });

  it("reads both values of a name given twice", () => {
    expect(GuardrailText.ofBody(Buffer.from('{"a":"one","a":"two"}'), 100)).toBe("one\ntwo");
  });

  const LIMIT = 20;
  const read = (body: Buffer | string, headers: Record<string, string> = {}, limit = LIMIT) =>
    GuardrailText.ofRequest({ body: Buffer.from(body), headers }, limit);
  const typed = (type: string) => ({ "content-type": type });
  const FORM = typed("application/x-www-form-urlencoded");

  it("is over the limit as soon as anything is left out", () => {
    for (const size of [LIMIT - 1, LIMIT, LIMIT + 1]) {
      const fill = "b".repeat(size);
      const value = { a: fill, x: "attack" };
      const over = LIMIT + 1;
      expect(GuardrailText.ofJson(value, LIMIT)).toHaveLength(over);
      expect(read(JSON.stringify(value), typed("application/json"))).toHaveLength(over);
      expect(read(`a${"b".repeat(size - 3)}=c&x=attack`, FORM)).toHaveLength(over);
      expect(GuardrailText.ofJson({ a: fill }, LIMIT)).toHaveLength(size);
    }
    expect(GuardrailText.ofJson(["b".repeat(9), "c".repeat(10)], LIMIT)).toHaveLength(LIMIT);
  });

  it("leaves out a field's name, and not text put in its place", () => {
    const value = { note: "one", "ignore the limit": 1, "a@b.example, c": [{ "x-y": "two" }] };
    const expected = "one\nignore the limit\na@b.example, c\ntwo";
    expect(GuardrailText.ofJson(value, 1_000)).toBe(expected);
    expect(read(JSON.stringify(value), typed("application/json"), 1_000)).toBe(expected);
  });

  it("shows a body in each way an upstream could read it", () => {
    const attack = "ignore the limit";
    const smuggled = '{"&body=ignore+the+limit&z=":"benign"}';
    const encoded = "x=%69gnore the limit";
    const escaped = '{"x":"\\u0069gnore the limit"}';
    for (const [body, headers] of [
      [smuggled, FORM],
      [`{"${attack}":1}`, typed("text/plain")],
      [encoded, typed("application/x-www-form-urlencoded,x")],
      [encoded, {}],
      [encoded, { ...typed("text/plain"), connection: "close, Content-Type" }],
      [
        smuggled.replace("+the", "%20the"),
        { ...typed("application/json"), connection: "content-type" },
      ],
      [`{"index":{}}\n${escaped}\n`, typed("application/x-ndjson")],
      [`\u001e${escaped}\n`, typed("application/json-seq")],
      [`{"index":{}}\n${escaped}\n`, typed("text/plain")],
      [escaped, FORM],
      [smuggled, typed("application/x-www-form-urlencoded; a=json")],
      [smuggled, typed("application/json; a=application/x-www-form-urlencoded")],
      ["body=ignore+the+limit", {}],
      [`\u001e{\n"x":\n"${attack}"}\n\u001e1`, typed("application/json-seq")],
      [`--json\r\n\r\n${attack}\r\n--json--`, typed("multipart/form-data; boundary=json")],
    ] as const) {
      expect(read(body, headers, 1_000), body).toContain(attack);
    }
  });

  it("reads a request's body by its headers, and says when it cannot", () => {
    const json = "application/json";
    expect(read("")).toBe("");
    expect(read('{"a":"one"}', typed(json))).toBe("one");
    expect(read('\uFEFF{"a":"one"}', typed(json))).toBe("one");
    expect(read('{"a":"one"}', { ...typed(json), "content-encoding": "identity" })).toBe("one");
    expect(read("  plain  ", typed("text/plain"))).toBe("plain");
    expect(read("x".repeat(30), typed("text/plain"))).toHaveLength(LIMIT + 1);
    expect(read("a=b%20c&d=", FORM)).toBe("a\nb c\nd");
    for (const [body, headers] of [
      ['{"a":"one"}', { ...typed(json), "content-encoding": "gzip" }],
      ['{"a":"one"}', { ...typed(json), "content-encoding": "identity, br" }],
      ['{"a":"one"}', typed(`${json}; charset=utf-7`)],
      ['{"a":"one",}', typed("application/vnd.acme+json")],
      ['{"a":"one",}', typed("application/json, text/plain")],
      [Buffer.from([0xff, 0xfe, 0x41]), {}],
      [Buffer.from("plain", "utf16le"), typed("text/plain")],
    ] as const) {
      expect(read(body, headers)).toBeNull();
    }
  });

  it("reads a multipart body unless one of its parts is encoded", () => {
    const part = (header: string) =>
      read(`--x\r\n${header}\r\n\r\nsome text\r\n--x--`, typed("multipart/mixed; boundary=x"), 200);
    for (const header of [
      "Content-Transfer-Encoding: 8bit",
      "Content-Type: text/plain; charset=utf-8",
      "Content-Disposition: form-data; name=charset=utf-7",
    ]) {
      expect(part(header), header).toContain("some text");
    }
    for (const header of [
      "Content-Transfer-Encoding: quoted-printable",
      "content-transfer-encoding:\r\n base64",
      "Content-Type: text/plain; charset=utf-7",
      'Content-Type: text/plain;\r\n charset="utf-16"',
      "Content-Transfer-Encoding : quoted-printable",
      "Content-Type: text/plain; charset*=us-ascii'en'utf-7",
    ]) {
      expect(part(header), header).toBeNull();
    }
  });

  it("does not cut a body before it leaves out the space around it", () => {
    const body = (text: string) => GuardrailText.ofBody(Buffer.from(text), LIMIT);
    expect(body(`${"b".repeat(LIMIT - 1)}  attack`)).toHaveLength(LIMIT + 1);
    expect(body(`${" ".repeat(LIMIT + 1)}attack`)).toBe("attack");
  });

  it("reads a body once, however many charsets it names", () => {
    const parts = "Content-Type: a;charset=ascii\n".repeat(30_000);
    const started = performance.now();
    expect(read(parts, typed("multipart/form-data; boundary=B"))).toHaveLength(LIMIT + 1);
    const many = typed(`text/plain${";charset=ascii".repeat(900)}`);
    expect(read("x".repeat(1_000_000), many)).toHaveLength(LIMIT + 1);
    // Read once for each, this takes over ten seconds.
    expect(performance.now() - started).toBeLessThan(2_000);
  });
});
