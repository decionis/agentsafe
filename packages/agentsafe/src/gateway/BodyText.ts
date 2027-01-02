import type { JsonValue } from "@decionis/agent-safe-pipeline";
import type { InterceptedRequest } from "./InterceptedRequest.js";
import { repeatsName } from "./JsonText.js";

/** What says how a body is to be read: its bytes, and the headers the upstream will be sent. */
export type ReadableRequest = Pick<InterceptedRequest, "body" | "headers">;

/** JSON, as one well-formed type says it: a parameter comes after a semicolon. */
const JSON_TYPE = /^\s*(?:application|text)\/(?:(?:[\w.+-]+\+)?json|x-amz-json-1\.[01])\s*(?:;|$)/i;
const CHARSET = /;\s*charset[*\d]*\s*=\s*"?([^\s";,]*)/gi;
const UTF8 = new Set(["utf-8", "utf8"]);
/** Charsets that agree with UTF-8 on plain ASCII, and on nothing else. */
const ASCII_ALIKE = new Set(["us-ascii", "ascii", "iso-8859-1", "latin1", "windows-1252"]);
// eslint-disable-next-line no-control-regex
const ONLY_ASCII = /^[\x01-\x7f]*$/;

/**
 * The body's type, as the upstream learns it. One that `Connection` names is
 * taken off on the way, so the upstream reads the body without it.
 */
export function bodyType({ headers }: Pick<InterceptedRequest, "headers">): string {
  const dropped = (headers["connection"] ?? "").toLowerCase().split(",");
  if (dropped.some((name) => name.trim() === "content-type")) return "";
  return headers["content-type"] ?? "";
}

/** Whether the upstream is told the body is JSON: the one test policy, the profile and payment facts share. */
export function isJson(request: Pick<InterceptedRequest, "headers">): boolean {
  return JSON_TYPE.test(bodyType(request));
}

/** Whether every charset these types name reads this text as UTF-8 does. The text is read once, however many there are. */
export function charsetsAgree(types: Iterable<string>, text: string): boolean {
  const named = new Set<string>();
  for (const type of types) {
    for (const [, name] of type.matchAll(CHARSET)) named.add(name!.toLowerCase());
  }
  const others = [...named].filter((charset) => !UTF8.has(charset));
  return (
    others.every((charset) => ASCII_ALIKE.has(charset)) &&
    (others.length === 0 || ONLY_ASCII.test(text))
  );
}

/**
 * A body as text, or null when it cannot be read as the upstream would read
 * it: it is compressed, in a charset that is not UTF-8, or not text. A byte
 * order mark is left out, as readers of JSON leave it out.
 */
export function bodyText(request: ReadableRequest): string | null {
  const encoding = (request.headers["content-encoding"] ?? "").trim().toLowerCase();
  if (encoding !== "" && encoding !== "identity") return null;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(request.body);
  } catch {
    return null;
  }
  // Text has no NUL. UTF-16 that did not say so is full of them.
  if (text.includes("\u0000")) return null;
  return charsetsAgree([request.headers["content-type"] ?? ""], text) ? text : null;
}

/**
 * The JSON of a body that says it is JSON, for policy, the API profile and payment facts alike,
 * so that none of them reads what another does not. Undefined when it cannot
 * be read, or names a field twice: then no one value is the body's.
 */
export function jsonBody(request: ReadableRequest): JsonValue | undefined {
  const text = request.body.length === 0 || !isJson(request) ? null : bodyText(request);
  if (text === null) return undefined;
  try {
    const value = JSON.parse(text) as JsonValue;
    return repeatsName(request.body) ? undefined : value;
  } catch {
    return undefined;
  }
}
