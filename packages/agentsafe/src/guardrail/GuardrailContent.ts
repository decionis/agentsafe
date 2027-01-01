import { bodyText, bodyType, charsetsAgree, type ReadableRequest } from "../gateway/BodyText.js";
import { scanJson } from "../gateway/JsonText.js";

/** The media type alone. What comes after it, a boundary or a stray word, says nothing about the body. */
const MEDIA_TYPE = /^\s*([^\s;,]*)/;
const FORM = /x-www-form-urlencoded/i;
const PERCENT = /%[0-9a-f]{2}/i;
const PART_ENCODING = /^content-transfer-encoding[ \t]*:\s*([^\s;]*)/gim;
/** What writes a part as its plain text. */
const PLAIN_PARTS = new Set(["7bit", "8bit", "binary"]);
const PART_TYPE = /^content-type[ \t]*:[^\n]*(?:\n[ \t][^\n]*)*/gim;
/** A name an API gives a field. Anything else in a name's place is text someone wrote. */
const FIELD_NAME = /^[\w.$@:/-]{1,64}$/;
const ESCAPED = /\\u([0-9a-f]{4})/gi;

/** Collects text, one string per line, until it is over the limit. What is over it is never dropped in silence. */
class Lines {
  private readonly parts: string[] = [];
  private length = 0;

  public constructor(private readonly limit: number) {}

  public get isOver(): boolean {
    return this.length > this.limit;
  }

  public add(value: string): void {
    if (this.isOver || value.trim().length === 0) return;
    this.length += value.length + (this.parts.length > 0 ? 1 : 0);
    this.parts.push(value);
  }

  /** A name, when it is not one an API would give: it is the agent's text then. */
  public addName(name: string): void {
    if (!FIELD_NAME.test(name)) this.add(name);
  }

  public addJson(text: string): void {
    scanJson(text, (value, isName) => (isName ? this.addName(value) : this.add(value)));
  }

  public addForm(text: string): void {
    for (const [name, value] of new URLSearchParams(text)) {
      this.add(name);
      this.add(value);
    }
  }

  public text(): string {
    return cut(this.parts.join("\n"), this.limit);
  }
}

function cut(text: string, limit: number): string {
  return text.length > limit ? text.slice(0, limit + 1) : text;
}

function parses(text: string): boolean {
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}

/**
 * One JSON text, several with a record separator before each, or one on each
 * line, as JSON text sequences and NDJSON have them; null when it is none.
 */
function jsonTexts(text: string): readonly string[] | null {
  for (const separator of [null, "\u001e", /[\n\r]/]) {
    const texts = (separator === null ? [text] : text.split(separator)).filter(
      (part) => part.trim() !== "",
    );
    if (texts.every(parses)) return texts;
  }
  return null;
}

/** A form that did not say so, in a way its plain text does not show: escapes, or plus signs for spaces. */
function looksLikeForm(text: string): boolean {
  return PERCENT.test(text) || (text.includes("=") && text.includes("+"));
}

function hasEncodedPart(text: string): boolean {
  return (
    [...text.matchAll(PART_ENCODING)].some(([, name]) => !PLAIN_PARTS.has(name!.toLowerCase())) ||
    !charsetsAgree(text.match(PART_TYPE) ?? [], text)
  );
}

/**
 * The text a guardrail is asked about, taken from what an intent carries.
 *
 * Every string value of a JSON body or of tool arguments is inspected, in
 * document order, one per line and however deep: a prompt injection hides in
 * a nested field as easily as in a top-level one. A field's name is the API's,
 * not the agent's, and is left out unless it does not look like one. A body
 * that is not JSON is inspected as its text, so sending a payload as
 * something other than JSON does not skip the check.
 *
 * Collection stops past `limit`: the caller only needs to know the text is
 * over it, and reports that as `OVERSIZE` rather than inspecting a prefix an
 * attacker could pad past.
 */
export const GuardrailText = {
  ofJson(value: unknown, limit: number): string {
    const lines = new Lines(limit);
    // Without recursion, so nothing is too deep to be read. The next to read is the last.
    const waiting: { readonly node: unknown; readonly name?: string }[] = [{ node: value }];
    while (waiting.length > 0 && !lines.isOver) {
      const { node, name } = waiting.pop()!;
      if (name !== undefined) lines.addName(name);
      if (typeof node === "string") lines.add(node);
      else if (Array.isArray(node)) {
        for (let at = node.length - 1; at >= 0; at -= 1) waiting.push({ node: node[at] });
      } else if (node !== null && typeof node === "object") {
        for (const [key, item] of Object.entries(node).reverse()) {
          waiting.push({ node: item, name: key });
        }
      }
    }
    return lines.text();
  },

  /** A body without its headers. `ofRequest` reads one as the upstream will. */
  ofBody(body: Buffer, limit: number): string {
    const text = body.toString("utf8");
    if (!parses(text)) return cut(text.trim(), limit);
    const lines = new Lines(limit);
    lines.addJson(text);
    return lines.text();
  },

  /**
   * The text of a request's body; null when it cannot be read whole, which is
   * never a pass: it is compressed, in another charset or not text, or it
   * says it is JSON and is not.
   *
   * An upstream need not believe the type, and may not be sent one. So a body
   * is shown in each way it can be read, and not only as it says it is.
   */
  ofRequest(request: ReadableRequest, limit: number): string | null {
    if (request.body.byteLength === 0) return "";
    const text = bodyText(request);
    if (text === null) return null;
    const type = bodyType(request);
    const media = MEDIA_TYPE.exec(type)?.[1]?.toLowerCase() ?? "";
    const isForm = FORM.test(type);
    const lines = new Lines(limit);
    if (media.includes("json")) {
      const texts = jsonTexts(text);
      if (texts === null) return null;
      for (const json of texts) lines.addJson(json);
      if (isForm) lines.addForm(text);
      return lines.text();
    }
    if (media.startsWith("multipart/") && hasEncodedPart(text)) return null;
    if (!FORM.test(media)) lines.add(text.trim());
    if (isForm || looksLikeForm(text)) lines.addForm(text);
    if (parses(text)) lines.addJson(text);
    else {
      const unescaped = text.replace(ESCAPED, (_, code: string) =>
        String.fromCharCode(Number.parseInt(code, 16)),
      );
      if (unescaped !== text) lines.add(unescaped);
    }
    return lines.text();
  },
} as const;
