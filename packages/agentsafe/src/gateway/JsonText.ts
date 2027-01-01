/**
 * What `JSON.parse` does not say about a text: that an object gives one name
 * twice, and every string it holds, names and the values a repeated name hides included.
 *
 * A parser keeps one value of a repeated name, and which one is its own
 * choice. The gateway forwards the bytes, so what policy read and what the
 * upstream reads can differ. The text is read once, without recursion, and
 * has to be valid JSON: `JSON.parse` has accepted it.
 */
export function scanJson(
  text: string,
  onString: (value: string, isName: boolean) => void = () => undefined,
): { readonly repeated: boolean } {
  /** The names each open object has given; null for an array. */
  const open: (Set<string> | null)[] = [];
  let repeated = false;
  let isName = false;
  for (let at = 0; at < text.length; at += 1) {
    const char = text[at];
    if (char === '"') {
      const start = at;
      for (at += 1; text[at] !== '"'; at += 1) if (text[at] === "\\") at += 1;
      const raw = text.slice(start, at + 1);
      const value = raw.includes("\\") ? (JSON.parse(raw) as string) : raw.slice(1, -1);
      if (isName) {
        const names = open.at(-1);
        if (names?.has(value) === true) repeated = true;
        names?.add(value);
      }
      onString(value, isName);
    } else if (char === "{" || char === "[") {
      open.push(char === "{" ? new Set() : null);
      isName = char === "{";
    } else if (char === "}" || char === "]") {
      open.pop();
    } else if (char === ":") {
      isName = false;
    } else if (char === ",") {
      isName = open.at(-1) !== null;
    }
  }
  return { repeated };
}

/** Whether a body is JSON that gives one name twice in an object, whatever its type says it is. */
export function repeatsName(body: Buffer): boolean {
  const known = repeats.get(body);
  if (known !== undefined) return known;
  const answer = readRepeats(body);
  repeats.set(body, answer);
  return answer;
}

/** Asked more than once about one request, of a body that can be long. */
const repeats = new WeakMap<Buffer, boolean>();

function readRepeats(body: Buffer): boolean {
  const text = body.toString("utf8");
  if (!/^\s*[[{]/.test(text)) return false;
  const json = text.replace(/^\uFEFF/, "");
  try {
    JSON.parse(json);
  } catch {
    return false;
  }
  return scanJson(json).repeated;
}
