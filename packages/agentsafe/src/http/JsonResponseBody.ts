/** JSON Unicode escapes keep markup delimiters out of the wire representation. */
export class JsonResponseBody {
  public static encode(body: unknown): string | undefined {
    return JSON.stringify(body)
      ?.replace(/</g, "\\u003c")
      .replace(/>/g, "\\u003e")
      .replace(/&/g, "\\u0026");
  }
}
