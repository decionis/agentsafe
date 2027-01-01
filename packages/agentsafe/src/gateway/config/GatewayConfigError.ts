/** A refusal to start that names the setting and never its value. */
export class GatewayConfigError extends Error {
  public constructor(
    public readonly code: string,
    public readonly setting: string,
    public readonly detail: string | null = null,
  ) {
    super(`${code}: ${setting}${detail === null ? "" : ` (${detail})`}`);
    this.name = "GatewayConfigError";
  }
}
