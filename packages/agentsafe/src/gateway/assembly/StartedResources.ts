/**
 * What an assembly has opened so far. A gateway that is then refused has no
 * `close` to call, so what was started for it is stopped here: the last
 * opened first, and each one whether or not another fails.
 */
export class StartedResources {
  private readonly stops: (() => void | Promise<void>)[] = [];

  public add(stop: () => void | Promise<void>): void {
    this.stops.push(stop);
  }

  public async stopAll(): Promise<void> {
    for (const stop of this.stops.splice(0).reverse()) {
      try {
        await stop();
      } catch {
        // Why the gateway was refused is what its operator needs to hear.
      }
    }
  }
}
