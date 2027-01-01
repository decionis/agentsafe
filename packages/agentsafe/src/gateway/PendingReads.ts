/** The reads and probes still waiting for their window or their answer; the stop waits for them. */
export class PendingReads {
  private readonly reads = new Set<Promise<void>>();

  public add(read: Promise<void>): void {
    this.reads.add(read);
  }

  public delete(read: Promise<void>): void {
    this.reads.delete(read);
  }

  /** Settles once every read under way now has, however each ends; never rejects. */
  public settled(): Promise<unknown> {
    return Promise.allSettled([...this.reads]);
  }
}
