/**
 * The most nested `act` levels a token may carry: the four links a delegated
 * grant chain may have (draft-jejelowo-oauth-delegated-grant-chains §4). A
 * deeper chain refuses the token rather than state part of it.
 */
export const MAX_ACTOR_CHAIN = 4;

export interface Actor {
  readonly sub: string;
  /** Who named it, when the level says; the token's own issuer otherwise. */
  readonly iss: unknown;
  /** The client the actor used, where the provider names it beside an agent's own id. */
  readonly clientId: unknown;
}

/**
 * The actors of RFC 8693 §4.1, outermost first: the outermost `act`'s `sub`
 * is the one acting now, and each `act` nested in it names the one before.
 * Every level must be an object with a `sub` of 1 to 200 characters, and
 * there may be at most {@link MAX_ACTOR_CHAIN}. Null otherwise: a delegation
 * that cannot be read whole is not one to act on.
 */
export function actorChain(act: unknown): readonly [Actor, ...Actor[]] | null {
  const chain: Actor[] = [];
  let level: unknown = act;
  do {
    if (chain.length === MAX_ACTOR_CHAIN || typeof level !== "object" || level === null)
      return null;
    const { sub, iss, client_id: clientId, act: before } = level as Record<string, unknown>;
    if (typeof sub !== "string" || sub.length === 0 || sub.length > 200) return null;
    chain.push({ sub, iss, clientId });
    level = before;
  } while (level !== undefined);
  return chain as [Actor, ...Actor[]];
}
