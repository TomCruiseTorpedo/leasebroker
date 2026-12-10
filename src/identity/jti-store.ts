/**
 * Replay protection for Workload Authorization Grants.
 *
 * A WAG is a bearer assertion: whoever holds it can present it until it
 * expires. Rejecting a `jti` that was already accepted bounds what a stolen
 * grant is worth. The draft leaves this optional; leasebroker requires it.
 *
 * `jti` values are only meaningful inside the registration that matched them
 * (two WIdPs can issue the same `jti`), so entries are keyed per registration.
 * Each entry is kept until its grant could no longer be accepted anyway
 * (`exp` plus the clock skew), then pruned.
 */

/** Replay store contract: one entry per accepted (registration, jti). */
export interface JtiStore {
  /** True when this (registration, jti) was already accepted and has not been pruned. */
  has(registrationId: string, jti: string): boolean;
  /** Record an accepted grant; keep it until `keepUntilSec` (Unix seconds). */
  add(registrationId: string, jti: string, keepUntilSec: number): void;
  /** Drop entries whose keep-until time has passed. */
  prune(nowSec: number): void;
}

/** Serialized shape of the store, as written to `wag-jti.json`. */
export type StoredJti = Record<string, number>;

/** NUL cannot appear in a registration id (see the id pattern), so the key is unambiguous. */
function key(registrationId: string, jti: string): string {
  return `${registrationId}\u0000${jti}`;
}

export class InMemoryJtiStore implements JtiStore {
  readonly #entries = new Map<string, number>();

  has(registrationId: string, jti: string): boolean {
    return this.#entries.has(key(registrationId, jti));
  }

  add(registrationId: string, jti: string, keepUntilSec: number): void {
    const k = key(registrationId, jti);
    const existing = this.#entries.get(k);
    this.#entries.set(k, existing === undefined ? keepUntilSec : Math.max(existing, keepUntilSec));
  }

  prune(nowSec: number): void {
    for (const [k, until] of this.#entries) {
      if (until < nowSec) this.#entries.delete(k);
    }
  }

  get size(): number {
    return this.#entries.size;
  }

  toJSON(): StoredJti {
    return Object.fromEntries(this.#entries);
  }

  /**
   * Rebuild from stored data. Malformed entries are skipped, never thrown on:
   * a replay store that refused to load would block every request, and one
   * that loaded nothing would only weaken replay protection for grants that
   * expire within minutes. Skipping keeps the good entries.
   */
  static fromJSON(data: unknown): InMemoryJtiStore {
    const store = new InMemoryJtiStore();
    if (typeof data !== 'object' || data === null || Array.isArray(data)) return store;
    for (const [k, until] of Object.entries(data as Record<string, unknown>)) {
      if (typeof until === 'number' && Number.isFinite(until) && k.includes('\u0000')) {
        store.#entries.set(k, until);
      }
    }
    return store;
  }
}
