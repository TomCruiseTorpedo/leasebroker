/**
 * Workload Authorization Grant verification.
 *
 * A WAG (draft-carleton-workload-authz-grant) is a short-lived JWT, header
 * `typ: oauth-wag+jwt`, signed by a Workload Identity Provider (WIdP) and
 * naming one agent in `sub`. This module checks one against the operator's
 * registrations and, only if every check passes, returns a {@link VerifiedAgent}
 * whose principal is `<registrationId>:<sub>`.
 *
 * Order matters and follows the draft's checks plus deployed issuers' guidance:
 *   1. read header and claims WITHOUT trusting them, only to pick a registration
 *   2. `typ` must be `oauth-wag+jwt` (RFC 7515 §4.1.9 comparison)
 *   3. exactly one registration matches (`iss` exact, plus its tenant claim)
 *   4. keys come ONLY from that registration — never from `jku`/`jwk`/`x5u`/`x5c`
 *      in the token (RFC 8725 §3.8, §3.10)
 *   5. `alg` allowed for the registration; 6. signature
 *   7. `aud` is this broker, as a string or a one-element array
 *   8. time: `exp`/`nbf`/`iat` within skew, and `exp - iat` under the cap
 *   9. `sub` and `jti` present; 10. `jti` not seen before (replay)
 *
 * Nothing in this file decides what an agent may DO. That stays with policy.
 */

import {
  createLocalJWKSet,
  createRemoteJWKSet,
  decodeJwt,
  decodeProtectedHeader,
  jwtVerify,
  type JWTVerifyGetKey,
  type JSONWebKeySet,
} from 'jose';

import type { AgentIdentity } from '../contract/index.js';
import { DEFAULT_ALLOWED_ALGS, type IdentityConfig, type WidpRegistration } from './config.js';
import type { JtiStore } from './jti-store.js';

/** The JWT `typ` a WAG must carry (draft §5.1, registered media type `application/oauth-wag+jwt`). */
export const WAG_TYP = 'oauth-wag+jwt';

/** Who has to act to fix a rejection: the operator of this broker, or the platform that issued the grant. */
export type WagActor = 'operator' | 'platform';

/** A refused grant. `code` uses OAuth's vocabulary so a future token endpoint can return it unchanged. */
export type WagRejection = {
  code: 'invalid_grant';
  actor: WagActor;
  reason: string;
};

/** An agent whose WAG passed every check. Only {@link verifyWag} creates these. */
export interface VerifiedAgent {
  /** `<registrationId>:<sub>` — the value used as `agentId` everywhere. */
  readonly principal: string;
  readonly identity: AgentIdentity;
  /** Grant expiry, Unix seconds. */
  readonly exp: number;
  /** Every claim of the grant, informational only (never `nickname` for decisions). */
  readonly claims: Readonly<Record<string, unknown>>;
}

export type VerifyWagResult = { ok: true; agent: VerifiedAgent } | { ok: false; rejection: WagRejection };

export interface VerifyWagOptions {
  /** Replay store; the accepted `jti` is recorded here. */
  jtiStore: JtiStore;
  /** Clock override, for tests. */
  now?: Date;
  /** Key resolver override per registration, for tests. Production resolves from the registration. */
  keyResolver?: (registration: WidpRegistration) => JWTVerifyGetKey;
  /** fetch override for issuer discovery, for tests. */
  fetchImpl?: typeof fetch;
}

/**
 * Objects returned by verifyWag. `Broker.request` accepts an identity only if it is in here, so
 * neither request JSON nor a programmatic caller can hand the broker a forged one.
 */
const VERIFIED = new WeakSet<object>();

/** True only for an object {@link verifyWag} returned. */
export function isVerifiedAgent(value: unknown): value is VerifiedAgent {
  return typeof value === 'object' && value !== null && VERIFIED.has(value);
}

/** How long a remote JWKS is reused, and the minimum gap between refetches on an unknown `kid`. */
const JWKS_CACHE_MAX_AGE_MS = 600_000;
const JWKS_REFETCH_COOLDOWN_MS = 30_000;
const NETWORK_TIMEOUT_MS = 5_000;

const resolverCache = new Map<string, JWTVerifyGetKey>();

function reject(actor: WagActor, reason: string): VerifyWagResult {
  return { ok: false, rejection: { code: 'invalid_grant', actor, reason } };
}

/** RFC 7515 §4.1.9: media types are case-insensitive and `application/` may be omitted. */
function normalizeTyp(typ: unknown): string | undefined {
  if (typeof typ !== 'string') return undefined;
  const lower = typ.toLowerCase();
  return lower.startsWith('application/') ? lower.slice('application/'.length) : lower;
}

async function discoverJwksUri(registration: WidpRegistration, fetchImpl: typeof fetch): Promise<URL> {
  const base = registration.issuer.replace(/\/+$/, '');
  const url = `${base}/.well-known/openid-configuration`;
  const res = await fetchImpl(url, { redirect: 'error', signal: AbortSignal.timeout(NETWORK_TIMEOUT_MS) });
  if (!res.ok) throw new Error(`discovery ${url} answered HTTP ${res.status}`);
  const doc = (await res.json()) as { issuer?: unknown; jwks_uri?: unknown };
  // RFC 8414 §3.3 / the draft: never use a metadata document whose issuer is not identical.
  if (doc.issuer !== registration.issuer) {
    throw new Error(`discovery document issuer ${JSON.stringify(doc.issuer)} is not the registered issuer`);
  }
  if (typeof doc.jwks_uri !== 'string') throw new Error('discovery document has no jwks_uri');
  const jwksUri = new URL(doc.jwks_uri);
  if (jwksUri.protocol !== 'https:') throw new Error('discovery jwks_uri must use https');
  return jwksUri;
}

function remoteSet(url: URL): JWTVerifyGetKey {
  return createRemoteJWKSet(url, {
    cacheMaxAge: JWKS_CACHE_MAX_AGE_MS,
    cooldownDuration: JWKS_REFETCH_COOLDOWN_MS,
    timeoutDuration: NETWORK_TIMEOUT_MS,
  });
}

/**
 * The key resolver for a registration, built once and reused (a remote set caches and rate-limits
 * refetches). An injected fetch bypasses the cache, so one caller's fetch is never reused for another.
 */
function resolverFor(registration: WidpRegistration, fetchImpl: typeof fetch | undefined): JWTVerifyGetKey {
  const cacheKey = JSON.stringify([registration.id, registration.issuer, registration.keys]);
  if (fetchImpl === undefined) {
    const cached = resolverCache.get(cacheKey);
    if (cached !== undefined) return cached;
  }
  const doFetch = fetchImpl ?? fetch;

  let resolver: JWTVerifyGetKey;
  const keys = registration.keys;
  if ('jwks' in keys) {
    resolver = createLocalJWKSet({ keys: keys.jwks } as unknown as JSONWebKeySet);
  } else if ('jwksUri' in keys) {
    resolver = remoteSet(new URL(keys.jwksUri));
  } else {
    let inner: Promise<JWTVerifyGetKey> | undefined;
    resolver = async (header, token) => {
      inner ??= discoverJwksUri(registration, doFetch)
        .then(remoteSet)
        .catch((err: unknown) => {
          inner = undefined; // retry discovery next time rather than caching a failure
          throw err;
        });
      return (await inner)(header, token);
    };
  }
  if (fetchImpl === undefined) resolverCache.set(cacheKey, resolver);
  return resolver;
}

/** Map a jose error to a rejection; key-source trouble is the operator's, everything else the platform's. */
function rejectionFromJose(err: unknown): VerifyWagResult {
  const code = (err as { code?: unknown }).code;
  const message = (err as Error).message ?? String(err);
  switch (code) {
    case 'ERR_JWT_EXPIRED':
      return reject('platform', 'grant has expired');
    case 'ERR_JWS_SIGNATURE_VERIFICATION_FAILED':
      return reject('platform', 'signature does not verify under the registered keys');
    case 'ERR_JOSE_ALG_NOT_ALLOWED':
      return reject('platform', `signing algorithm is not allowed for this registration (${message})`);
    case 'ERR_JWKS_NO_MATCHING_KEY':
      return reject('platform', 'no registered key matches the grant kid and alg');
    case 'ERR_JWKS_MULTIPLE_MATCHING_KEYS':
      return reject('operator', 'several registered keys match the grant kid; the key set is ambiguous');
    case 'ERR_JWT_CLAIM_VALIDATION_FAILED': {
      const claim = (err as { claim?: unknown }).claim;
      return reject('platform', `claim ${typeof claim === 'string' ? `'${claim}' ` : ''}failed validation (${message})`);
    }
    case 'ERR_JWKS_TIMEOUT':
      return reject('operator', 'timed out fetching the registration keys');
    default:
      if (typeof code === 'string' && code.startsWith('ERR_J')) {
        return reject('platform', `grant is not a valid JWT (${message})`);
      }
      return reject('operator', `could not obtain the registration keys (${message})`);
  }
}

/**
 * Verify a Workload Authorization Grant against the identity configuration.
 *
 * Records the grant's `jti` in `opts.jtiStore` on success, so a second
 * presentation of the same grant is refused. The caller persists the store.
 */
export async function verifyWag(
  token: string,
  cfg: IdentityConfig,
  opts: VerifyWagOptions,
): Promise<VerifyWagResult> {
  const now = opts.now ?? new Date();
  const nowSec = Math.floor(now.getTime() / 1000);

  if (typeof token !== 'string' || token.split('.').length !== 3) {
    return reject('platform', 'grant is not a compact JWS');
  }

  // 1. Unverified read, only to choose a registration. Nothing here is trusted yet.
  let header: ReturnType<typeof decodeProtectedHeader>;
  let unverified: Record<string, unknown>;
  try {
    header = decodeProtectedHeader(token);
    unverified = decodeJwt(token) as Record<string, unknown>;
  } catch {
    return reject('platform', 'grant header or claims are not valid JSON');
  }

  // 2. Explicit typing, so another JWT from the same issuer (an ID token, an ID-JAG) cannot pass as a grant.
  if (normalizeTyp(header.typ) !== WAG_TYP) {
    return reject('platform', `typ must be '${WAG_TYP}', got ${JSON.stringify(header.typ ?? null)}`);
  }

  // 3. Exactly one registration.
  const iss = unverified['iss'];
  const matches = cfg.registrations.filter(
    (r) =>
      r.issuer === iss &&
      (r.tenantClaim === undefined || unverified[r.tenantClaim.name] === r.tenantClaim.value),
  );
  if (matches.length === 0) {
    return reject('operator', `no registration trusts this grant (issuer ${JSON.stringify(iss ?? null)}, or its tenant claim does not match)`);
  }
  if (matches.length > 1) {
    return reject('operator', `grant matches ${matches.length} registrations; the identity configuration overlaps`);
  }
  const registration = matches[0]!;

  // 4-8 (signature, alg, aud, nbf, exp). Keys come only from the matched registration.
  const resolver = opts.keyResolver?.(registration) ?? resolverFor(registration, opts.fetchImpl);
  let payload: Record<string, unknown>;
  try {
    const verified = await jwtVerify(token, resolver, {
      algorithms: [...(registration.allowedAlgs ?? DEFAULT_ALLOWED_ALGS)],
      typ: WAG_TYP,
      issuer: registration.issuer,
      audience: cfg.audience,
      clockTolerance: cfg.clockSkewSec,
      requiredClaims: ['iss', 'sub', 'aud', 'exp', 'iat', 'jti'],
      currentDate: now,
    });
    payload = verified.payload as Record<string, unknown>;
  } catch (err) {
    return rejectionFromJose(err);
  }

  // 7 (strict half). jose accepts an aud array that CONTAINS us; the profile allows only us.
  const aud = payload['aud'];
  if (Array.isArray(aud) && aud.length !== 1) {
    return reject('platform', `aud must name only this broker, got ${aud.length} values`);
  }

  // 8 (lifetime). A grant valid for hours is a long-lived credential in disguise.
  const exp = payload['exp'] as number;
  const iat = payload['iat'] as number;
  if (iat > nowSec + cfg.clockSkewSec) {
    return reject('platform', 'iat is in the future');
  }
  if (exp - iat > cfg.maxGrantLifetimeSec) {
    return reject('platform', `grant lifetime ${exp - iat}s exceeds the ${cfg.maxGrantLifetimeSec}s cap`);
  }

  // 9.
  const sub = payload['sub'];
  const jti = payload['jti'];
  if (typeof sub !== 'string' || sub.length === 0) return reject('platform', 'sub must be a non-empty string');
  if (typeof jti !== 'string' || jti.length === 0) return reject('platform', 'jti must be a non-empty string');

  // 10. Replay, scoped to the matched registration.
  opts.jtiStore.prune(nowSec);
  if (opts.jtiStore.has(registration.id, jti)) {
    return reject('platform', 'grant was already used (jti replay)');
  }
  opts.jtiStore.add(registration.id, jti, exp + cfg.clockSkewSec);

  const identity: AgentIdentity = Object.freeze({
    source: 'wag' as const,
    registrationId: registration.id,
    iss: registration.issuer,
    sub,
    jti,
  });
  const agent: VerifiedAgent = Object.freeze({
    principal: `${registration.id}:${sub}`,
    identity,
    exp,
    claims: Object.freeze({ ...payload }),
  });
  VERIFIED.add(agent);
  return { ok: true, agent };
}
