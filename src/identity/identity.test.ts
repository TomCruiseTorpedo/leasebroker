/**
 * Workload Authorization Grant verification: every check has a test that a
 * grant failing ONLY that check is refused, beside a control that the same
 * grant otherwise passes.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { SignJWT, exportJWK, generateKeyPair, type JWK, type CryptoKey } from 'jose';

import {
  IdentityConfigError,
  InMemoryJtiStore,
  isVerifiedAgent,
  parseIdentityConfig,
  verifyWag,
  type IdentityConfig,
} from './index.js';

const NOW = 1_800_000_000; // fixed clock, Unix seconds
const now = new Date(NOW * 1000);
const ISSUER = 'https://idp.example';
const AUDIENCE = 'https://broker.example';
const TYP = 'oauth-wag+jwt';

let priv: CryptoKey;
let pubJwk: JWK;
let otherPriv: CryptoKey;
let otherPubJwk: JWK;
let attackerPriv: CryptoKey;
let attackerPubJwk: JWK;

beforeAll(async () => {
  const a = await generateKeyPair('ES256', { extractable: true });
  priv = a.privateKey;
  pubJwk = { ...(await exportJWK(a.publicKey)), kid: 'k1', alg: 'ES256' };
  const b = await generateKeyPair('ES256', { extractable: true });
  otherPriv = b.privateKey;
  otherPubJwk = { ...(await exportJWK(b.publicKey)), kid: 'k2', alg: 'ES256' };
  const c = await generateKeyPair('ES256', { extractable: true });
  attackerPriv = c.privateKey;
  attackerPubJwk = { ...(await exportJWK(c.publicKey)), kid: 'k1', alg: 'ES256' };
});

function config(overrides: Partial<Record<string, unknown>> = {}): IdentityConfig {
  return parseIdentityConfig({
    mode: 'required',
    audience: AUDIENCE,
    registrations: [
      { id: 'acme', issuer: ISSUER, issuerScope: 'dedicated', keys: { jwks: [pubJwk] } },
    ],
    ...overrides,
  });
}

type Claims = Record<string, unknown>;

function claims(over: Claims = {}): Claims {
  return {
    iss: ISSUER,
    sub: 'agent/7f3d',
    aud: AUDIENCE,
    iat: NOW,
    nbf: NOW - 15,
    exp: NOW + 45,
    jti: `jti-${Math.random().toString(36).slice(2)}`,
    ...over,
  };
}

async function sign(c: Claims, header: Record<string, unknown> = {}, key: CryptoKey | Uint8Array = priv): Promise<string> {
  return new SignJWT(c)
    .setProtectedHeader({ alg: 'ES256', typ: TYP, kid: 'k1', ...header } as { alg: string })
    .sign(key);
}

async function check(token: string, cfg = config(), store = new InMemoryJtiStore()) {
  return verifyWag(token, cfg, { jtiStore: store, now });
}

function b64(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

describe('identity configuration fails closed at load', () => {
  const base = { id: 'acme', issuer: ISSUER, issuerScope: 'dedicated', keys: { jwks: [{ kty: 'EC' }] } };

  it('control: a dedicated registration loads', () => {
    expect(() => parseIdentityConfig({ mode: 'required', audience: AUDIENCE, registrations: [base] })).not.toThrow();
  });

  it('a shared issuer without a tenant claim is refused (it would admit every organization)', () => {
    expect(() =>
      parseIdentityConfig({ mode: 'required', audience: AUDIENCE, registrations: [{ ...base, issuerScope: 'shared' }] }),
    ).toThrow(/tenantClaim/);
  });

  it('control: a shared issuer WITH a tenant claim loads', () => {
    expect(() =>
      parseIdentityConfig({
        mode: 'required',
        audience: AUDIENCE,
        registrations: [{ ...base, issuerScope: 'shared', tenantClaim: { name: 'tenant', value: 'org_1' } }],
      }),
    ).not.toThrow();
  });

  it('two registrations on one issuer without tenant claims overlap and are refused', () => {
    expect(() =>
      parseIdentityConfig({ mode: 'required', audience: AUDIENCE, registrations: [base, { ...base, id: 'acme2' }] }),
    ).toThrow(/overlap/);
  });

  it('two registrations on one issuer with DIFFERENT claim names overlap and are refused', () => {
    expect(() =>
      parseIdentityConfig({
        mode: 'required',
        audience: AUDIENCE,
        registrations: [
          { ...base, issuerScope: 'shared', tenantClaim: { name: 'tenant', value: 'a' } },
          { ...base, id: 'acme2', issuerScope: 'shared', tenantClaim: { name: 'org', value: 'b' } },
        ],
      }),
    ).toThrow(/overlap/);
  });

  it('control: same issuer, same claim name, different values loads', () => {
    expect(() =>
      parseIdentityConfig({
        mode: 'required',
        audience: AUDIENCE,
        registrations: [
          { ...base, issuerScope: 'shared', tenantClaim: { name: 'tenant', value: 'a' } },
          { ...base, id: 'acme2', issuerScope: 'shared', tenantClaim: { name: 'tenant', value: 'b' } },
        ],
      }),
    ).not.toThrow();
  });

  it.each(['none', 'HS256', 'hs512'])('allowedAlgs containing %s is refused', (alg) => {
    expect(() =>
      parseIdentityConfig({ mode: 'required', audience: AUDIENCE, registrations: [{ ...base, allowedAlgs: ['ES256', alg] }] }),
    ).toThrow(/refused/);
  });

  it.each([
    ['http://idp.example', /https/],
    ['https://idp.example/?tenant=x', /query or fragment/],
    ['https://idp.example/#frag', /query or fragment/],
  ])('issuer %s is refused', (issuer, msg) => {
    expect(() =>
      parseIdentityConfig({ mode: 'required', audience: AUDIENCE, registrations: [{ ...base, issuer }] }),
    ).toThrow(msg);
  });

  it('a registration id that could break the principal format is refused', () => {
    expect(() =>
      parseIdentityConfig({ mode: 'required', audience: AUDIENCE, registrations: [{ ...base, id: 'acme:prod' }] }),
    ).toThrow(IdentityConfigError);
  });

  it('duplicate registration ids are refused', () => {
    expect(() =>
      parseIdentityConfig({
        mode: 'required',
        audience: AUDIENCE,
        registrations: [base, { ...base, issuer: 'https://other.example' }],
      }),
    ).toThrow(/duplicate/);
  });

  it('mode required with no registrations is refused', () => {
    expect(() => parseIdentityConfig({ mode: 'required', audience: AUDIENCE })).toThrow(/no registrations/);
  });

  it('defaults: mode off, 600 s lifetime cap, 60 s skew', () => {
    const cfg = parseIdentityConfig({ audience: AUDIENCE });
    expect(cfg.mode).toBe('off');
    expect(cfg.maxGrantLifetimeSec).toBe(600);
    expect(cfg.clockSkewSec).toBe(60);
  });
});

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

describe('verifyWag', () => {
  it('control: a valid grant verifies, and the principal is <registrationId>:<sub>', async () => {
    const store = new InMemoryJtiStore();
    const r = await check(await sign(claims({ jti: 'j-ok' })), config(), store);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.agent.principal).toBe('acme:agent/7f3d');
    expect(r.agent.identity).toEqual({ source: 'wag', registrationId: 'acme', iss: ISSUER, sub: 'agent/7f3d', jti: 'j-ok' });
    expect(isVerifiedAgent(r.agent)).toBe(true);
    expect(store.has('acme', 'j-ok')).toBe(true);
  });

  it('a look-alike object is not a verified agent', async () => {
    const r = await check(await sign(claims()));
    if (!r.ok) throw new Error('control failed');
    expect(isVerifiedAgent({ ...r.agent })).toBe(false);
  });

  it('typ other than oauth-wag+jwt is refused (an ID token from the same issuer cannot pass)', async () => {
    const r = await check(await sign(claims(), { typ: 'JWT' }));
    expect(r).toMatchObject({ ok: false, rejection: { actor: 'platform', reason: expect.stringMatching(/typ/) } });
  });

  it('a missing typ is refused', async () => {
    const token = await new SignJWT(claims()).setProtectedHeader({ alg: 'ES256', kid: 'k1' }).sign(priv);
    expect((await check(token)).ok).toBe(false);
  });

  it('typ is compared per RFC 7515: case-insensitive, application/ prefix optional', async () => {
    const r = await check(await sign(claims(), { typ: 'Application/OAUTH-WAG+JWT' }));
    expect(r.ok).toBe(true);
  });

  it('alg none (unsigned) is refused', async () => {
    const token = `${b64({ alg: 'none', typ: TYP, kid: 'k1' })}.${b64(claims())}.`;
    expect((await check(token)).ok).toBe(false);
  });

  it('HS256 signed with the public key as the HMAC secret is refused (alg confusion)', async () => {
    const secret = new TextEncoder().encode(JSON.stringify(pubJwk));
    const token = await new SignJWT(claims())
      .setProtectedHeader({ alg: 'HS256', typ: TYP, kid: 'k1' })
      .sign(secret);
    expect((await check(token)).ok).toBe(false);
  });

  it('a grant signed by another key with a forged kid is refused', async () => {
    expect((await check(await sign(claims(), {}, attackerPriv))).ok).toBe(false);
  });

  it('header jku / jwk pointing at an attacker key are ignored, so the forgery fails', async () => {
    const token = await sign(claims(), { jku: 'https://attacker.example/jwks.json', jwk: attackerPubJwk }, attackerPriv);
    expect((await check(token)).ok).toBe(false);
  });

  it('an unknown kid is refused', async () => {
    expect((await check(await sign(claims(), { kid: 'nope' }))).ok).toBe(false);
  });

  it('an aud array that contains this broker plus another value is refused', async () => {
    const r = await check(await sign(claims({ aud: [AUDIENCE, 'https://other.example'] })));
    expect(r).toMatchObject({ ok: false, rejection: { reason: expect.stringMatching(/aud must name only/) } });
  });

  it('control: aud as a one-element array verifies (deployed issuers send this form)', async () => {
    expect((await check(await sign(claims({ aud: [AUDIENCE] })))).ok).toBe(true);
  });

  it('aud naming someone else is refused', async () => {
    expect((await check(await sign(claims({ aud: 'https://other.example' })))).ok).toBe(false);
  });

  it('an expired grant is refused', async () => {
    const r = await check(await sign(claims({ iat: NOW - 600, nbf: NOW - 600, exp: NOW - 120 })));
    expect(r).toMatchObject({ ok: false, rejection: { reason: 'grant has expired' } });
  });

  it('a grant not yet valid (nbf beyond skew) is refused', async () => {
    expect((await check(await sign(claims({ nbf: NOW + 300, exp: NOW + 345 })))).ok).toBe(false);
  });

  it('a grant whose lifetime exceeds the cap is refused', async () => {
    const r = await check(await sign(claims({ exp: NOW + 601 })));
    expect(r).toMatchObject({ ok: false, rejection: { reason: expect.stringMatching(/exceeds the 600s cap/) } });
  });

  it('control: a grant exactly at the lifetime cap verifies', async () => {
    expect((await check(await sign(claims({ exp: NOW + 600 })))).ok).toBe(true);
  });

  it('iat in the future beyond skew is refused', async () => {
    const r = await check(await sign(claims({ iat: NOW + 120, exp: NOW + 160, nbf: NOW - 15 })));
    expect(r.ok).toBe(false);
  });

  it('an empty sub is refused', async () => {
    expect((await check(await sign(claims({ sub: '' })))).ok).toBe(false);
  });

  it('a missing jti is refused', async () => {
    const c = claims();
    delete c['jti'];
    expect((await check(await sign(c))).ok).toBe(false);
  });

  it('a grant from an issuer nobody registered is refused, and the operator must act', async () => {
    const r = await check(await sign(claims({ iss: 'https://stranger.example' })));
    expect(r).toMatchObject({ ok: false, rejection: { actor: 'operator' } });
  });

  it('replay: the same grant presented twice is refused the second time', async () => {
    const store = new InMemoryJtiStore();
    const token = await sign(claims({ jti: 'once' }));
    expect((await check(token, config(), store)).ok).toBe(true);
    const second = await check(token, config(), store);
    expect(second).toMatchObject({ ok: false, rejection: { reason: expect.stringMatching(/replay/) } });
  });

  it('replay survives persistence (a new process loads the store from disk)', async () => {
    const store = new InMemoryJtiStore();
    const token = await sign(claims({ jti: 'persisted' }));
    expect((await check(token, config(), store)).ok).toBe(true);
    const reloaded = InMemoryJtiStore.fromJSON(JSON.parse(JSON.stringify(store.toJSON())));
    expect((await check(token, config(), reloaded)).ok).toBe(false);
  });

  it('a rejected grant does not consume its jti', async () => {
    const store = new InMemoryJtiStore();
    await check(await sign(claims({ jti: 'bad', aud: 'https://other.example' })), config(), store);
    expect(store.has('acme', 'bad')).toBe(false);
  });

  it('the same jti under two registrations does not collide', async () => {
    const cfg = config({
      registrations: [
        { id: 'acme', issuer: ISSUER, issuerScope: 'dedicated', keys: { jwks: [pubJwk] } },
        { id: 'beta', issuer: 'https://idp2.example', issuerScope: 'dedicated', keys: { jwks: [otherPubJwk] } },
      ],
    });
    const store = new InMemoryJtiStore();
    expect((await check(await sign(claims({ jti: 'same' })), cfg, store)).ok).toBe(true);
    const second = await check(
      await sign(claims({ jti: 'same', iss: 'https://idp2.example' }), { kid: 'k2' }, otherPriv),
      cfg,
      store,
    );
    expect(second.ok).toBe(true);
  });

  it('entries are pruned once their grant could no longer be accepted', () => {
    const store = new InMemoryJtiStore();
    store.add('acme', 'old', NOW - 1);
    store.add('acme', 'live', NOW + 100);
    store.prune(NOW);
    expect(store.has('acme', 'old')).toBe(false);
    expect(store.has('acme', 'live')).toBe(true);
  });

  describe('shared issuer with a tenant claim', () => {
    const shared = () =>
      config({
        registrations: [
          {
            id: 'tag',
            issuer: ISSUER,
            issuerScope: 'shared',
            tenantClaim: { name: 'tenant', value: 'org_mine' },
            keys: { jwks: [pubJwk] },
          },
        ],
      });

    it('control: a grant carrying my tenant verifies', async () => {
      const r = await check(await sign(claims({ tenant: 'org_mine' })), shared());
      expect(r.ok && r.agent.principal).toBe('tag:agent/7f3d');
    });

    it("another organization's agent under the same issuer and keys is refused", async () => {
      const r = await check(await sign(claims({ tenant: 'org_theirs' })), shared());
      expect(r).toMatchObject({ ok: false, rejection: { actor: 'operator' } });
    });

    it('a grant with no tenant claim is refused', async () => {
      expect((await check(await sign(claims()), shared())).ok).toBe(false);
    });
  });

  describe('issuer discovery', () => {
    const discovered = () =>
      config({ registrations: [{ id: 'acme', issuer: ISSUER, issuerScope: 'dedicated', keys: { discovery: true } }] });

    it('a discovery document whose issuer differs from the registration is refused', async () => {
      const fetchImpl = (async () =>
        new Response(JSON.stringify({ issuer: 'https://evil.example', jwks_uri: 'https://evil.example/jwks' }), {
          status: 200,
        })) as unknown as typeof fetch;
      const r = await verifyWag(await sign(claims()), discovered(), { jtiStore: new InMemoryJtiStore(), now, fetchImpl });
      expect(r).toMatchObject({ ok: false, rejection: { actor: 'operator', reason: expect.stringMatching(/not the registered issuer/) } });
    });

    it('a discovery document pointing at an http jwks_uri is refused', async () => {
      const fetchImpl = (async () =>
        new Response(JSON.stringify({ issuer: ISSUER, jwks_uri: 'http://idp.example/jwks' }), {
          status: 200,
        })) as unknown as typeof fetch;
      const r = await verifyWag(await sign(claims()), discovered(), { jtiStore: new InMemoryJtiStore(), now, fetchImpl });
      expect(r).toMatchObject({ ok: false, rejection: { actor: 'operator', reason: expect.stringMatching(/https/) } });
    });
  });
});
