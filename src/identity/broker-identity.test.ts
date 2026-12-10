/**
 * The broker and policy side of agent identity: an identity reaches a lease
 * only from a grant verifyWag accepted, and `requireVerified` rules match
 * only such requests.
 */

import { beforeAll, describe, expect, it } from 'vitest';
import { SignJWT, exportJWK, generateKeyPair as joseKeyPair, type CryptoKey, type JWK } from 'jose';

import type { AuditEvent, LeaseRequest, PolicyRule } from '../contract/index.js';
import { InMemoryAuditSink } from '../audit/audit-sink.js';
import { InMemoryPendingStore } from '../audit/pending-store.js';
import { generateKeyPair } from '../signing/keygen.js';
import { PasetoV4PublicSigner } from '../signing/signer.js';
import { DeclarativePolicyEngine } from '../policy/engine.js';
import { Broker } from '../broker/broker.js';
import { InMemoryJtiStore, parseIdentityConfig, verifyWag, type VerifiedAgent } from './index.js';

const KID = 'lease-key';
const ISSUER = 'https://idp.example';
const AUDIENCE = 'https://broker.example';
const PRINCIPAL = 'acme:agent/7f3d';

let wagKey: CryptoKey;
let wagJwk: JWK;

beforeAll(async () => {
  const kp = await joseKeyPair('ES256', { extractable: true });
  wagKey = kp.privateKey;
  wagJwk = { ...(await exportJWK(kp.publicKey)), kid: 'k1', alg: 'ES256' };
});

async function verifiedAgent(sub = 'agent/7f3d'): Promise<VerifiedAgent> {
  const nowSec = Math.floor(Date.now() / 1000);
  const token = await new SignJWT({
    iss: ISSUER,
    sub,
    aud: AUDIENCE,
    iat: nowSec,
    exp: nowSec + 45,
    jti: `j-${Math.random().toString(36).slice(2)}`,
  })
    .setProtectedHeader({ alg: 'ES256', typ: 'oauth-wag+jwt', kid: 'k1' })
    .sign(wagKey);
  const cfg = parseIdentityConfig({
    mode: 'required',
    audience: AUDIENCE,
    registrations: [{ id: 'acme', issuer: ISSUER, issuerScope: 'dedicated', keys: { jwks: [wagJwk] } }],
  });
  const r = await verifyWag(token, cfg, { jtiStore: new InMemoryJtiStore() });
  if (!r.ok) throw new Error(`fixture grant did not verify: ${r.rejection.reason}`);
  return r.agent;
}

function setup(rules: PolicyRule[]) {
  const signer = new PasetoV4PublicSigner(generateKeyPair(KID));
  const audit = new InMemoryAuditSink();
  const pending = new InMemoryPendingStore();
  const broker = new Broker(new DeclarativePolicyEngine(rules), signer, audit, pending, KID);
  return { broker, audit, pending, signer };
}

const request = (over: Partial<LeaseRequest> = {}): LeaseRequest => ({
  agentId: PRINCIPAL,
  taskId: 't1',
  capabilities: [{ kind: 'fs.read', paths: ['/data/a.txt'] }],
  requestedDurationMs: 60_000,
  ...over,
});

const allowAll: PolicyRule = { ruleId: 'allow', capabilityKind: 'fs.read', effect: 'allow', paths: ['/data/**'] };
const verifiedOnly: PolicyRule = { ...allowAll, ruleId: 'verified-only', requireVerified: true, agentId: PRINCIPAL };

const ofType = (audit: InMemoryAuditSink, type: AuditEvent['type']) => audit.read().filter((e) => e.type === type);

describe('broker: identity comes only from a verified grant', () => {
  it('control: a verified agent gets a lease carrying its identity, and the audit records it', async () => {
    const agent = await verifiedAgent();
    const { broker, audit, signer } = setup([allowAll]);
    const out = broker.request(request(), agent);
    expect(out.type).toBe('granted');
    if (out.type !== 'granted') return;
    expect(out.lease.identity).toEqual(agent.identity);
    const decoded = signer.verify(out.token);
    expect('lease' in decoded && decoded.lease.identity).toEqual(agent.identity);
    expect(ofType(audit, 'request')[0]!.detail['identity']).toEqual(agent.identity);
    expect(ofType(audit, 'issuance')[0]!.detail['identity']).toEqual(agent.identity);
  });

  it('an identity the CALLER puts in the request is discarded', async () => {
    const agent = await verifiedAgent();
    const { broker } = setup([allowAll]);
    const out = broker.request(request({ identity: agent.identity }));
    expect(out.type).toBe('granted');
    if (out.type === 'granted') expect(out.lease.identity).toBeUndefined();
  });

  it('a look-alike verified agent (not produced by verifyWag) is refused', async () => {
    const agent = await verifiedAgent();
    const { broker } = setup([allowAll]);
    const forged = { ...agent } as VerifiedAgent;
    const out = broker.request(request(), forged);
    expect(out).toEqual({ type: 'denied', reason: expect.stringMatching(/not produced by verifyWag/) });
  });

  it('an agentId that disagrees with the verified principal is denied and audited', async () => {
    const agent = await verifiedAgent();
    const { broker, audit } = setup([allowAll]);
    const out = broker.request(request({ agentId: 'acme:someone-else' }), agent);
    expect(out).toEqual({ type: 'denied', reason: expect.stringMatching(/does not match the verified principal/) });
    expect(ofType(audit, 'decision').at(-1)!.detail['effect']).toBe('deny');
  });
});

describe('policy: requireVerified', () => {
  it('control: matches a verified agent', async () => {
    const { broker } = setup([verifiedOnly]);
    expect(broker.request(request(), await verifiedAgent()).type).toBe('granted');
  });

  it('does not match the same agentId when self-declared', () => {
    const { broker } = setup([verifiedOnly]);
    expect(broker.request(request()).type).toBe('denied');
  });

  it('does not match a self-declared request that also carries a forged identity', async () => {
    const agent = await verifiedAgent();
    const { broker } = setup([verifiedOnly]);
    expect(broker.request(request({ identity: agent.identity })).type).toBe('denied');
  });

  it('veto path: the stored request keeps its verified identity through approve', async () => {
    const agent = await verifiedAgent();
    const veto: PolicyRule = { ruleId: 'veto', capabilityKind: 'fs.read', effect: 'veto-required', requireVerified: true };
    const { broker } = setup([veto]);
    const pending = broker.request(request(), agent);
    expect(pending.type).toBe('pending');
    if (pending.type !== 'pending') return;
    const approved = broker.approve(pending.reqId);
    expect(approved.type).toBe('granted');
    if (approved.type === 'granted') expect(approved.lease.identity).toEqual(agent.identity);
  });
});
