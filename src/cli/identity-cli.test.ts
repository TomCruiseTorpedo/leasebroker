/**
 * `leasebroker request` with agent identity: what the operator and the agent
 * see, what is persisted, and what is never persisted.
 */

import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { SignJWT, exportJWK, generateKeyPair, type CryptoKey, type JWK } from 'jose';

import { cmdRequest } from './commands/request.js';
import { loadState, savePolicyRules } from './state.js';
import { PasetoV4PublicSigner } from '../signing/signer.js';
import type { PolicyRule } from '../contract/index.js';

const ISSUER = 'https://idp.example';
const AUDIENCE = 'https://broker.example';

class ExitCalled extends Error {
  constructor(readonly code: number | undefined) {
    super(`process.exit(${code})`);
  }
}

let wagKey: CryptoKey;
let wagJwk: JWK;
let tmpDir: string;

beforeAll(async () => {
  const kp = await generateKeyPair('ES256', { extractable: true });
  wagKey = kp.privateKey;
  wagJwk = { ...(await exportJWK(kp.publicKey)), kid: 'k1', alg: 'ES256' };
});

beforeEach(() => {
  tmpDir = mkdtempSync(join(tmpdir(), 'leasebroker-identity-'));
  vi.spyOn(process, 'exit').mockImplementation(((code?: number) => {
    throw new ExitCalled(code);
  }) as never);
});

afterEach(() => {
  vi.restoreAllMocks();
  rmSync(tmpDir, { recursive: true, force: true });
});

const allow: PolicyRule = { ruleId: 'allow', capabilityKind: 'fs.read', effect: 'allow', paths: ['./data/**'] };

function writeIdentity(mode: 'off' | 'optional' | 'required'): void {
  writeFileSync(
    join(tmpDir, 'identity.json'),
    JSON.stringify({
      mode,
      audience: AUDIENCE,
      registrations: [{ id: 'acme', issuer: ISSUER, issuerScope: 'dedicated', keys: { jwks: [wagJwk] } }],
    }),
  );
}

async function grant(jti = `j-${Math.random().toString(36).slice(2)}`): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  return new SignJWT({ iss: ISSUER, sub: 'agent/7f3d', aud: AUDIENCE, iat: nowSec, exp: nowSec + 45, jti })
    .setProtectedHeader({ alg: 'ES256', typ: 'oauth-wag+jwt', kid: 'k1' })
    .sign(wagKey);
}

function body(extra: Record<string, unknown> = {}): string {
  return JSON.stringify({
    taskId: 't1',
    capabilities: [{ kind: 'fs.read', paths: ['./data/a.txt'] }],
    requestedDurationMs: 60_000,
    ...extra,
  });
}

/** Run cmdRequest in a fresh state load (as a new process would) and capture output and exit code. */
async function run(stdinData: string, extra: { wagFile?: string } = {}) {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const origLog = console.log;
  const origErr = console.error;
  console.log = (...a: unknown[]) => stdout.push(a.map(String).join(' '));
  console.error = (...a: unknown[]) => stderr.push(a.map(String).join(' '));
  let exitCode: number | undefined = 0;
  try {
    await cmdRequest(loadState(tmpDir), { stdinData, ...extra });
  } catch (err) {
    if (!(err instanceof ExitCalled)) throw err;
    exitCode = err.code;
  } finally {
    console.log = origLog;
    console.error = origErr;
  }
  const out = stdout.length > 0 ? (JSON.parse(stdout.at(-1)!) as Record<string, unknown>) : undefined;
  return { out, stderr, exitCode };
}

function auditEvents(): Array<{ type: string; detail: Record<string, unknown> }> {
  const path = join(tmpDir, 'audit.jsonl');
  if (!existsSync(path)) return [];
  return readFileSync(path, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l) as { type: string; detail: Record<string, unknown> });
}

describe('leasebroker request: agent identity', () => {
  it('without identity.json, a grant is refused (not ignored) and the refusal is audited', async () => {
    savePolicyRules(tmpDir, [allow]);
    const r = await run(body({ agentId: 'a1', wag: await grant() }));
    expect(r.exitCode).toBe(2);
    expect(r.out).toMatchObject({ type: 'denied', error: 'invalid_grant', actor: 'operator' });
    expect(auditEvents().some((e) => e.type === 'denial' && e.detail['stage'] === 'identity')).toBe(true);
  });

  it('control: without identity.json, a plain request is granted exactly as before', async () => {
    savePolicyRules(tmpDir, [allow]);
    const r = await run(body({ agentId: 'a1' }));
    expect(r.out).toMatchObject({ type: 'granted' });
  });

  it("mode 'required' refuses a request with no grant", async () => {
    savePolicyRules(tmpDir, [allow]);
    writeIdentity('required');
    const r = await run(body({ agentId: 'a1' }));
    expect(r.exitCode).toBe(2);
    expect(r.out).toMatchObject({ type: 'denied', reason: expect.stringMatching(/required/) });
  });

  it("mode 'optional' still accepts a plain request", async () => {
    savePolicyRules(tmpDir, [allow]);
    writeIdentity('optional');
    expect((await run(body({ agentId: 'a1' }))).out).toMatchObject({ type: 'granted' });
  });

  it('a verified grant fills agentId with the principal, and the lease carries it', async () => {
    savePolicyRules(tmpDir, [allow]);
    writeIdentity('required');
    const r = await run(body({ wag: await grant() }));
    expect(r.out).toMatchObject({ type: 'granted' });
    const signer = new PasetoV4PublicSigner(loadState(tmpDir).keyPair);
    const decoded = signer.verify(r.out!['token'] as string);
    expect('lease' in decoded && decoded.lease.agentId).toBe('acme:agent/7f3d');
    expect('lease' in decoded && decoded.lease.identity?.registrationId).toBe('acme');
  });

  it('replay across processes: the same grant in a second run is refused', async () => {
    savePolicyRules(tmpDir, [allow]);
    writeIdentity('required');
    const token = await grant('once-only');
    expect((await run(body({ wag: token }))).out).toMatchObject({ type: 'granted' });
    expect(existsSync(join(tmpDir, 'wag-jti.json'))).toBe(true);
    const second = await run(body({ wag: token }));
    expect(second.exitCode).toBe(2);
    expect(second.out).toMatchObject({ type: 'denied', reason: expect.stringMatching(/replay/) });
  });

  it('--wag-file supplies the grant', async () => {
    savePolicyRules(tmpDir, [allow]);
    writeIdentity('required');
    const file = join(tmpDir, 'grant.jwt');
    writeFileSync(file, (await grant()) + '\n');
    expect((await run(body(), { wagFile: file })).out).toMatchObject({ type: 'granted' });
  });

  it('a request that supplies its own `identity` is rejected', async () => {
    savePolicyRules(tmpDir, [allow]);
    writeIdentity('optional');
    const r = await run(body({ agentId: 'a1', identity: { source: 'wag', registrationId: 'acme', iss: ISSUER, sub: 'x', jti: 'y' } }));
    expect(r.exitCode).toBe(1);
  });

  it('a broken identity.json is an error, never read as identity off', async () => {
    savePolicyRules(tmpDir, [allow]);
    writeFileSync(join(tmpDir, 'identity.json'), JSON.stringify({ mode: 'required' })); // no audience
    const r = await run(body({ agentId: 'a1' }));
    expect(r.exitCode).toBe(1);
    expect(r.stderr.join('\n')).toMatch(/invalid identity configuration/);
  });

  it('the raw grant is never written to the state directory (granted, pending and refused paths)', async () => {
    writeIdentity('required');
    const tokens: string[] = [];
    savePolicyRules(tmpDir, [allow]);
    tokens.push(await grant());
    await run(body({ wag: tokens[0] }));
    savePolicyRules(tmpDir, [{ ruleId: 'veto', capabilityKind: 'fs.read', effect: 'veto-required' }]);
    tokens.push(await grant());
    expect((await run(body({ wag: tokens[1] }))).out).toMatchObject({ type: 'pending' });
    await run(body({ wag: tokens[1] })); // replay refusal
    const files = readdirSync(tmpDir).map((f) => readFileSync(join(tmpDir, f), 'utf8'));
    for (const t of tokens) {
      for (const content of files) expect(content.includes(t)).toBe(false);
    }
    // Control: the grant really reached the broker (the pending request names the principal).
    expect(files.some((c) => c.includes('acme:agent/7f3d'))).toBe(true);
  });
});
