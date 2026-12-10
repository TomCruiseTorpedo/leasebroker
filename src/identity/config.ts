/**
 * Identity configuration: which Workload Identity Providers (WIdPs) this broker
 * trusts to vouch for agents, and how strictly.
 *
 * leasebroker is NOT an identity provider. It VERIFIES Workload Authorization
 * Grants (WAG, draft-carleton-workload-authz-grant) signed by a WIdP the
 * operator registered here, and derives the agent principal from the pair
 * (registration, `sub`). With no `identity.json`, behaviour is unchanged.
 *
 * Every rule below fails closed at LOAD time with a message that says why,
 * because a permissive identity config is silent: it admits agents it should
 * not, and nothing downstream can tell.
 */

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { z } from 'zod';

/** Algorithms a WAG may be signed with when a registration names none. */
export const DEFAULT_ALLOWED_ALGS: readonly string[] = ['ES256'];

/** File name of the identity configuration inside the state directory. */
export const IDENTITY_CONFIG_FILE = 'identity.json';

/**
 * Registration ids are local aliases that become the prefix of every principal
 * (`<id>:<sub>`), so they must never contain the separator.
 */
const REGISTRATION_ID = /^[a-z0-9][a-z0-9-]{0,62}$/;

/** An https URL with no query or fragment (RFC 8414 §2, as the draft requires for `iss`). */
function httpsUrlNoQuery(what: string) {
  return z.string().superRefine((value, ctx) => {
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      ctx.addIssue({ code: 'custom', message: `${what} must be an absolute URL` });
      return;
    }
    if (url.protocol !== 'https:') {
      ctx.addIssue({ code: 'custom', message: `${what} must use https` });
    }
    if (url.search !== '' || url.hash !== '' || value.includes('?') || value.includes('#')) {
      ctx.addIssue({ code: 'custom', message: `${what} must have no query or fragment` });
    }
  });
}

const JwkSchema = z.record(z.string(), z.unknown());

const KeySourceSchema = z.union([
  z.object({ jwks: z.array(JwkSchema).min(1, 'an inline JWKS needs at least one key') }).strict(),
  z.object({ jwksUri: httpsUrlNoQuery('keys.jwksUri') }).strict(),
  z.object({ discovery: z.literal(true) }).strict(),
]);

export const WidpRegistrationSchema = z
  .object({
    id: z.string().regex(REGISTRATION_ID, 'id must be lowercase letters, digits and hyphens (it prefixes every principal)'),
    issuer: httpsUrlNoQuery('issuer'),
    /**
     * `shared` means one issuer signs for many organizations (some hosted
     * agent platforms use one issuer for every customer). Pinning such an issuer
     * alone admits every organization's agents, so a shared registration MUST
     * name the claim that tells your organization apart.
     */
    issuerScope: z.enum(['dedicated', 'shared']),
    tenantClaim: z.object({ name: z.string().min(1), value: z.string().min(1) }).strict().optional(),
    keys: KeySourceSchema,
    allowedAlgs: z.array(z.string().min(1)).min(1).optional(),
  })
  .strict()
  .superRefine((reg, ctx) => {
    if (reg.issuerScope === 'shared' && reg.tenantClaim === undefined) {
      ctx.addIssue({
        code: 'custom',
        path: ['tenantClaim'],
        message:
          'a shared issuer signs for every organization it serves; without tenantClaim this registration ' +
          'would admit all of their agents. Name the claim and your value (for example tenant = your org id)',
      });
    }
    for (const alg of reg.allowedAlgs ?? []) {
      if (alg.toLowerCase() === 'none' || /^hs\d+$/i.test(alg)) {
        ctx.addIssue({
          code: 'custom',
          path: ['allowedAlgs'],
          message: `algorithm '${alg}' is refused: 'none' is unsigned and HMAC lets anyone holding the public key forge`,
        });
      }
    }
  });

export const IdentityConfigSchema = z
  .object({
    mode: z.enum(['off', 'optional', 'required']).default('off'),
    /** This broker's own identifier: the value a WAG's `aud` must carry. */
    audience: z.string().min(1, 'audience is required'),
    /** Largest accepted `exp - iat`, in seconds. */
    maxGrantLifetimeSec: z.number().int().positive().default(600),
    /** Clock skew tolerated on `exp`, `nbf` and `iat`, in seconds. */
    clockSkewSec: z.number().int().nonnegative().max(300).default(60),
    registrations: z.array(WidpRegistrationSchema).default([]),
  })
  .strict()
  .superRefine((cfg, ctx) => {
    if (cfg.mode !== 'off' && cfg.registrations.length === 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['registrations'],
        message: `mode '${cfg.mode}' with no registrations can never verify a WAG`,
      });
    }
    const ids = new Set<string>();
    for (const reg of cfg.registrations) {
      if (ids.has(reg.id)) {
        ctx.addIssue({ code: 'custom', path: ['registrations'], message: `duplicate registration id '${reg.id}'` });
      }
      ids.add(reg.id);
    }
    // An assertion must match at most one registration (the draft makes this a
    // MUST). Two registrations on one issuer overlap unless both name the SAME
    // tenant claim with DIFFERENT values: with no claim, either matches
    // everything on that issuer; with different claim names, one assertion can
    // carry both claims and match both.
    const byIssuer = new Map<string, typeof cfg.registrations>();
    for (const reg of cfg.registrations) {
      const list = byIssuer.get(reg.issuer) ?? [];
      list.push(reg);
      byIssuer.set(reg.issuer, list);
    }
    for (const [issuer, regs] of byIssuer) {
      if (regs.length < 2) continue;
      const names = new Set(regs.map((r) => r.tenantClaim?.name));
      const values = regs.map((r) => r.tenantClaim?.value);
      if (names.has(undefined) || names.size !== 1 || new Set(values).size !== values.length) {
        ctx.addIssue({
          code: 'custom',
          path: ['registrations'],
          message:
            `registrations ${regs.map((r) => `'${r.id}'`).join(', ')} on issuer ${issuer} overlap: ` +
            'registrations sharing an issuer must all name the same tenant claim, each with a different value',
        });
      }
    }
  });

export type WidpRegistration = z.infer<typeof WidpRegistrationSchema>;
export type IdentityConfig = z.infer<typeof IdentityConfigSchema>;
export type IdentityMode = IdentityConfig['mode'];

/** Thrown when `identity.json` exists but cannot be used. Never treated as "identity off". */
export class IdentityConfigError extends Error {}

/** Validate an identity configuration object, throwing {@link IdentityConfigError} with every problem listed. */
export function parseIdentityConfig(raw: unknown): IdentityConfig {
  const parsed = IdentityConfigSchema.safeParse(raw);
  if (!parsed.success) {
    const problems = parsed.error.issues
      .map((i) => `  - ${i.path.length > 0 ? i.path.join('.') + ': ' : ''}${i.message}`)
      .join('\n');
    throw new IdentityConfigError(`invalid identity configuration:\n${problems}`);
  }
  return parsed.data;
}

/**
 * Load `identity.json` from the state directory.
 *
 * @returns `null` when the file does not exist (identity mode is off).
 * @throws {IdentityConfigError} when the file exists but is unreadable or invalid. A broken
 *   identity file is never read as "off": that would silently drop a `required` mode.
 */
export function loadIdentityConfig(stateDir: string): IdentityConfig | null {
  const path = join(stateDir, IDENTITY_CONFIG_FILE);
  if (!existsSync(path)) return null;
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (err) {
    throw new IdentityConfigError(`cannot read ${path}: ${(err as Error).message}`);
  }
  return parseIdentityConfig(raw);
}
