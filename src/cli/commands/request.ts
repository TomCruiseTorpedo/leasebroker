/**
 * `leasebroker request` — submit a lease request.
 *
 * Reads a LeaseRequest as JSON from --request flag or stdin, submits it to
 * the broker, and prints the result.
 *
 * Usage:
 *   leasebroker request --request '{"agentId":"a1","taskId":"t1","capabilities":[...],"requestedDurationMs":3600000}'
 *   echo '{"agentId":"a1",...}' | leasebroker request
 *
 * Agent identity (optional, see `src/identity`): with an `identity.json` in the
 * state directory, a Workload Authorization Grant can travel as a `wag` field
 * in the request JSON (send it on stdin: argv is visible to every local user)
 * or in a file named by --wag-file. A verified grant makes `agentId` the
 * principal `<registrationId>:<sub>`; `agentId` may then be omitted.
 *
 * Output (JSON):
 *   { "type": "granted", "token": "...", "leaseId": "..." }
 *   { "type": "pending", "reqId": "..." }
 *   { "type": "denied", "reason": "..." }
 *   { "type": "denied", "reason": "...", "error": "invalid_grant", "actor": "operator" | "platform" }
 */

import { readFileSync } from 'node:fs';
import type { LeaseRequest } from '../../contract/index.js';
import { LeaseRequestSchema } from '../../contract/index.js';
import {
  loadIdentityConfig,
  verifyWag,
  type IdentityConfig,
  type VerifiedAgent,
  type WagRejection,
} from '../../identity/index.js';
import type { CliState } from '../state.js';
import { saveState } from '../state.js';
import { wireComponents } from '../wire.js';

export interface RequestOptions {
  request?: string;
  rulesFile?: string;
  stdinData?: string;
  /** File holding a Workload Authorization Grant, instead of a `wag` field in the request JSON. */
  wagFile?: string;
}

export async function cmdRequest(state: CliState, opts: RequestOptions): Promise<void> {
  const rawJson = opts.request ?? opts.stdinData ?? readStdin();

  if (!rawJson || rawJson.trim() === '') {
    console.error('Error: provide a LeaseRequest JSON via --request or stdin');
    process.exit(1);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    console.error('Error: invalid JSON for LeaseRequest');
    process.exit(1);
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    console.error('Error: a LeaseRequest must be a JSON object');
    process.exit(1);
  }
  const body: Record<string, unknown> = { ...(parsed as Record<string, unknown>) };

  if ('identity' in body) {
    console.error('Error: `identity` is set by the broker from a verified grant; a request cannot supply it');
    process.exit(1);
  }

  let wag: string | undefined;
  if ('wag' in body) {
    if (typeof body['wag'] !== 'string' || body['wag'].trim() === '') {
      console.error('Error: `wag` must be a non-empty string (a compact JWT)');
      process.exit(1);
    }
    wag = body['wag'].trim();
    delete body['wag'];
  }
  if (opts.wagFile !== undefined) {
    if (wag !== undefined) {
      console.error('Error: give the grant once: either a `wag` field or --wag-file, not both');
      process.exit(1);
    }
    try {
      wag = readFileSync(opts.wagFile, 'utf8').trim();
    } catch (err) {
      console.error(`Error: cannot read --wag-file: ${(err as Error).message}`);
      process.exit(1);
    }
  }

  // A broken identity.json is an error, never "identity off": reading it as
  // off would silently drop a `required` mode.
  let identityConfig: IdentityConfig | null;
  try {
    identityConfig = loadIdentityConfig(state.stateDir);
  } catch (err) {
    console.error(`Error: ${(err as Error).message}`);
    process.exit(1);
  }
  const mode = identityConfig?.mode ?? 'off';

  // The await below runs only when a grant is present, so the plain path stays
  // synchronous up to its output.
  let verified: VerifiedAgent | undefined;
  if (wag !== undefined) {
    if (identityConfig === null || mode === 'off') {
      // Refuse rather than ignore: a caller sending a grant expects it to count.
      refuse(state, {
        code: 'invalid_grant',
        actor: 'operator',
        reason: 'this broker has no identity configuration (identity.json, mode optional or required); the grant was not checked',
      });
    }
    const result = await verifyWag(wag, identityConfig, { jtiStore: state.jtiStore });
    if (!result.ok) refuse(state, result.rejection);
    verified = result.agent;
    if (body['agentId'] === undefined) body['agentId'] = verified.principal;
  } else if (mode === 'required') {
    refuse(state, {
      code: 'invalid_grant',
      actor: 'platform',
      reason: "identity mode is 'required' and this request carries no Workload Authorization Grant",
    });
  }

  const result = LeaseRequestSchema.safeParse(body);
  if (!result.success) {
    console.error('Error: invalid LeaseRequest:', result.error.message);
    process.exit(1);
  }

  const req: LeaseRequest = result.data;
  const { broker } = wireComponents(state, opts.rulesFile);
  const outcome = broker.request(req, verified);

  saveState(state);

  if (outcome.type === 'granted') {
    console.log(JSON.stringify({ type: 'granted', token: outcome.token, leaseId: outcome.lease.id }));
  } else if (outcome.type === 'pending') {
    console.log(JSON.stringify({ type: 'pending', reqId: outcome.reqId }));
  } else {
    console.log(JSON.stringify({ type: 'denied', reason: outcome.reason }));
    process.exit(2);
  }
}

/**
 * Deny before the broker sees the request: record why in the audit log, save,
 * print the denial with who must act, and exit 2. The grant itself is never
 * logged (it is a bearer credential); its `jti` is consumed only on success.
 */
function refuse(state: CliState, rejection: WagRejection): never {
  state.auditSink.append({
    type: 'denial',
    at: new Date().toISOString(),
    detail: {
      stage: 'identity',
      reason: rejection.reason,
      error: rejection.code,
      actor: rejection.actor,
    },
    prevHash: '',
    hash: '',
  });
  saveState(state);
  console.log(
    JSON.stringify({ type: 'denied', reason: rejection.reason, error: rejection.code, actor: rejection.actor }),
  );
  process.exit(2);
}

function readStdin(): string | undefined {
  try {
    return readFileSync('/dev/stdin', 'utf8');
  } catch {
    return undefined;
  }
}
