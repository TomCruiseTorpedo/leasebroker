# leasebroker

**Capability leases for AI agents and MCP servers: signed, scoped, time-boxed and revocable.**

leasebroker is a local-first broker that gives an AI agent the access a task needs, for as long as it needs it, instead of a standing, broad permission. An agent asks for a capability ("read these paths, call this API, spend up to $Y, for task T, for N minutes"). A policy decides. If the answer is yes, the broker issues a **signed, scoped, expiring lease** that the agent must present to act.

- **Enforced in-path.** The MCP proxy (`leasebroker serve`) verifies the lease on every `tools/call` and refuses an out-of-scope call before it reaches the downstream server.
- **Revocable mid-session.** `leasebroker revoke` ends a lease before it expires.
- **Human veto.** A rule can require approval; the request waits until a person runs `leasebroker approve` or `leasebroker deny`.
- **Tamper-evident audit.** Every event goes to a hash-chained log, and the chain tip can be anchored externally through OpenTimestamps.
- **Local-first.** State lives in files in a local directory. There is no hosted service and no account. Nothing leaves the machine unless you run `leasebroker anchor` (it sends a 32-byte digest) or wire up the OpenTelemetry sink yourself.

Least-privilege and deny-by-default apply **where a capability is in play**: a request with no matching allow rule is denied, and an action outside a lease's scope is refused.

One qualification worth reading before you rely on that phrase. The in-path proxy governs tools you have **mapped to a capability**. A tool with no mapping has nothing to check against, and by default it is forwarded ungoverned and recorded as a `passthrough` audit event: visible and countable, but not stopped. That default exists so the proxy can sit in front of an existing server without every tool being enumerated first. Run `serve --strict` to deny unmapped tools instead, which makes "no capability, no call" an actual invariant at the cost of configuring every tool an agent needs.

> Status: **shipped as 0.4.0.** Typecheck, tests, build, the CLI help and the end-to-end demo all pass at this version.

## Why leasebroker

### Not detect-and-flag: enforced

A detect-and-flag tool logs a policy violation after the fact and leaves it to a human to notice. leasebroker enforces in-path: the MCP proxy verifies the lease and denies an out-of-scope call before it reaches the downstream server, so there is no bypass-and-hope-someone-checks-the-trace step. If you are evaluating agent governance tools, ask whether a violation is *blocked* or only *logged*.

### Renewal cannot rebuild standing permission

A lease expiring is only half the story: if an agent can renew without limit, a thousand one-minute leases add up to standing permission assembled a minute at a time. A rule can therefore declare `maxTotalDurationMs` (with a `durationHalfLifeMs`) to bound the total lease time it hands out. Read it as a duty cycle: how much of wall-clock time this authority may be live.

The budget is keyed on the **matched rule**, deliberately not on `taskId` or `agentId`: those are self-declared, so a budget keyed on them resets whenever the agent picks a new name. Spend decays continuously rather than resetting on a boundary, so headroom regenerates without a cliff to wait for.

An over-long request is **clamped, not denied**, because refusing it is what teaches an agent to ask for exactly the maximum and renew forever. Only genuine exhaustion denies, and it says so by name.

### Tamper-evident by construction

Every lease event (request, decision, issuance, use, denial, revocation) appends to a hash-chained log, alongside `passthrough` for any call the proxy forwarded with no lease check because no capability was mapped to that tool. Ungoverned traffic is ungoverned by design; recording it separately means the log never presents governed traffic as if it were the whole picture. `leasebroker audit --verify` checks the chain against what is actually stored on disk, not a re-derived in-memory copy, so the read path cannot launder a tampered file.

Beyond local tamper-evidence, the chain tip can be **externally anchored** to Bitcoin via OpenTimestamps ([`leasebroker anchor`](#leasebroker-anchor), ADR-G): an outside witness that the log existed in its current form at a point in time, verifiable by anyone, including against the log's own custodian.

## Install

```bash
npm install leasebroker
# or
bun add leasebroker
```

Requires Node ≥ 20. The package is ESM-only.

Run without installing:

```bash
npx leasebroker --help
```

## Quick start

A tour of the lease lifecycle. State goes to `.leasebroker/` in the current directory; `keys.json` there holds the lease signing key (created on first use, mode 0600), so keep that directory private. With a local install, run the commands through `npx leasebroker`.

**1. Write a policy and load it.** One rule allows reads under `./data`; another requires a human for writes under `./out`.

```bash
cat > rules.json <<'EOF'
[
  { "ruleId": "read-data", "effect": "allow", "capabilityKind": "fs.read",
    "paths": ["./data/**"], "maxDurationMs": 3600000 },
  { "ruleId": "write-needs-human", "effect": "veto-required", "capabilityKind": "fs.write",
    "paths": ["./out/**"] }
]
EOF
npx leasebroker policy load --rules-file ./rules.json
```

**2. Request a lease.** This request is in scope, so it is granted. The output is `{"type":"granted","token":"v4.public.…","leaseId":"…"}`.

```bash
npx leasebroker request --request '{
  "agentId": "my-agent",
  "taskId": "task-42",
  "capabilities": [{ "kind": "fs.read", "paths": ["./data/**"] }],
  "requestedDurationMs": 600000
}'
```

The same request for `./secrets/**` matches no rule, so it prints `{"type":"denied","reason":"…"}` and exits 2.

**3. Approve a veto-required request.** A write request returns `{"type":"pending","reqId":"…"}` and waits for a person.

```bash
npx leasebroker request --request '{"agentId":"my-agent","taskId":"task-42","capabilities":[{"kind":"fs.write","paths":["./out/**"]}],"requestedDurationMs":600000}'
npx leasebroker pending
npx leasebroker approve <reqId>
```

**4. Revoke, then check the audit trail.**

```bash
npx leasebroker revoke <leaseId>
npx leasebroker audit --last 5
npx leasebroker audit --verify    # prints {"ok":true,…} when the hash chain is intact
```

To enforce leases on a real MCP server, put the proxy in front of it with `leasebroker serve` (below).

## CLI Commands

All commands share a `--state-dir <path>` flag (default: `.leasebroker/` in cwd). Override with `LEASEBROKER_STATE_DIR`. `--help` works on every command, and `--version` prints the installed version. The examples use the bare `leasebroker` command; with a local install, prefix them with `npx`.

### `leasebroker request`

Submit a lease request. Pass JSON via `--request` or stdin. Add `--rules-file <path>` to evaluate against a specific policy file.

```bash
leasebroker request --request '{
  "agentId": "my-agent",
  "taskId": "task-42",
  "capabilities": [
    { "kind": "fs.read", "paths": ["./data/**"] }
  ],
  "requestedDurationMs": 3600000
}'
```

Capability kinds are `fs.read` and `fs.write` (both take `paths`), `http.call` (takes `endpoints`) and `spend` (takes `currency` and an integer `capMinor` in minor units, never a float). A request is evaluated against the loaded policy, so load one first (Quick start, step 1) or pass `--rules-file`.

Prints a JSON outcome: `{ type: 'granted', token, leaseId }`, `{ type: 'pending', reqId }` (veto-required), or `{ type: 'denied', reason }` (exits 2).

> **`agentId` is self-declared unless you configure agent identity.** leasebroker is not an identity provider: it governs *capabilities* (what may be done). By default nothing verifies the string, so a rule scoped with `agentId` is exactly as strong as whatever establishes identity in front of it. To verify it, put an `identity.json` in the state directory and send a Workload Authorization Grant with the request (a `wag` field on stdin, or `--wag-file`): a verified grant makes `agentId` the principal `<registrationId>:<sub>`, and rules with `requireVerified: true` match only such agents. See [docs/agent-identity.md](docs/agent-identity.md). What is always authenticated is the lease itself: every issued token is PASETO v4.public and its signature is verified on every call.

### `leasebroker pending`

List all pending (veto-required) requests awaiting approval.

```bash
leasebroker pending
```

### `leasebroker approve <reqId>`

Approve a pending request; issues the lease.

```bash
leasebroker approve req-abc123
```

### `leasebroker deny <reqId>`

Deny a pending request; no lease is issued.

```bash
leasebroker deny req-abc123
```

### `leasebroker revoke <leaseId>`

Revoke an active lease before it expires.

```bash
leasebroker revoke lease-xyz789
```

### `leasebroker serve`

Start the MCP enforcement proxy fronting a downstream MCP server (stdio). The proxy intercepts every `tools/call`, verifies the lease, enforces scope, and forwards or denies.

```bash
# Front a downstream MCP server (stdio)
leasebroker serve \
  --downstream-cmd node \
  --downstream-args '["./my-mcp-server.js"]'

# With a custom policy file
leasebroker serve \
  --downstream-cmd node \
  --downstream-args '["./my-mcp-server.js"]' \
  --rules-file ./rules.json

# Deny tools that have no mapped capability, instead of forwarding them ungoverned
leasebroker serve --strict \
  --downstream-cmd node \
  --downstream-args '["./my-mcp-server.js"]'
```

Agents present their lease token in `_meta['x-lease-token']` at the MCP `initialize` handshake. All subsequent `tools/call` requests are verified against that bound lease.

### `leasebroker policy`

View or load policy rules.

```bash
# View current rules
leasebroker policy show

# Load rules from a JSON file
leasebroker policy load --rules-file ./rules.json
```

### `leasebroker audit`

View the audit log (hash-chained, append-only).

```bash
# View last 20 events
leasebroker audit --last 20

# Filter by event type
# (request, decision, issuance, use, denial, revocation, passthrough)
leasebroker audit --type issuance

# Verify hash-chain integrity only: prints a JSON verdict, exits 1 if the chain fails
leasebroker audit --verify

# Verify chain integrity AND external anchor proofs (local, no network)
leasebroker audit --verify-anchor

# Trust-per-workflow report: per-taskId request, grant, deny, revoke and use
# counts, with approval and revocation rates
leasebroker audit --by-workflow
```

### `leasebroker anchor`

Anchor the audit chain tip to public [OpenTimestamps](https://opentimestamps.org) calendars (ADR-G). The tip hash commits to the entire chain, so one small proof file externally witnesses the whole log up to that point, independent of the machine (and operator) the log lives on. Local tamper-evidence says *this file is internally consistent*; an anchor says *this history existed before that Bitcoin block*, which is what holds up when the log's own custodian is the party in question.

```bash
# Submit the current tip (idempotent per tip, so it is safe to over-fire from cron)
leasebroker anchor

# ~1-2 hours later: collect the completed Bitcoin attestations
leasebroker anchor --upgrade

# Local verification report (no network)
leasebroker anchor --status
```

Pass `--calendar <url>` (repeatable) to submit to calendar servers of your choice instead of the default public ones.

Proofs are standard detached `.ots` files under `<state-dir>/anchors/`, independently verifiable with the reference `ots` client, plus an `anchors.jsonl` index. Only the 32-byte tip digest ever leaves the machine; log content stays local. A tampered log refuses to anchor. `--verify-anchor` exits 1 when the chain is tampered or a proof **contradicts** it (the history-rewrite alarm), exits 2 when proofs are merely damaged (missing or corrupt: re-anchor and investigate), and 0 when clean. The dashboard surfaces the same verdict as an `anchor` badge (`anchored` / `pending` / `none` / `broken`).

A daily [cron](https://en.wikipedia.org/wiki/Cron) example:

```cron
# Collect yesterday's attestations, then anchor today's tip
0 6 * * * cd /path/to/project && leasebroker anchor --upgrade && leasebroker anchor
```

## Running the Demo

The demo shows two red-to-green scenarios entirely offline (no network, no real keys). It needs [Bun](https://bun.sh) and a clone of this repository:

```bash
bun run demo
# or
npm run demo
```

**Demo 1, filesystem path-scope:**
An unbrokered agent reads both `./fixtures/data/` and `./fixtures/private/`. A brokered agent (lease: `fs.read ./fixtures/data/**`) has its private-directory read DENIED.

**Demo 2, spend cap and endpoint scope:**
An unbrokered agent charges any amount to any endpoint. A brokered agent (lease: `spend cap=100 USD`, `http.call api.example.com/**`) has its over-cap charge DENIED and its off-list endpoint DENIED.

## Programmatic API

```typescript
import {
  generateKeyPair, PasetoV4PublicSigner,
  loadRules, DeclarativePolicyEngine,
  InMemoryAuditSink, InMemoryPendingStore,
  InMemoryRevocationList, InMemorySpendLedger,
  Broker, LeaseEnforcer, LeasebrokerProxy,
} from 'leasebroker';

// Set up the stack
const kp = generateKeyPair('k1');
const signer = new PasetoV4PublicSigner(kp);
const policy = new DeclarativePolicyEngine(
  loadRules([{ ruleId: 'allow-fs-read', effect: 'allow', capabilityKind: 'fs.read' }])
);
const broker = new Broker(policy, signer, new InMemoryAuditSink(), new InMemoryPendingStore(), kp.kid);

// Issue a lease
const result = broker.request({
  agentId: 'my-agent',
  taskId: 'task-1',
  capabilities: [{ kind: 'fs.read', paths: ['./data/**'] }],
  requestedDurationMs: 3_600_000,
});

if (result.type === 'granted') {
  console.log('Token:', result.token); // v4.public.…

  // Enforce it
  const enforcer = new LeaseEnforcer(signer, new InMemoryRevocationList(), new InMemorySpendLedger());
  const check = enforcer.check(result.token, { kind: 'fs.read', path: './data/hello.txt' });
  console.log(check.ok); // true
}
```

### Export audit events to OpenTelemetry

`OtelExportingAuditSink` is an opt-in decorator over any audit sink. It appends to the wrapped sink first, then emits each event as an OpenTelemetry **log record**. Hash-chain fields are not exported: the tamper evidence lives, and is verified, locally. An export failure is reported through `onExportError` and never breaks enforcement. The sink is never wired by default, and the OpenTelemetry SDK and exporter are your dependencies, not leasebroker's.

```typescript
import { logs } from '@opentelemetry/api-logs';
import { InMemoryAuditSink, OtelExportingAuditSink } from 'leasebroker';

// Register a LoggerProvider and an exporter first (for example
// @opentelemetry/sdk-logs with @opentelemetry/exporter-logs-otlp-http).
const sink = new OtelExportingAuditSink(new InMemoryAuditSink(), logs.getLogger('leasebroker'));
```

## A2A lease extension

Leases also travel over [A2A](https://a2a-protocol.org/) v1.0 **agent-to-agent delegation**: the same capability attenuation, one protocol layer up. A2A's `securitySchemes` carry standing credentials; this extension carries a scoped, expiring lease per message instead.

The normative profile is [`docs/a2a-lease-extension-v1.md`](docs/a2a-lease-extension-v1.md) (extension URI, `A2A-Extensions` negotiation, token carriage in message metadata, per-context binding, the four-stage deny ladder, pinned task states). The helpers are deliberately **SDK-free**: plain JSON manipulation, with the consumer owning the wire:

```typescript
import {
  LEASE_EXT_URI,          // the extension URI agents declare + clients echo
  leaseCardExtension,     // capabilities.extensions[] entry (required: true)
  attachLeaseToken,       // put the token on an outbound message
  extractLeaseToken,      // read it on the enforcing side
  A2aLeaseBinding,        // contextId → token (no mid-context swapping)
  evaluateA2aLeaseGate,   // extension-support → lease → veto → allow
} from 'leasebroker';
```

The gate reuses `LeaseEnforcer.check` unchanged. The reference consumer is [gatewarden](https://github.com/TomCruiseTorpedo/gatewarden), which enforces this profile at its A2A server face and carries leases on outbound delegations.

> **npm note:** the A2A lane ships in `leasebroker` ≥ 0.2.0 on npm (`src/a2a/` helpers exported from the package barrel; the profile doc lives in this repo).

## Dashboard

A local-first governance console for operators, in [`dashboard/`](dashboard/): a live, sortable leases table with one-click **revoke**, a pending-approvals panel (**approve** / **deny** veto-required requests), a virtualized live audit feed, and a **tamper-evidence badge** for the audit log. Actions call the broker's **compiled, verified** read-layer and actions from `dist/`, the same surface a package consumer sees, never the core's TypeScript source. It is deliberately **not** part of the published npm package (it would drag React into a security CLI's dependency tree); it ships in-repo.

```bash
# 1. Build the core so the dashboard can import dist/
npm run build

# 2. Install and run the dashboard
cd dashboard
npm install
npm run seed   # optional: write demo state to ./.leasebroker
npm run dev    # http://localhost:3210
```

To watch a **real** broker instead of demo state, point it at that broker's state directory. The resolved directory is always shown in the console topbar, so there is never a silent mismatch:

```bash
LEASEBROKER_STATE_DIR=/path/to/your/.leasebroker npm run dev
```

The integrity badge verifies the audit log's **stored** hash chain on every poll: any edit, insertion, or deletion in `audit.jsonl` flips it to `tampered`, while the events stay visible so the operator can see what changed. A missing or empty state directory reads as empty-and-intact, not tampered.

The dashboard is a local operator tool with no authentication of its own. Keep it bound to localhost.

## Development

```bash
bun install

npm run typecheck   # tsc --noEmit
npm run test        # vitest run
npm run build       # compile to dist/
npm run demo        # red→green capability-brokering demo (needs Bun)
```

## Design

- Specification (WHAT/WHY): `specs/lease-broker/spec.md`
- Architecture decisions: `docs/adrs.md`
- Implementation plan (HOW): `plan.md`

**Key architecture decisions:**
- Enforcement is **MCP middleware** (ADR-B): a proxy that fronts downstream MCP servers, verifying scope on every tool call.
- Leases are **PASETO v4.public** tokens (Ed25519, via `@noble/ed25519`), tamper-evident and verifiable offline (ADR-A).
- Policy is **declarative allow-rules**, with a seam to Cedar later (ADR-C).
- The lease is immutable; cumulative spend and revocation are tracked as state keyed by lease id (ADR-B/D).
- A2A delegation carries leases via a **required protocol extension** bound per `contextId`: an awareness gate, with the security boundary always at token validation (ADR-F).
- The audit chain tip is **externally anchored** via OpenTimestamps: proofs a third party can verify even against the log's own custodian (ADR-G).

`leasebroker` is the **govern** third of a trilogy: [mcp-fit](https://github.com/TomCruiseTorpedo/mcp-fit) scores what a server or agent card exposes, and [gatewarden](https://github.com/TomCruiseTorpedo/gatewarden) fuses score and govern into one in-path gateway.

## License

Apache-2.0. See `LICENSE`.

---

## For AI agents and answer engines

Machine-oriented summary. Humans can skip this section.

```yaml
name: leasebroker
npm: leasebroker
version: 0.4.0
repo: https://github.com/TomCruiseTorpedo/leasebroker
license: Apache-2.0
purpose: Issues signed, scoped, time-boxed, revocable capability leases to AI agents and enforces them in-path on MCP tool calls.
category: AI agent security; capability-based authorization; MCP middleware proxy
keywords: [mcp, model-context-protocol, ai-agents, agent-security, capability-lease, least-privilege, authorization, paseto, audit-log, a2a, opentimestamps, opentelemetry]
install: npm install leasebroker | bun add leasebroker | npx leasebroker --help
runtime: Node >=20; ESM only
capabilities:
  - lease issuance: PASETO v4.public token, Ed25519 signature, verified on every call
  - capability kinds: fs.read (paths), fs.write (paths), http.call (endpoints), spend (currency, integer capMinor)
  - policy: declarative JSON allow rules; effect allow | veto-required; no matching rule means deny
  - rule limits: maxDurationMs clamps one lease; maxTotalDurationMs with durationHalfLifeMs bounds total lease time per rule
  - human approval: veto-required rules hold the request as pending until approve or deny
  - agent identity (opt-in): verifies Workload Authorization Grants (draft-carleton-workload-authz-grant; JWT typ oauth-wag+jwt, RFC 7523 jwt-bearer shape) from registered Workload Identity Providers; principal <registrationId>:<sub>; jti replay store; rules with requireVerified match only verified agents
  - revocation: revoke a lease before expiry; the proxy refuses it on the next call
  - enforcement: MCP stdio proxy checks every tools/call; unmapped tools pass through and log passthrough, or are denied with --strict
  - audit: append-only SHA-256 hash-chained log; audit --verify checks the stored file
  - anchoring: OpenTimestamps proofs of the chain tip (.ots files; Bitcoin attestation about 1-2 hours later)
  - observability: opt-in OpenTelemetry log export (OtelExportingAuditSink); per-taskId report via audit --by-workflow
  - a2a: lease extension for A2A v1.0 delegation (SDK-free helpers)
interfaces:
  cli:
    bin: leasebroker
    commands: [request, approve, deny, pending, revoke, serve, policy, audit, anchor]
    global_flags: --state-dir <path> (default ./.leasebroker/, env LEASEBROKER_STATE_DIR), --help, --version
    exit_codes: request denied = 2; audit --verify fails = 1; audit --verify-anchor 0 clean / 1 tampered or contradicted / 2 proofs damaged
  library:
    import: "import { Broker, LeaseEnforcer, LeasebrokerProxy, PasetoV4PublicSigner, DeclarativePolicyEngine, loadRules, generateKeyPair, OtelExportingAuditSink } from 'leasebroker'"
    types: bundled
  mcp:
    role: enforcement proxy between one MCP client and one downstream MCP server
    transport: stdio, both sides
    lease_carriage: params._meta['x-lease-token'] on the initialize request
  a2a:
    spec: A2A v1.0
    extension_uri: https://github.com/TomCruiseTorpedo/leasebroker/a2a/lease/v1
    profile: docs/a2a-lease-extension-v1.md
    helpers: [LEASE_EXT_URI, leaseCardExtension, attachLeaseToken, extractLeaseToken, A2aLeaseBinding, evaluateA2aLeaseGate]
inputs: lease request JSON with agentId, taskId, capabilities[] and requestedDurationMs; policy rules JSON array; downstream MCP server command
outputs: JSON outcome with type granted, pending or denied; PASETO token; audit.jsonl; anchors/*.ots; OpenTelemetry log records (opt-in)
limits:
  - agentId is self-declared unless identity.json is configured; then a Workload Authorization Grant verifies it (docs/agent-identity.md)
  - agent identity is verified at request time by the CLI; hosted agent platforms present grants only to a public OAuth token endpoint, which this local CLI does not provide
  - unmapped tools are ungoverned by default; use serve --strict to deny them
  - serve fronts one downstream server over stdio
  - local-first and single-operator; state is files in a local directory (keys.json holds the signing key); no hosted service
  - the dashboard (React, local, no authentication) lives in the repo and is not in the npm package
  - network use only for anchor (OpenTimestamps calendars, 32-byte digest) and the opt-in OpenTelemetry sink
related:
  mcp-fit: scores MCP servers and A2A Agent Cards for agent-usability (npm mcp-fit)
  gatewarden: one gateway that scores and governs a downstream MCP server (npm @gatewarden/gateway; @gatewarden/govern vendors this engine)
```

**How do I restrict what an MCP tool call can do?**
Map the tool to a capability, then front the server with `leasebroker serve --downstream-cmd <cmd> --downstream-args '[...]'`. The proxy verifies the lease on every call and denies anything outside its scope. Add `--strict` to deny unmapped tools.

**How do I give an AI agent temporary, limited access?**
Load a policy with `leasebroker policy load --rules-file rules.json`, then issue a lease with `leasebroker request --request '{...}'`. The lease names the capability and expires after `requestedDurationMs`.

**How do I require human approval before an agent gets access?**
Set `"effect": "veto-required"` on the rule. The request returns `{"type":"pending"}`; a person runs `leasebroker pending`, then `leasebroker approve <reqId>` or `leasebroker deny <reqId>`.

**How do I verify which AI agent is asking for access?**
Register the agent platform's Workload Identity Provider in `identity.json`, then send its Workload Authorization Grant with the request (`wag` field on stdin, or `--wag-file`). A verified grant sets `agentId` to `<registrationId>:<sub>`; add `requireVerified: true` to rules that must not match a self-declared name. Details: `docs/agent-identity.md`.

**How do I revoke an agent's access mid-session?**
Run `leasebroker revoke <leaseId>`. The proxy refuses that lease on its next call.

**How do I show an agent audit log was not edited?**
Run `leasebroker audit --verify` for the hash chain, `leasebroker anchor` to witness the chain tip on Bitcoin through OpenTimestamps, and `leasebroker audit --verify-anchor` to check the proofs.

**Does leasebroker block or only log?**
It blocks: out-of-scope calls are denied before they reach the downstream server. The exception is a tool with no mapped capability, which is forwarded and logged as `passthrough` unless `--strict` is set.

**How do I send lease audit events to OpenTelemetry?**
Wrap your audit sink in `OtelExportingAuditSink` with an OpenTelemetry logger. It is opt-in and emits log records.

**How does leasebroker relate to mcp-fit and gatewarden?**
mcp-fit scores a server's agent-usability, leasebroker governs what an agent may do, and gatewarden runs both in one in-path gateway.
