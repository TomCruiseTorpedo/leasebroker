# Agent identity: Workload Authorization Grants

leasebroker governs what an agent may **do**. By default it does not know who the agent **is**: `agentId` in a request is a self-declared string, and a policy rule scoped to an `agentId` is only as strong as that name. This page describes the opt-in way to close that gap.

leasebroker stays a relying party, not an identity provider. It **verifies** a Workload Authorization Grant (WAG), a short-lived JWT that a Workload Identity Provider (WIdP) signs to name one agent, and derives the agent principal from it. The format follows [draft-carleton-workload-authz-grant](https://datatracker.ietf.org/doc/html/draft-carleton-workload-authz-grant), an individual IETF draft that may still change; all of its rules live in `src/identity/`.

## In one paragraph

Put an `identity.json` in the state directory naming the WIdPs you trust. Send the grant with the request (a `wag` field on stdin, or `--wag-file`). If it verifies, `agentId` becomes `<registrationId>:<sub>`, the lease and the audit log record how the identity was established, and rules with `requireVerified: true` can match it. If it does not verify, the request is refused and the refusal is audited. Without `identity.json`, nothing changes.

## Configuration: `identity.json`

```json
{
  "mode": "required",
  "audience": "https://leasebroker.example.internal",
  "maxGrantLifetimeSec": 600,
  "clockSkewSec": 60,
  "registrations": [
    {
      "id": "platform-a",
      "issuer": "https://idp.platform-a.example/issuers/acme",
      "issuerScope": "dedicated",
      "keys": { "discovery": true }
    },
    {
      "id": "platform-b",
      "issuer": "https://idp.platform-b.example/agents",
      "issuerScope": "shared",
      "tenantClaim": { "name": "tenant", "value": "org_123" },
      "keys": { "jwksUri": "https://idp.platform-b.example/agents/jwks.json" }
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `mode` | `off` (default): grants are refused, not ignored. `optional`: verify a grant when present; plain requests still work. `required`: no valid grant, no lease. |
| `audience` | This broker's identifier. A grant's `aud` must be exactly this value (a string, or a one-element array). |
| `maxGrantLifetimeSec` | Largest accepted `exp - iat`. Default 600. |
| `clockSkewSec` | Tolerance on `exp`, `nbf` and `iat`. Default 60, at most 300. |
| `registrations[].id` | Your local alias for this WIdP. It prefixes every principal, so treat it as permanent once rules or audit records use it. Lowercase letters, digits and hyphens. |
| `registrations[].issuer` | The grant's `iss`, matched exactly. https, no query or fragment. |
| `registrations[].issuerScope` | `dedicated` if the issuer signs only for you. `shared` if one issuer signs for many organizations; then `tenantClaim` is **required**. |
| `registrations[].tenantClaim` | The claim and value that identify your organization under a shared issuer. |
| `registrations[].keys` | Exactly one of: `{ "jwks": [ ...JWK ] }` (inline, offline), `{ "jwksUri": "https://..." }`, or `{ "discovery": true }` (reads `<issuer>/.well-known/openid-configuration`, whose `issuer` must equal the registration's). |
| `registrations[].allowedAlgs` | Default `["ES256"]`. `none` and HMAC algorithms are refused at load. |

The file fails closed at load, with a message per problem: an http issuer, a shared issuer with no tenant claim, two registrations an assertion could both match, a refused algorithm, or `mode` `optional`/`required` with no registrations. A broken file is an error, never read as `mode: off`.

## Sending a grant

```bash
# The grant inside the request JSON, on stdin (argv is visible to other local users)
printf '%s' '{"taskId":"t1","capabilities":[{"kind":"fs.read","paths":["./data/**"]}],"requestedDurationMs":60000,"wag":"'"$WAG"'"}' \
  | leasebroker request

# Or from a file
leasebroker request --wag-file ./grant.jwt --request '{"taskId":"t1","capabilities":[{"kind":"fs.read","paths":["./data/**"]}],"requestedDurationMs":60000}'
```

`agentId` may be omitted; it is filled with the verified principal. A request whose `agentId` disagrees with the principal is denied. A request that supplies its own `identity` field is rejected: only the broker sets it.

A refusal names who must act:

```json
{ "type": "denied", "reason": "grant was already used (jti replay)", "error": "invalid_grant", "actor": "platform" }
```

`actor: "operator"` means this broker's configuration (an unregistered issuer, keys that cannot be fetched). `actor: "platform"` means the grant itself.

## What is checked, in order

1. Header `typ` is `oauth-wag+jwt` (case-insensitive, `application/` prefix optional), so another JWT from the same issuer cannot pass as a grant.
2. Exactly one registration matches: `iss` exact, plus its tenant claim.
3. Keys come only from that registration. `jku`, `jwk`, `x5u` and `x5c` in the token are never used. An unknown `kid` refreshes a remote key set at most once per 30 seconds.
4. `alg` is allowed for the registration; the signature verifies.
5. `aud` is this broker and nothing else.
6. `exp`, `nbf`, `iat` within skew; `exp - iat` within `maxGrantLifetimeSec`.
7. `sub` and `jti` are non-empty.
8. The (registration, `jti`) pair was never accepted before. The replay store (`wag-jti.json`) is written in the same locked transaction as revocations and kept until each grant could no longer be accepted.

The raw grant is never written to the state directory or the audit log.

## Policy

```json
[
  {
    "ruleId": "reporting-bot-reads",
    "agentId": "platform-a:agent_011CYm1BLqPXpQRk5khsSXrs",
    "requireVerified": true,
    "capabilityKind": "fs.read",
    "effect": "allow",
    "paths": ["./reports/**"]
  }
]
```

`requireVerified: true` makes a rule match only grant-verified agents. Combined with `agentId`, the rule can no longer be selected by renaming. Rules with `requireVerified` are left out of the startup note about self-declared `agentId` rules.

## Limits

- **Where grants come from.** A WIdP mints a grant for an audience it knows. Hosted agent platforms mint grants for an OAuth authorization server they discover through MCP authorization metadata, at a public HTTPS token endpoint; they do not hand grants to a local CLI. This feature is for WIdPs you can point at this broker's `audience` (a self-hosted WIdP, one backed by Kubernetes service-account tokens or SPIFFE JWT-SVIDs, or a test issuer). A public token-endpoint face is a separate piece of work.
- **Bearer grants.** A grant stolen within its lifetime works once, for whoever presents it first; the replay store then refuses the second presentation. The draft leaves proof of possession open.
- **No per-agent revocation at the issuer.** Removing an agent means its WIdP stops signing for it; access then lasts at most the grant lifetime plus the lease lifetime. Revoking the agent's leases here still works as before.
- **The A2A lane and `serve`** are unchanged: identity is established at `request` time and travels in the lease.
