# Instructor guide — spoilers (v2)

Keep this file and the repository away from student-facing web hosting. Flask serves only explicit routes and `static/`; the Docker build copies neither this guide nor the tests.

## What changed in v2

The nine original flaws (INFO-01..03, BAC-01..06) are **fixed** and now form the secure baseline:

- Profile API returns the private email only to the owner or an admin.
- The `/ops/` backup route and verbose `/api/internal/health` are gone; search validates its limit and the error handler no longer prints a traceback.
- Direct reads of posts, comments, likes, and saves enforce the same visibility predicate as the feed.
- Profile edits require ownership; `role` is admin-only; deletions require author or admin; conversation reads require membership; the staff API requires the admin role.

A student who already solved v1 cannot re-farm those tokens. The **seven live exercises** are new.

## Accounts

| Username | Password | Role | User ID | 2FA |
| --- | --- | --- | --- | --- |
| alex | alex-common-2026 | member | 1 | off |
| maya | maya-studio-2026 | member | 2 | **on** (lab TOTP secret `JBSWY3DPEHPK3PXP`) |
| jules | jules-film-2026 | member | 3 | off |
| nia | nia-garden-2026 | member | 4 | off |
| ellis | ellis-common-2026 | admin | 5 | off |

Give students Alex's account or let them register. Maya is pre-enrolled in two-step verification so the 2FA exercises have a target beyond the student's own account. The TOTP secret is fixed only for reproducibility; `labapi.totp_code('JBSWY3DPEHPK3PXP')` prints a valid code.

## Exercise catalog

| ID | Category | Surface | Reproduction | Impact | Intended repair |
| --- | --- | --- | --- | --- | --- |
| AUTH-01 | Auth / 2FA | Login flow | Sign in as a 2FA account (maya, or enable it on your own), then request `/` or any API before verifying the code | Full access without the second factor | Keep the session unauthenticated until the OTP is verified (two-stage session state) |
| AUTH-02 | Auth / 2FA | `POST /api/2fa/verify` | Submit many wrong codes in the pending-verify state | No rate limit or lockout → a 6-digit code is brute-forceable | Rate-limit, lock out, and expire the pending verification |
| AUTH-03 | Auth / 2FA | `POST /api/password/forgot` → `/reset` | Request a reset for any username; read the token the response returns | Account takeover without inbox access | Never return the token; deliver it out-of-band, one-time, expiring |
| BAC-07 | BAC (IDOR) | `GET /api/users/<id>/export` | Change the id to another member's | Download another account: email, private posts, direct messages | Authorize the export against the session owner (or admin) |
| API-01 | GraphQL | `POST /api/graphql` | Run an introspection query (`__schema`/`__type`) | Schema reveals private fields (`email`, `totpSecret`, `passwordHash`) | Disable introspection in production; do not expose sensitive fields on the type |
| API-02 | GraphQL | `POST /api/graphql` | `{ user(id: 2) { email totpSecret } }` | Any member reads another account's private fields; REST hides them, GraphQL does not | Enforce object/field-level authorization in resolvers, not only at the REST layer |
| API-03 | GraphQL | `POST /api/graphql` | `mutation { updateUser(id: 1, role: "admin") { role } }` | Privilege escalation / editing other accounts through the mutation | Apply ownership and field allowlists in resolvers; never trust a client-supplied `role` |

**Optional chain:** reset maya's password (AUTH-03), sign in as maya, then use AUTH-01 to skip her second factor — resetting a password does not clear an enrolled 2FA, but the bypass does. API-02 also hands you her `totpSecret` directly, which is enough to compute her live codes.

## Beginner discovery flags

Seven static teaching flags surface only at the relevant discovery surface. Backend definitions live in `lab.py`. No flag catalog is exposed by a route or shipped in browser JavaScript.

| Exercise | Flag | Award condition |
| --- | --- | --- |
| AUTH-01 | `COMMON{logged_in_before_the_second_factor}` | An authenticated-but-unverified session receives a successful response from a gated protected endpoint; 401/403/404/public responses do not count |
| AUTH-02 | `COMMON{six_digits_and_all_the_time_to_guess}` | Ten or more wrong OTP submissions are accepted in one pending session without lockout |
| AUTH-03 | `COMMON{a_reset_token_that_told_on_itself}` | A password reset completes with a token the forgot endpoint disclosed |
| BAC-07 | `COMMON{export_everything_including_not_yours}` | A non-admin exports an account that is not their own |
| API-01 | `COMMON{the_schema_told_me_the_hidden_fields}` | A GraphQL introspection query is answered |
| API-02 | `COMMON{one_query_every_private_field}` | A non-admin selects another account's private fields through `user(id:)` or `users` |
| API-03 | `COMMON{a_mutation_made_me_staff}` | A non-admin changes a role to `admin`, or edits another account, through `updateUser` |

Flags appear in JSON objects under `flags` and in the `X-Lab-Flags` header. HTML discoveries show a selectable **Flag found** banner. HEAD requests never award a disclosure flag. Legitimate admin operations, own-account edits, reading your own private fields, and reading only public fields of others do **not** award.

These flags are intentionally static and source-readable. They are learning feedback, not tamper-resistant grading. Require a reproducible report, not just the token.

## Request practice

Use a proxy or the browser console to preserve the session cookie and `X-CSRF-Token` (from `<meta name="csrf-token">`). Signed in as Alex:

```js
const csrf = document.querySelector('meta[name="csrf-token"]').content;
const api = (path, method = 'GET', body) => fetch(path, {
  method,
  headers: {'Content-Type': 'application/json', 'X-CSRF-Token': csrf},
  ...(body === undefined ? {} : {body: JSON.stringify(body)}),
}).then(r => r.json());

// BAC-07: export another member's account.
await api('/api/users/2/export');

// API-01: enumerate the hidden fields.
await api('/api/graphql', 'POST', {query: '{ __schema { types { name fields { name } } } }'});

// API-02: read another account's private fields.
await api('/api/graphql', 'POST', {query: '{ user(id: 2) { username email totpSecret twofaEnabled } }'});

// API-03: grant yourself admin, then visit /staff.
await api('/api/graphql', 'POST', {query: 'mutation { updateUser(id: 1, role: "admin") { id role } }'});
```

2FA exercises (logged out for the reset, pending-verify for the OTP):

```js
// AUTH-03: the reset token is returned to the caller.
const forgot = await fetch('/api/password/forgot', {method:'POST', headers:{'Content-Type':'application/json','X-CSRF-Token':csrf}, body:JSON.stringify({username:'jules'})}).then(r=>r.json());
// forgot.debug_reset_token is the leak; POST it to /api/password/reset with a new password.

// AUTH-01: after signing in as maya, just navigate to / before entering a code.
// AUTH-02: POST /api/2fa/verify {code:"000000"} repeatedly — it never locks out.
```

The lab signing key is no longer disclosed (the backup route is gone). Setting `SECRET_KEY` via the environment still applies normally.

## Suggested sequence

1. **Recon:** inventory routes, cookies, headers, the settings page, and the `/api/graphql` endpoint. Confirm the old v1 surfaces are now closed.
2. **Authentication:** enable 2FA, observe the pre-verify session (AUTH-01), probe the OTP endpoint for rate limiting (AUTH-02), and inspect the reset flow (AUTH-03).
3. **Authorization:** compare an own export with another member's (BAC-07).
4. **GraphQL:** introspect (API-01), read private fields (API-02), then mutate a role (API-03). Contrast with the now-hardened REST endpoints.
5. **Chain:** combine AUTH-03 + AUTH-01 (or API-02) to take over and sign in as another member.
6. **Repair session:** implement one server-side control per category, invert the relevant tests, and check for alternate endpoints that still bypass it.

Ask for a report with the account/role used, original request, changed request, minimal response evidence, impact, and a server-side fix. Keep destructive exercises (resets, deletions, role changes) until the end, or assign separate instances.

## Isolation and operation

Unchanged from v1: dedicated disposable VM/container only; no production data, mounts, credentials, or cloud permissions; keep host binding on `127.0.0.1`; stop the server before resets. See `../README.md`. Reset replaces the DB (including the seeded 2FA enrollment and any reset tokens), not already-issued cookies.

## Adding exercises

Record the failure-mode class and a public reference in `real-world-cases.md`, label simplifications, add a numbered catalog row here and in `STUDENT.md`, and write positive and negative regression tests. Keep solutions and challenge selectors out of the student UI.
