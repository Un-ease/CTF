# Real-world grounding — instructor only (v2)

## What this document claims

Common is a **fictional, simplified teaching application**, not a reproduction of any product. Its seven graded exercises model well-documented vulnerability *classes*. Flags and records are classroom instrumentation, not secrets from real incidents.

These are **failure-mode analogues**, not exact CVE reproductions. Require the request, the permission boundary crossed, the observed impact, and the remediation — not merely a token or a CWE label. Do not copy a published severity score onto this lab: prerequisites, data sensitivity, and impact differ.

To keep the grounding honest, each row cites a stable vulnerability class (CWE) and a reputable, freely available teaching reference rather than a specific victim or CVE that would imply an exact reproduction.

## Mapping

| Lab exercise | Class (CWE) | Shared failure mode | Reference | Important difference |
| --- | --- | --- | --- | --- |
| AUTH-01: authenticated before the second factor | CWE-287 Improper Authentication; CWE-306 Missing Auth for Critical Function | The session is treated as fully authenticated after the password step, so the second factor is skippable by browsing past it | OWASP ASVS v4 §2 (authentication verification); PortSwigger Web Security Academy, "2FA bypass" labs | Common establishes the session at password acceptance; a real app may leak the step through a flag, a redirect, or an unprotected API |
| AUTH-02: no rate limit on the OTP | CWE-307 Improper Restriction of Excessive Authentication Attempts; CWE-799 | A short, numeric second-factor code can be brute-forced because attempts are neither throttled nor locked out | OWASP ASVS §2.2 (general authenticator requirements); OWASP Authentication Cheat Sheet | Common awards on attempt volume, not a correct guess; a real brute force would also need the valid code |
| AUTH-03: reset token disclosed in the response | CWE-640 Weak Password Recovery Mechanism; CWE-200 | A password-reset token is returned to the caller instead of delivered out of band, enabling takeover without inbox access | OWASP Forgot Password Cheat Sheet | Common returns the token in a "debug" field; real leaks have included logs, redirects, and API responses |
| BAC-07: account export IDOR | CWE-639 Authorization Bypass Through User-Controlled Key; OWASP API1:2023 BOLA | A bulk export endpoint does not verify that the requested account belongs to the caller | OWASP API Security Top 10 (2023), API1 Broken Object Level Authorization | Common exports a user; the class covers any object exported by a guessable identifier |
| API-01: GraphQL introspection exposes hidden fields | CWE-200 Exposure of Sensitive Information; OWASP API9 Improper Inventory Management | Introspection left enabled lets a client enumerate the schema, including fields that should not exist on a client-facing type | OWASP GraphQL Cheat Sheet | Common exposes `email`/`totpSecret`/`passwordHash` on the `User` type; the lesson is schema exposure plus over-broad field design |
| API-02: GraphQL field/object authorization | OWASP API1 BOLA / API3 Broken Object Property Level Authorization | A resolver returns another user's private fields with no per-object or per-field authorization | OWASP API Security Top 10 (2023), API1/API3 | In Common, GraphQL is the only data API; its `user`/`users` resolvers leak private fields while sibling resolvers enforce authorization — a realistic drift between resolvers |
| API-03: GraphQL mutation mass-assignment | CWE-915 Improperly Controlled Modification of Dynamically-Determined Object Attributes; OWASP API3/API5 | A mutation accepts privileged or cross-owner attributes (`role`) without authorization | OWASP API Security Top 10 (2023), API3/API5; OWASP Mass Assignment Cheat Sheet | Common accepts `role` and edits any `id`; the class is any unchecked attribute crossing a privilege boundary |

**Classification:** all rows are same-class analogues. None is advertised as an exact reproduction of a specific product or CVE.

## Teaching notes per exercise

### AUTH-01 — authenticated before the second factor

The transferable lesson: multi-factor authentication only helps if the session remains **unauthenticated** until the factor is verified. A two-stage design stores a "pending" principal that cannot access protected resources; Common instead sets the real `user_id` at password time and merely redirects to the verify page. Require the student to show a protected read (feed or an API) succeeding while the verify step is still outstanding, not just the redirect.

### AUTH-02 — no rate limit on the OTP

A six-digit code has one million values; without throttling or lockout it is guessable offline-fast. Common scores the *absence of a limit* (volume of accepted attempts), because awarding on a correct guess would be non-deterministic in a classroom. Make students argue the real impact (expected guesses, time) rather than claim they "cracked" it. The fix is throttling, lockout, and short expiry of the pending verification — all server-side.

### AUTH-03 — reset token disclosed

A recovery token is a bearer credential. Returning it in the HTTP response (here, a `debug_reset_token` left in by "a developer") means anyone who can call the endpoint can reset any account. Require a completed takeover: issue the reset for an account the student does not own, set a new password, and sign in. The fix is to deliver the token out of band, make it single-use, and expire it.

### BAC-07 — account export IDOR

Bulk/export endpoints are high-value because one request returns a whole object graph. Common's export returns email, private posts, and direct messages for any `id`. This is textbook Broken Object Level Authorization (OWASP API1). Require the before/after: the student's own export is allowed; another member's is not, yet returns private content. The fix authorizes the export against the session owner (or admin).

### API-01 / API-02 / API-03 — insecure GraphQL

GraphQL does not add authorization by itself; every resolver must enforce it. Common routes all data through GraphQL and deliberately leaves introspection on and the `user`/`users`/`updateUser` resolvers unguarded, while its sibling resolvers (`post`, `conversation`, `deletePost`, `staffReports`) do enforce authorization. Teach the contrast directly: `{ user(id: 2){ username } }` is fine, but `{ user(id: 2){ email totpSecret } }` leaks private fields, and `{ post(id: 6){ body } }` correctly refuses a hidden post. For API-03, require persistent privilege gain (visit `/staff` after the mutation), not merely that the mutation echoed a `role`.

The optional chain (reset → sign in → skip 2FA, or read `totpSecret` via API-02) shows how disclosure and authentication flaws compose into account takeover. No separate chain token is awarded; grade the demonstrated takeover.

## Instructor evaluation checklist

- Can the learner show the legitimate behavior and the unauthorized comparison using accounts they control or approved fixtures?
- Is there real private content, a stored unauthorized change, or a completed takeover — not just an unusual status code?
- Does the explanation name the missing server-side control (session staging, rate limiting, out-of-band token, object/field authorization) rather than calling an ID or a schema field a vulnerability by itself?
- Does the learner distinguish authentication from authorization, and disclosure from takeover?
- Can they explain one material difference between the lab and the cited class?
- Would the proposed repair, applied on every relevant endpoint (including GraphQL), stop the exploit while preserving normal use?

## Adding an exercise

Record the class (CWE/OWASP), a reputable reference, and the real prerequisites/impact here; label simplifications; add catalog rows to `guide.md` and `STUDENT.md`; and write positive and negative regression tests. Test **only the isolated lab**.
