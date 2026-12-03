# Common — your security investigation (v2)

Your instructor will give you the lab URL and an account. Test **only that lab**. All its people and data are fictional. Do not scan other sites or the hosting machine.

This edition has **7 discovery flags**, formatted as `COMMON{...}`, across three themes:

- **Broken authentication / two-step verification** (3 flags)
- **Object-level authorization** on the GraphQL account export (1 flag)
- **An insecure GraphQL API** (3 flags) — GraphQL is the app's only data API

> The nine flaws from the earlier edition (profile email leak, exposed backup, traceback, hidden-post reads, profile/role editing, post deletion, private messages, staff API) have been **fixed**. They are now the secure baseline. You can confirm they return `403`/`404`/filtered responses, but they no longer award flags — the new material is where the bugs live.

## How you know you found something

- Some flags appear in a **Flag found** banner after an unexpected action succeeds.
- Some are in a JSON response's **`flags`** field.
- API responses also put discovered flags in the **`X-Lab-Flags`** response header. List-shaped responses use the header instead of changing their format.

To inspect a response in your browser: open Developer Tools → **Network**, perform the action again, select the request, and read **Response** and **Headers**. Your instructor can also show you how to capture a request in a testing proxy.

The banner shows discoveries from the current page; it is **not a saved scoreboard**. Copy each flag into your notes before navigating away.

## Where to look

- **Two-step verification.** Turn it on under **Settings**, then sign out and back in. Watch what the server lets you reach, and how it treats the 6-digit code. There is also a **Forgot your password?** link on the sign-in page.
- **GraphQL is the whole data API.** Everything the app loads or changes goes through `POST /api/graphql` — it takes `{"query": "...", "variables": {...}}`. Open the Network tab and watch the app talk to it. Then ask it what it can do (introspection), and ask it for things you should not be able to see or change.
- **Account export.** One of the GraphQL queries exports an account's full data. Look at which account id it actually lets you export.

Only `/login`, the 2FA step, and the password-reset flow are still plain REST. The old REST data endpoints (`/api/posts`, `/api/users/<id>`, …) are gone.

## What to submit

For each finding, save:

1. The flag.
2. Which account you used.
3. The request: method, URL, headers/body, and changed fields. Do not share your password or session cookie.
4. The relevant response or a screenshot.
5. What should have happened versus what actually happened.
6. Why it matters and one idea for fixing it.

A strange error alone is not always a vulnerability. Public paths, sequential IDs, and version numbers are clues — not automatically bugs, and they do not earn flags on their own. A flag is a classroom confirmation; the request and explanation are your evidence.

The exercises are simplified analogues of publicly documented vulnerability classes. The people, records, and flag strings are fictional; this is not an exact recreation of any product or permission to test it.

## Ground rules

- Start by using the application normally. Understand your own profile, posts, messages, and settings first.
- Work as an ordinary member. If you gain extra privileges, record it, then ask your instructor whether to reset before continuing.
- Leave destructive actions (deletions, password resets, role changes) until the end; they may remove another exercise's evidence or lock you out.
- Do not change another student's account or data. Use separate instances or only the instructor-approved fictional accounts.
- Flags are shared teaching markers, not anti-cheat certificates. A copied flag without a reproduction is not a completed report.
