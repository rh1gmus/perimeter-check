# Manual review

Work through the parts that apply. The aim is a small number of findings you can stand behind, each with a quote. If you looked and found nothing, say what you looked at in `gaps` or the summary.

## Map it first

- List every way in: routes, webhooks, queues, file uploads, scheduled jobs, command-line tools, admin pages.
- For each one: who can call it, what it can read or change, what it trusts.
- List every way out: databases, cloud APIs, other services, email, shell commands.
- Note where secrets enter, and which processes hold them.

## Questions scanners cannot answer

**Access**
- Does each route check that someone is signed in? Look for the one that was forgotten.
- Where a request names a record (an ID in the path or body), does the query also check the owner? Change the number in your head: whose data comes back? (CWE-862, CWE-639)
- Is an admin check done on the server, or only hidden in the page?
- Is identity read from something the user can edit, such as a plain cookie, a header, or an unverified token? If a proxy sets an identity header, can someone reach the app without going through the proxy? (CWE-290)

**Input**
- Follow the engine's code findings back to their source. A constant is harmless; a request value is not.
- Server-side fetches of a user-supplied address can reach internal services and cloud metadata. (CWE-918)
- File names from users: can `../` escape the folder? Where do uploads land, and can they be executed? (CWE-22, CWE-434)
- Redirects to a user-supplied address. (CWE-601)
- State-changing requests that rely on cookies alone. (CWE-352)

**Logic**
- Can steps be skipped, repeated or raced: paying, redeeming, resetting a password?
- Are prices, roles or limits accepted from the client?
- Is there a limit on login, reset and expensive calls? (CWE-307, CWE-770)

**Data and failure**
- What is logged? Look for tokens, passwords and whole request bodies. (CWE-532)
- Do errors fail open? Look for `except: pass` or a catch that carries on around a permission check. (CWE-636)
- What would tell the owner that someone got in? (CWE-778)
- Are backups made, kept away from the thing they back up, and tested?

**Between services**
- Do containers that never talk to each other share a network?
- Does an internal service assume that everyone who can reach it is allowed?
- Does each database account have only the rights it needs?

**AI agents, if the project uses them**
- What can the agent do, and what untrusted text does it read? The dangerous mix is private data, untrusted content, and a way to send data out.
- Do hooks, skills or instruction files run commands? Who can change them?
- Is model output passed to a shell, a database, or a page without checks? (CWE-1427)

**Things outside the folder worth raising**
- DNS records pointing at retired hosts, domain and certificate renewal, who can log in to the registrar, the git host and the cloud account, and whether those accounts use MFA. You usually cannot check these, so list them in `gaps` as questions for the owner.

## Rating

Use the engine's scale, and err towards the lower rating when a condition is unproven:
- critical: usable now with no special access
- high: likely given one common condition
- medium: weakens a defence
- low: hygiene
- info: worth knowing

## Before you write it down

- Could you show someone the exact lines? If not, it is a question for `gaps`, not a finding.
- Did you look for the control elsewhere, such as middleware, a decorator, or the proxy config? Say where you looked in `how`.
- Is the engine already reporting it? Then annotate that finding.
