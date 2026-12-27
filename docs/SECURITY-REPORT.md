# SignalForge security report

**As of:** 2026-11-28, verified against commit `33127fc` on `master`
("Replace the Angular favicon with the SignalForge logo (#70)").

Each claim below was checked against the repository at that commit, its git
history, its tests and `docs/DECISIONS.md`, unless a different source (a
measurement on the hosting platform, a GitHub setting, an owner's account)
is named next to it.

---

## 1. Summary

SignalForge is a SOC-style dashboard demo (Angular 21, FastAPI, Python 3.13)
with simulated data. It is not a SIEM and monitors no real network. It is
deployed as one public demo on Render with public read-only demo accounts.

Security work was done in small pull requests. Each one names its finding,
adds tests that fail against the previous code, and records the decision,
the rejected alternatives and what was not verified in `docs/DECISIONS.md`.

The main results:

- The public demo shows only simulated IP addresses from the documentation
  ranges, and refuses lookups of any other address before an external
  service is called.
- The WebSocket stream no longer puts its credential in a URL, ends with the
  session, caps connections and message size, and refuses client messages.
- Rate-limit keys cannot be chosen by the client through `X-Forwarded-For`;
  a short chain fails closed.
- Python dependencies are hash-locked and audited, npm runtime packages are
  audited, GitHub Actions are pinned to commit SHAs, and Dependabot proposes
  updates after a cooldown.
- A set of smaller hardening items (CSP scope, CORS, bcrypt off the event
  loop, token placement, error output, quotas, ownership, CSV export).

There has been no external penetration test and no formal audit. The code
reviews were carried out by the owner with AI assistance (Claude Code), and
the owner reviewed, decided and approved every finding before any change was
merged. See [Limitations](#7-limitations).

---

## 2. Scope and threat model

**System.** One FastAPI process (single uvicorn worker) serving the API, a
WebSocket event stream and the built Angular SPA from the same origin, behind
Render's proxy. Optional PostgreSQL through `DATABASE_URL`; in-memory without
it. External services: AbuseIPDB, ipinfo, Groq (only when their keys are
set and demo mode allows them).

**Demo mode.** On unless `DEMO_MODE` is exactly `false` after trimming and
lower-casing (`backend/store.py`, "Fail closed"). In demo mode a middleware in
`backend/main.py` refuses every request other than `GET`, `HEAD` and
`OPTIONS` with `403 {"detail": "Read-only demo"}`, except `POST /auth/login`
and `POST /auth/logout`. "Read-only" in this report means exactly that: login
and logout are the only writes the demo accepts.

**Production state, checked 2026-11-28.**
- `GET https://signalforge-api-ah1q.onrender.com/api/config` (an
  unauthenticated, read-only request with `curl`) returned `200` with
  `{"demo_mode":true}`, plus the API security headers (`default-src 'none'`
  CSP, `no-store`, HSTS, `nosniff`, `X-Frame-Options: DENY`).
- Owner-reported: `DEMO_MODE` is not set in the Render environment, so the
  default (on) applies, and the live site shows the demo banner.

**Data.** In demo mode the stream, stats, alerts and listed incidents use a
built-in pool of 36 simulated addresses, 12 from each IPv4 documentation
range (RFC 5737: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), with ASNs
from the documentation range AS64496-64511 (RFC 5398) and the organisation
"Simulated network" (`backend/simulated_pool.py`). The IP lookup routes
accept only pool addresses (`store.validate_lookup_ip`); any other address
gets `404` before AbuseIPDB, ipinfo or Groq is called.

**Assets.**
- Session cookies and WebSocket tickets.
- The owner's paid or quota-limited API keys (Groq, ipinfo, AbuseIPDB).
- Availability of the single demo instance.
- Third parties: real hosts must not be shown as attack sources.

**Attackers considered.**
- An anonymous visitor on the internet.
- A signed-in visitor using the public demo accounts (their passwords are
  published, so this is effectively anyone).
- A signed-in user of a deployment with `DEMO_MODE=false` (for
  authorisation findings that do not apply to the public demo).

**Out of scope.** Render's and Cloudflare's own infrastructure, raw TCP
floods below the WebSocket layer, and the owner's developer machine.

---

## 3. Method

- Reviews of the code and of each diff, asking how an attacker could abuse
  each change and what stops them. The owner carried them out with AI
  assistance (Claude Code), and reviewed, decided and approved every finding
  before any change was merged. Earlier reviews numbered their findings L1 to
  L9; those IDs are kept below where they exist.
- Attack-style regression tests: `backend/tests/test_security.py` covers
  token confusion, JWT attacks (`alg: none`, forged signatures, tampered
  claims), a route-auth check that finds every route from the OpenAPI schema,
  SSRF and demo mode. RBAC cases live in `testing/permission-matrix.json` and
  run against both the real API and the frontend's mirror of the rules.
- Mutation checks: new security tests were run against the previous code
  and recorded as failing there (for example "30 of the 49 backend tests
  fail" for the simulated-IP change). The counts are in each DECISIONS entry.
- Measurements, both local (uvicorn, sockets, memory) and on Render. The
  Render measurements are the owner's notes in `docs/DECISIONS.md`; they were
  not re-run for this report.
- CI gates on every pull request: backend lint and tests, frontend lint, unit
  tests and build, end-to-end tests in three viewport projects, lock
  reproducibility, and dependency audits.

---

## 4. Findings

Severity is a judgment for this deployment (a public demo with simulated
data), with the reason in one sentence. "Fixed in" names the pull request or
commit. "Verified by" names tests at `33127fc`.

| ID | Area | Severity (reason) | What was wrong | Fix | Fixed in | Verified by |
|---|---|---|---|---|---|---|
| D1 | Demo data | **Medium.** Real third-party hosts were shown as the source of attacks they never made, and any visitor could spend the owner's API quotas on any address. | The demo streamed real addresses (the AbuseIPDB blacklist or a bundled Censys scanner sample) beside generated attacks, and accepted lookups of any public address. | Demo mode uses only the simulated pool; lookups outside it get `404` before any outbound call; stored incidents with other source IPs are hidden, not deleted. The unused Censys sample file and the `sample` feed state were removed in a follow-up (DECISIONS 2026-12-05). | #68 (`f5f41cb`) | `test_demo_simulated_ips.py` (startup with every outbound call recorded; 404 on 4 outside addresses on each of 6 lookup routes), `e2e/simulated-ips.e2e.ts` |
| W1 | WebSocket | **Low.** The ticket lives 5 minutes and the logs are readable only by the owner and the host, but it was a session credential written to logs. | The ticket was in the query string, so uvicorn and proxy access logs recorded it on every connect (CWE-598, the owner's classification). | The ticket is sent as the first message; a `?ticket=` in the URL is ignored; nothing in that path is logged. | #36 (`74dd49a`) | `test_ws_first_message.py`, `e2e/ws-ticket.e2e.ts` |
| W2 | WebSocket | **Low.** Only simulated read-only events leaked, and only to a holder of a once-valid session. | An open stream kept receiving events after logout, user deletion, role change or password reset. | Session checks at the handshake, before every message and every 2 s while idle; close code 4001. | `83ac9f2`, `d83dec1` | `test_ws_revocation.py` |
| W3 | WebSocket | **Low.** Same data as W2; it needed a session that had once been valid. | A stream outlived its 8-hour session. | The ticket carries the session expiry (`sexp`); the stream closes with 4001 when it passes; a ticket without a usable expiry is refused. | #37 (`b999697`) | `test_ws_session_expiry.py`, `e2e/ws-session-expiry.e2e.ts` |
| W4 | WebSocket | **Medium.** One client could make the single instance stop answering `/health` (measured locally), and the server buffered a 15 MiB frame before any check. | No connection cap, unauthenticated sockets held for up to 5 s each, uvicorn's default 16 MiB message size, and a stream that read nothing from the client. | At most 20 sockets per client IP and 500 in total (429 before the upgrade); `--ws-max-size 8192` (1009); the first message is capped at 4096 characters (4001), with a 5 s timeout (4408); any client frame after `ready` closes with 1008. | #41 (`a41082f`, `f3fc80f`) | `test_ws_limits.py`, `test_ws_max_size_uvicorn.py` (real uvicorn), `threats.service.close-codes.spec.ts` |
| P1 | Proxy chain, rate-limit keys | **Medium.** Per-IP limits, including the per-IP login limit, could be bypassed by forging `X-Forwarded-For`; the per-account login lockout still held. | One `TRUSTED_PROXY_HOPS=3` for both paths. Measured on Render (owner's notes): HTTP requests carry 2 `X-Forwarded-For` entries and WebSocket upgrades 1, so a forged entry became the key on HTTP, and honest users shared one bucket. | Separate `TRUSTED_PROXY_HOPS_HTTP` (Render: 2) and `TRUSTED_PROXY_HOPS_WS` (Render: 1); startup refuses the old variable. | #43 (`f402c79`) | `test_proxy_hops.py` (every row of the measured table) |
| P2 | Proxy chain, rate-limit keys | **Medium.** Same impact as P1, through the fallback path. | On a chain shorter than `hops` the key fell back to the socket address, but Render's uvicorn trusted every peer and replaced that address with the leftmost, client-chosen entry. Measured on Render (owner's notes): a forged entry appeared as the client in the access log. | A short chain returns the fixed key `xff-short-chain` (fails closed, one warning per process with counts only); uvicorn runs with `--no-proxy-headers`; `redirect_slashes=False`, so the app never builds an `http://` redirect. | #46 (`d93b490`) | `test_client_ip_fail_closed.py`, `test_proxy_headers_uvicorn.py` (real uvicorn with `FORWARDED_ALLOW_IPS='*'`), `test_slash_redirects.py` |
| S1 | Python supply chain | **Low.** It was hygiene, not an exploited issue, but each Render build could install untested versions. | Open version ranges (uvicorn unpinned) and no hashes. | pip-tools locks with every transitive package pinned and hashed; `--require-hashes` in CI, the e2e venv and `build.sh`; uvicorn 0.54.0, the version the proxy and message-size flags were measured against. The first `pip-audit` run found PYSEC-2026-4320 in certifi, so certifi was raised (floor `2026.10.19`). | #48 (`b489797`) | CI `python-lock` (recompile on Linux must match byte for byte), `pip-audit` |
| S2 | npm supply chain | **Low.** The critical and high advisories were in build tooling or in code paths the app does not use. | `npm audit --omit=dev` reported two `@angular/router` advisories (high) and three `dompurify` advisories (low); the full tree had two critical (`piscina` via `@angular/build`). | Updated in range (framework 21.2.26, CLI and build 21.2.31, `dompurify` 3.5.0), `npm audit fix` without `--force`, and a CI `npm-audit` job. | #49 (`6a5a796`) | CI `npm-audit` |
| S3 | CI supply chain | **Low.** Exploiting it needs control of an upstream action repository. | Actions referenced by movable tags. | Every `uses:` names a full commit SHA with the tag as a comment; Dependabot moves both. | #50 (`5c2a958`) | `.github/workflows/ci.yml` |
| L1 | Headers | **Low.** SPA pages under `/docs*` lost their CSP in production; no injection point was known. | Any path starting with `/docs` or `/redoc` skipped the CSP, even with the API docs off. | Only the exact paths `/docs`, `/docs/oauth2-redirect` and `/redoc` skip it, and only while `ENABLE_API_DOCS=true`. | #59 (`b355232`) | `test_docs_csp.py` |
| L2 | CORS | **Low.** Production is same-origin, but credentials were allowed for an origin whose site no longer existed. | Every method and header allowed; a hard-coded origin for a deleted static site. | Origins only from `CORS_ORIGINS` (exact origins; none when unset); a wildcard, path, trailing slash or uppercase stops startup; methods `GET`, `POST`, `PATCH`, `DELETE`; header `Content-Type` only. | #59 | `test_cors.py` |
| L4 | Availability | **Low.** It was triggered only by an admin or manager action, and paused the server for about 0.25 s each time. | bcrypt (12 rounds) ran on the event loop during user creation and admin password resets, pausing every request and stream. | `run_in_threadpool` for every hash and verify, with a re-check after the await (409 if the user changed meanwhile). | #59; `04d8237` (#37) | `test_create_user_threadpool.py`, `test_admin_reset_threadpool.py` |
| L6 | Secrets in transit | **Low.** The token reached only ipinfo's URL and local error messages. | The ipinfo token was a query parameter, so it could end up in request lines and httpx error text. | `Authorization: Bearer` header; a failed lookup logs the exception type and status only. | #59 | `test_ipinfo_token.py` |
| L9 | Error output | **Low.** It appeared only in startup logs, which only the owner can read. | A failed migration printed Alembic's full traceback, which can hold SQL and connection details. | One line: the last error line, URL credentials masked, at most 300 characters. Startup still stops. | #59 | `test_migration_output.py` |
| L7 | Rate limits | **Low.** Unlimited in-memory reads behind a login on a single instance. | Several GET routes had no limit. | `READ_LIMIT` 120/minute and `DB_READ_LIMIT` 60/minute per client IP and route; `/health` and the SPA stay unlimited for uptime checks and link crawlers. | #60 (`0a226c9`) | `test_read_limits.py` |
| L8 | Cost and quotas | **Medium.** The demo accounts are public, so anyone could spend the owner's Groq, ipinfo and AbuseIPDB quotas. | No per-user quotas on routes that call paid or quota-limited services; Groq client defaults (60 s timeout, 2 retries); no `Retry-After`. | Quotas keyed by a SHA-256 of user and client IP together (AI summary 5/minute and 50/day, plus a 500/day global cap; geolocation and AbuseIPDB 20/minute and 300/day), counted only when the service is really called; Groq `timeout=10.0, max_retries=0`; `Retry-After` on every rate-limit 429, which the frontend honours. | #60 | `test_external_quotas.py`, `test_groq_timeout.py`, `test_retry_after.py`, `threats.service.retry-after.spec.ts` |
| L3 | Authorisation | **Low.** It was not exploitable on the public demo, where hunt writes are refused; it mattered only with `DEMO_MODE=false`. | Any signed-in user could delete anyone's saved hunts, and one user could fill the global cap of 100. | `created_by` from the session; delete only by the creator or the admin (a hunt with no owner: admin only); 404 for unknown ids; caps of 20 per user and 100 in total; `READ_LIMIT` on the list. | #61 (`ec84e5a`) | `test_hunt_ownership.py`, `testing/permission-matrix.json` (9 delete-hunt rows), `threat-hunting.component.owner.spec.ts` |
| E1 | Export | **Low.** A formula needs a crafted incident title (from a rule name in a non-demo deployment), and the analyst has to open the CSV in a spreadsheet. | CSV cells were quoted but not neutralised, and spreadsheets run a quoted `=...` cell (CWE-1236). | A cell starting with `=`, `+`, `-`, `@`, tab or carriage return gets a leading apostrophe, then the usual quoting. JSON is built with `JSON.stringify` from typed items; Markdown escapes `\` first, then `|`, backtick, `[`, `]` and `<`, and turns line breaks into spaces. No defanging. | #64 (`5bbac39`) | `export.utils.spec.ts` (34), `export-menu.formats.spec.ts`, `threat-table.export.spec.ts`, `incidents.export.spec.ts` |
| O1 | Public assets | **Low.** It was a privacy issue for third parties in a marketing image, with no system impact. | The link-preview screenshot showed source IP addresses. | The address column is replaced with the text `x.x.x.x` before publishing (masking, not blur, so nothing can be recovered from it). | #47 (`16ab1e1`); retaken in #66 (`558e580`) | Visual check of `frontend/public/og-image.png`; `scripts/check-og-tags.mjs` checks the tags and the image size |
| A1 | Authorisation | **Low.** Not exploitable on the public demo, where alert writes are refused; it mattered only with `DEMO_MODE=false`, and alerts are simulated and kept in memory only. | `PATCH /api/alerts/{id}` checked the session and nothing else: any signed-in user could take or dismiss any alert, and set a dismissed alert back to acknowledged. | `authz.check_alert_patch` (through `check_alert_work`): an analyst changes a new alert or their own, a manager or an admin any alert, else `403`; a closed (`dismissed`) alert gets `409` for everyone. An invalid body gets `422` before any of it. | #80 (`b75cb2d`) | `test_alerts_take_owner.py`, `test_alerts_close_verdict.py`, `testing/permission-matrix.json` (take and close rows) |
| A2 | Authorisation | **Low.** A workflow rule, not a security boundary: any user can still open a case for the same IP through `POST /api/incidents/from-ip`. | `POST /api/alerts/{id}/case` checked nothing about the alert, so an analyst could open a case from another analyst's alert or from a closed one. | The same rule as Take and Close (`authz.check_alert_work`): `403` for an analyst on someone else's alert, `409` on a closed alert for everyone; a refused request creates no case. | #86 (`183b89a`) | `test_alert_case_owner.py` (memory and database), `testing/permission-matrix.json` (create case rows) |
| A3 | Authorisation, races | **Low.** Only a manager or an admin could act on the stale view, and only on simulated alerts outside demo mode. | The server never knew which owner the caller saw, so a manager could take over or close an alert they believed was unowned after an analyst had taken it. | Optional `expected_owner` on `PATCH /api/alerts/{id}`: when it is sent and differs from the current owner, `409` "This alert's owner changed since you loaded it" and nothing changes. It is checked after the `403`, so an analyst still gets `403`. The UI sends the owner it showed. | #86 (`183b89a`) | `test_alerts_expected_owner.py`, `testing/permission-matrix.json` (stale owner rows), `alerts.expected-owner.spec.ts` |
| A4 | Input validation | **Low.** The summary is stored only in memory outside demo mode and shown as text (no HTML), so the impact is misleading display, not injection. | A close summary refused control characters and the bidi overrides and isolates, but accepted other invisible characters (U+200E, U+200F, U+061C, U+200B, U+2028, U+2029), which can hide text or make it display as other text. | Server and client refuse Unicode categories `Cc`, `Cf`, `Zl` and `Zp` (`422`), except U+200D (zero width joiner) for emoji sequences; the length (280 after trimming, 1000 raw) is counted in code points on both sides. Since `case-close-verdict` (2026-12-09) a case's close summary follows the same rules (`schemas.IncidentPatch`, `422` before the case is looked up); unlike alerts it is stored in the database when `DATABASE_URL` is set, and shown as text. | #85 (`7d57046`), `case-close-verdict` | `test_alert_summary_characters.py`, `test_alerts_close_verdict.py`, `test_incident_close_verdict.py` |
| C1 | Output encoding, untrusted text | **Low (preventive).** No defect: the endpoint fields are new and simulated, but a command line is attacker-shaped text in any real EDR feed, so the controls ship with the field. | Alert rows now show a host, user, process and command line. Rendered as HTML, a command line could inject markup or script; a hidden bidi override (U+202E) or control character could make it read as another command; an unbounded one could bloat every alerts poll. The process tree (`endpoint.processes`, 2026-12-27) adds the same text per node, and a malformed tree (a cycle, a node that is its own parent, two roots, a dangling parent, a huge list) could hang or mislead a view that walks it. | Server (`backend/endpoint_context.endpoint_text`): `Cc`, `Cf`, `Zl` and `Zp` characters become a visible `\u{XXXX}` escape (never refused or dropped, since they are evidence), then each field is cut in code points without splitting an escape: command line 1024 (`command_line_truncated`), hostname 63, user 104, process names 64. Client: interpolation only (no `innerHTML` anywhere in the app), `dir="ltr"` with `unicode-bidi: isolate`, the row cut at 160 graphemes (`Intl.Segmenter`, code points as fallback) with the full text in the open row. Process tree: `endpoint_context.validate_process_tree` runs on every tree, simulated ones included: at most 16 nodes and depth 8, unique guids of at most 64 code points with no escaped character, integer pids from 0 to 2³²−1, a known verdict, exactly one root, no dangling parent, a loop (not recursion) from the root that must reach every node, and the alerting guid present; every node string gets the same cleaning and caps, and `parent_name` comes from the parent node. An invalid tree is dropped whole (`processes: null`). The client view and its second check come in the next PR. | `edr-alert-rows`, `edr-process-tree` | `test_alert_endpoint.py` (escapes, caps, HTML kept as text, documentation and internal addresses only), `alert-row-text.spec.ts`, `alerts.edr-rows.spec.ts` (hostile command line, host, user and process names render no element and run nothing), `e2e/alerts-edr-rows.e2e.ts`, `test_process_tree.py` (HTML kept as text, bidi and NUL escaped, 1 million character strings capped; cycles, self-parents, two roots, dangling parents, duplicate guids, depth 9, 17 nodes, wrong types and unknown verdicts refused) |
| R1 | Rate limits | **Medium.** Every per-IP limit on a route with a path parameter could be bypassed by changing the id in the path: 30 writes to one alert got `429`, a write to the next alert got `200`. | slowapi's default `key_style="url"` scoped each counter to the concrete path, so `/api/alerts/1` and `/api/alerts/2` had separate budgets (alerts, incidents, rules, users, IP lookups). | `key_style="endpoint"`: each limit counts per route function, so every id shares one bucket. Limits run only inside a matched, decorated route, so unknown paths create no counter. | `security-small-fixes` | `test_rate_limit_route_key.py` (ids and addresses share one limit, other routes and clients unaffected, the counter count stays fixed over many ids and unknown paths, one route per limited function) |
| H1 | Headers | **Low.** The body was already the fixed text "Internal Server Error", so nothing leaked; the response only lost its CSP, `no-store`, `nosniff`, framing and HSTS headers. | Starlette's `ServerErrorMiddleware` sits outside every user middleware, so its `500` for an unhandled error never passed through `SecurityHeadersMiddleware`. | `SecurityHeadersMiddleware` catches the error: if no response has started it sends the same plain-text `500` through its own header-adding path, then re-raises, so the error is still logged and Starlette sends nothing more. | `security-small-fixes` | `test_unhandled_error_headers.py` (real app on an API route, HSTS over HTTPS, the SPA CSP on a non-API path, the error still raised) |

Rows R1 and H1 come from the real-server check of Take and Close
(`docs/DECISIONS.md`, "Failed Take and Close checked against a real
server", 2026-12-02) and were fixed on the `security-small-fixes` branch.

Rows A1 to A4 come from the alerts upgrade and its review (PRs #80 to #86),
after this report's `33127fc`. They were checked against `183b89a`, and
their "Verified by" tests are at that commit. A1 is also recorded in
`docs/DECISIONS.md` ("Take an alert with an owner", 2026-11-30).

Row C1 comes from the EDR-style alert rows (`edr-alert-rows`, 2026-12-23,
recorded in `docs/DECISIONS.md`). Its tests are on that branch. The process
tree part comes from `edr-process-tree` (2026-12-27, also recorded there).
The endpoint data is simulated in every mode; the limits are meant for a
later real feed.

L5 (the session cookie's `Secure` flag) was reviewed and found correct, so
it has no entry: the cookie is `Secure` unless `ENV` is exactly
`development` (`backend/routers/auth.py`). The L5 ID and its result are
owner-reported; neither appears in `docs/DECISIONS.md` or the git history,
and no test asserts the flag.

Known limits of E1, pinned by unit tests so that changing them is a visible
decision: a leading space before a formula character (` =1+1`), and
full-width look-alikes (for example U+FF1D) are not prefixed. In Markdown,
`*` and `_` can still change emphasis but cannot form a link or HTML. How
Excel, LibreOffice and Google Sheets treat the apostrophe was not tested.

---

## 5. Supply chain and CI

**Python.**
- `backend/requirements.in`, `requirements-dev.in` and `requirements-tools.in`
  are compiled by pip-tools with `--generate-hashes`
  (`backend/.pip-tools.toml`).
- Every install uses `pip install --require-hashes --no-deps`.
- `python-lock` recompiles all three locks on Linux and fails on any
  difference from the committed files.
- `pip-audit` fails the job on any advisory in the runtime lock. The dev and
  tools locks are report-only. pip-audit has no severity filter, so any
  runtime advisory blocks.
- `build.sh` stops on any Python version other than 3.13.

**npm.**
- `npm audit --omit=dev --audit-level=high` fails the `npm-audit` job. The
  full tree is report-only.
- Documented "not affected" decisions (DECISIONS 2026-11-23), updated anyway:
  - `@angular/router` SSR denial of service: the app has no server-side
    rendering.
  - `dompurify`: reachable only through `jspdf`'s `html()`, which the app
    never calls.
- At that time the remaining full-tree findings were moderate and in dev
  tooling pinned by `@angular/cli` 21, which only a major upgrade would fix.
- Re-checked on 2026-12-05 (`dependency-updates` branch, DECISIONS
  "Dependency updates and the remaining npm findings"). Before that branch the
  full audit reported 15 (13 moderate, 1 high, 1 critical);
  `npm audit --omit=dev` reported 0. The branch updated `cross-spawn` to
  7.1.2 (the critical, Windows only) and the `minimatch` copies under
  `eslint` and `typescript-eslint` to 11.0.10, in range and lock only. The
  full audit now reports 14 (13 moderate, 1 high), all accepted and open; see
  [Decisions and accepted risks](#6-decisions-and-accepted-risks).
  `npm audit --omit=dev` still reports 0.
- `vitest` 5 is outside the `vitest ^4.0.8` peer range of `@angular/build`
  21, so `npm audit fix` stops with ERESOLVE; in-range fixes are applied by
  name with `npm update <package> --package-lock-only`.

**GitHub Actions and Dependabot.**
- Every action is pinned to a 40-character commit SHA, and the workflow has
  `permissions: contents: read`.
- `.github/dependabot.yml` runs weekly for `github-actions`, `npm` and `pip`,
  each with `cooldown: default-days: 3` (version updates only; security
  updates are not delayed).
- Grouped updates:
  - `angular`, `lint`, `npm-minor-patch`, `pytest`, `pip-minor-patch`,
    `actions`.
  - uvicorn and pip-tools are excluded from the pip group, so each gets its
    own pull request: the start-command flags were measured against uvicorn
    0.54, and pip-tools writes the locks.
  - Angular majors are ignored because they need `ng update` migrations.
- No workflow in the repository merges automatically. Dependabot pull
  requests go through the same required checks as any other.

**Branch protection on `master`.** Read from the GitHub API on 2026-11-28
(`gh api repos/chenleiv/signal-forge/branches/master/protection`, a plain
GET):
- Required status checks: `backend`, `frontend`, `e2e`, `python-lock`, with
  `strict: true` (the branch must be up to date).
- A pull request is required, with 0 required approvals (one developer).
- Force pushes and deletion are disabled.
- `enforce_admins` is disabled, so the repository admin can bypass these
  rules.
- `pip-audit` and `npm-audit` are not required checks (owner's choice). A
  new advisory then shows as a red check without blocking unrelated merges;
  the audits still run on every pull request, on every push to `master` and
  weekly.

---

## 6. Decisions and accepted risks

- **8-hour sessions** for every account, the demo accounts included
  (`backend/routers/auth.py`). Mitigations: logout revokes the session on the
  server, and deleting a user, changing a role or resetting a password
  rotates the user's session key. Owner's rationale (stated 2026-11-28): the
  session length is not security-critical for a demo of simulated data with
  writes refused; it only needs to be long enough that a visitor is not
  logged out in the middle of exploring, and any value from about two hours
  up would serve the same purpose. The same 8 hours also applies with
  `DEMO_MODE=false`, which this rationale does not address.
- **The demo admin password is public** by design (shown on the login page).
  It works only in demo mode, where every write except login and logout is
  refused. The demo accounts are exempt from the per-account lockout, so
  nobody can lock visitors out.
- **FastAPI `max_body_size` and `form_limits` are not configured.**
  `BodySizeLimitMiddleware` already answers 413 over 64 KB for every request,
  chunked bodies included. The app has no form or file parameters and does
  not install `python-multipart`.
- **`constants.GEO_DATA` still lists 12 real addresses**, used only as a
  geolocation fallback outside demo mode. The demo never streams them, and
  lookups of them are refused in demo mode.
- **Free text in stored incidents** (titles, notes, close summaries) is not
  scanned for addresses. In demo mode an incident is shown only when its source IP is a
  pool address.
- **The AI summary still calls Groq in demo mode** for pool addresses, with
  the quotas above (owner decision). Its context is the simulated events
  only.
- **Rate-limit and WebSocket counters are in memory, per process.** They are
  correct only with a single uvicorn worker (the documented setup) and reset
  on restart.
- **Every signed-in user can list the active users with their roles**
  (`GET /api/users`, accepted, open). The case drawer's "Assign to" list
  uses it; analysts never see that list but can still call the route, and
  `GET /api/users/directory` gives every name ever used to everyone. No
  password hashes, session keys or e-mail addresses are returned. Owner
  decision (2026-12-16): keep it for case assignment and restrict the list
  to managers and admins in a later change (the permission matrix row "read
  /api/users" for an analyst would then expect deny).
- **The alert endpoint context is simulated** (host, user, process, command
  line, process tree) in every mode, from invented attack chains and trees with only `203.0.113.0/24`
  and internal `10.x` addresses and `.example` domains. The open row marks it
  "Simulated". The command lines look like real attack commands on purpose;
  they are text and are never run.
- **Alerts are in memory only, per process.** A restart clears every alert,
  its owner, verdict and summary. The alert owner check and the write run as
  one step (no `await` between them), which stops two takes or closes at once
  only with a single uvicorn worker; `WEB_CONCURRENCY` must not be set.
- **npm advisories under `@angular/cli` 21 (accepted, open).** Checked
  2026-12-05. All are dev tooling, never in the browser bundle
  (`npm audit --omit=dev` reports 0), and none is reached by `npm ci`,
  `ng build`, `ng test`, `ng lint` or `ng serve`:
  - `tar` 7.5.22 (high, 21 advisories: symlink escape on extraction, PAX
    header injection, memory and CPU denial of service), through `pacote`
    21.5.1 and `node-gyp` 12.4.0. Reached only when `ng add` or `ng update`
    unpacks a package tarball. Every `tar` 7.x is affected and both parents
    require `^7`, so no fix exists in range.
  - 13 moderate: `minimatch` 10.2.6 (GHSA-g3hv-75wg-m249,
    GHSA-c859-jr93-m5j4) and `glob` 13.0.7 (GHSA-qxr8-q827-836c,
    GHSA-c6wh-w8c3-cv3g), and the packages flagged because they depend on
    them: `ignore-walk`, `npm-packlist`, `@tufjs/models`, `tuf-js`,
    `@sigstore/tuf`, `sigstore`, `pacote`, `@angular/cli`, `angular-eslint`,
    `@angular-eslint/builder`, `@angular-eslint/schematics`. Reached only
    by `ng add` and `ng update` when they fetch and verify packages; the
    patterns come from package code, not from user input.
  - Fixing them needs `@angular/cli` 22 (Angular 22, with `ng update` code
    migrations). That is a separate project, not started. Forcing newer
    majors with npm `overrides` was rejected: untested inside the CLI, and no
    test runs `ng add` or `ng update`.
  - Until then: do not run `ng add` or `ng update` with packages from an
    untrusted source.
- **A short `X-Forwarded-For` chain shares one bucket.** This degrades
  instead of locking everyone out.
- **CI traces are public.** On an e2e failure the job uploads Playwright
  traces and screenshots (`retain-on-failure`, kept 7 days), which anyone
  signed in to GitHub can download.
  - The `e2e` job has no `env:` and no `secrets.*`.
  - `frontend/e2e/serve.mjs` uses an e2e-only `JWT_SECRET` and empty API
    keys.
  - `e2e/fixtures.ts` aborts every browser request to other hosts.
  - The rule that the job must stay free of real secrets is recorded in
    DECISIONS (2026-11-25).

---

## 7. Limitations

- No external penetration test, no formal audit, no bug bounty. The findings
  come from the owner's AI-assisted reviews (see [Method](#3-method)).
- No SAST or DAST tool runs in CI (no CodeQL or similar workflow).
- Render measurements (the `X-Forwarded-For` entry counts, the forged entry
  in the access log, the hop values, the per-client login check from two
  networks) are the owner's notes in `docs/DECISIONS.md` and were not re-run
  for this report.
- Not verified: Render's file and memory limits; how spreadsheets handle the
  CSV apostrophe; whether ipinfo accepts the Bearer header for this token on
  Render; whether the production database holds older incidents with real
  addresses (they are hidden either way).
- Raw TCP floods below the WebSocket layer are not handled by the app.
- The CI findings below are process observations, not vulnerabilities.

### CI and process observations

- **Export menu clipping (PR #64).** On a one-row desktop threat table, the
  table container (`overflow: hidden`) cut off the new JSON item and hid the
  Markdown item. Caught by CI; the uploaded trace and screenshot were used to
  diagnose it (owner-confirmed). Locally the live feed filled the table and
  hid the issue. Fixed with a `position: fixed` menu and guarded by
  `e2e/export-menu-clipping.e2e.ts`.
- **Flaky 44px touch-target test (PR #69).** CI measured the console input at
  43.99993896484375px. The input is exactly 44px; the test measured on the
  first frame of a `translateY` slide-up, where float math under a fractional
  transform is one float32 step off. The test now waits for the overlay's own
  animations to finish. The check stays `>= 44` with no tolerance, and no
  style changed (DECISIONS 2026-11-28; the failing frame on the CI runner
  itself was inferred from the same value reproduced locally).
- **Alert eviction order (correctness, not security; alerts review, #85
  `7d57046`).** A closed alert was evicted by its creation time, so an old
  alert closed just now was the next to go with its verdict and summary; it
  now counts from its close time (`test_alert_eviction_closed.py`).
- **Failed Take and Close (correctness, not security; #85).** A Take that
  failed with `404`, `429`, a `5xx` or a network error showed nothing, and
  such a Close shut the dialog and lost the typed summary; now a `404` says
  the alert is gone and reloads the list, and the other errors ask to try
  again, with the Close dialog kept open.
- **Closed tab count (correctness, not security; #85).** A `409` did not
  reload the Closed tab, so its count could be stale; it now does.
- **Demo alert consistency (correctness, not security; #85).** The demo's
  alerts summary came from the server, which never sees demo writes, so it
  disagreed with the tabs, and the demo did not apply the server's shared
  cap of 100 new and closed alerts; it now recomputes the summary from its
  overlaid list and applies the same cap and order.

---

## 8. How to verify

From the repository root, with the backend virtual environment active:

```bash
# Backend: lint and the full suite (test_env_example.py runs in CI)
cd backend
ruff check .
python -m pytest -q --ignore=tests/test_env_example.py

# The tests behind the findings above
python -m pytest -q \
  tests/test_demo_simulated_ips.py \
  tests/test_ws_first_message.py tests/test_ws_revocation.py \
  tests/test_ws_session_expiry.py tests/test_ws_limits.py \
  tests/test_ws_max_size_uvicorn.py \
  tests/test_proxy_hops.py tests/test_client_ip_fail_closed.py \
  tests/test_proxy_headers_uvicorn.py tests/test_slash_redirects.py \
  tests/test_docs_csp.py tests/test_cors.py \
  tests/test_create_user_threadpool.py tests/test_admin_reset_threadpool.py \
  tests/test_ipinfo_token.py tests/test_migration_output.py \
  tests/test_health_route.py tests/test_read_limits.py \
  tests/test_external_quotas.py tests/test_groq_timeout.py \
  tests/test_retry_after.py tests/test_hunt_ownership.py \
  tests/test_alerts_take_owner.py tests/test_alerts_close_verdict.py \
  tests/test_alert_case_owner.py tests/test_alerts_expected_owner.py \
  tests/test_alert_summary_characters.py \
  tests/test_security.py tests/test_permission_matrix.py

# Dependencies
pip-audit --require-hashes --disable-pip -r requirements.txt

# Frontend: lint, unit tests (export escaping included), build, audit
cd ../frontend
npm run lint
npm test -- --watch=false
npx ng build && node scripts/check-og-tags.mjs && node scripts/check-icons.mjs
npm audit --omit=dev --audit-level=high
npm audit   # full tree: 14 accepted findings expected (13 moderate, 1 high)

# End-to-end (starts its own backend; set BACKEND_PYTHON to the venv python)
npm run e2e
```

Quick checks without running anything:

```bash
# Demo mode fails closed
grep -n "DEMO_MODE =" backend/store.py
# Every action pinned to a commit SHA
grep -n "uses:" .github/workflows/ci.yml
# Cooldown and groups
grep -n "cooldown\|default-days\|exclude-patterns" .github/dependabot.yml
# The live demo reports demo mode (read-only GET)
curl -s https://signalforge-api-ah1q.onrender.com/api/config
```

Design reasons, rejected alternatives and per-change test results are in
[`docs/DECISIONS.md`](DECISIONS.md).
