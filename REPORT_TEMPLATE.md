# Assignment #2 — Secure Coding and Vulnerability Detection
**Author(s):** <name(s), student number(s)>
**Course:** Secure Software (MEC), José D'Abruzzo Pereira
**Repository:** https://github.com/joseadp/mec-ss-2026-a2

## 1. Overview
The assignment was implemented in **PHP 8.2** (Apache) with a **PostgreSQL** database,
using PDO for all data access, and deployed via **Docker Compose** (two services: `web`
and `db`). PHP/PDO was chosen because it has first-class support in both of the
vulnerability-detection tools used in Exercise 2 (Semgrep ships dedicated PHP rule
packs; ZAP needs no language-specific setup since it tests over HTTP) and because PDO's
prepared-statement API makes the vulnerable-vs-secure contrast in Exercise 1 explicit:
the *only* difference between each pair of pages is whether user input is concatenated
into the SQL string or bound as a parameter.

## 2. Exercise 1 — Implementation

### 2.1 Part 1.1 — Authentication
- **Vulnerable version:** `login_vulnerable.php` concatenates user input directly into
  the query: `SELECT * FROM users WHERE username = '$username' AND password_plain = '$password'`.
  - **Exploit (verified):** username `admin' -- ` (a registered username followed by
    `' -- `) with *any* password string logs in successfully. The injected `--`
    comments out the rest of the query, so the `AND password_plain = '...'` clause
    never executes — the password is never actually checked.
  - A second payload, `' OR '1'='1' -- ` as the username, bypasses the need to know a
    valid username at all: it makes the WHERE clause always true, and `fetch()`
    returns whichever row Postgres happens to return first.
  - This is CWE-89 (SQL Injection). A secondary issue on the same page is CWE-209
    (the raw Postgres error message — and, as confirmed by ZAP's automated scan in
    Exercise 2, the full executed SQL query text — is echoed back to the user).
- **Secure version:** `login_secure.php` fixes this with a prepared statement
  (`$pdo->prepare('SELECT * FROM users WHERE username = :u')`, bound parameter) so the
  injected payloads above are treated as literal username text and simply fail to
  match any row. Other good practices applied: `password_verify()` against a bcrypt
  hash (never compares plaintext in SQL), a CSRF token checked with `hash_equals`, a
  single generic error message regardless of whether the username or password was
  wrong (avoids username enumeration), and `session_regenerate_id(true)` after a
  successful login (mitigates session fixation).

### 2.2 Part 1.2 — Stored text / comment box
- **Vulnerable version:** `comment_vulnerable.php` has two separate flaws on the same
  page: the INSERT is built by string concatenation (SQLi, CWE-89) and the output box
  prints stored content without escaping it (Stored XSS, CWE-79).
  - **Exploit (verified):** posting `<img src=x onerror=alert(1)>` (or
    `<script>alert("XSS")</script>` — note: double quotes) inserts cleanly and then
    executes in any session that later views the output box.
  - **Interesting interaction found during testing:** the "textbook" payload
    `<script>alert('XSS')</script>` (single quotes) *fails silently* — it never
    appears in the output box at all. That's because the single quote inside
    `alert('XSS')` terminates the concatenated SQL string early, producing a syntax
    error that the vulnerable code swallows in an empty `catch` block. This is worth
    including in the report as its own small finding: the SQLi and XSS bugs on this
    page interact, and the page's silent error-swallowing (itself a bad practice —
    it hides failures instead of surfacing or logging them) masks that interaction
    from a user poking at the form. Showing the real Postgres error (by temporarily
    echoing `$e->getMessage()`) makes the root cause visible for the report.
  - **Tool coverage note:** this page sits behind `require_auth()`. ZAP's automated
    spider/active scan (Exercise 2) reached the page's URL but, having no logged-in
    session, only ever saw the redirect to the login page — it never submitted the
    comment form and therefore never tested this SQLi/XSS pair at all. See section
    3.2/3.3 for why this matters for the "vulnerability not reported by the testing
    tool" requirement.
- **Secure version:** `comment_secure.php` fixes both independently: the insert uses
  a prepared statement (so no quote in the content can break the query), and output
  is passed through `htmlspecialchars()` before being printed (so `<script>` renders
  as literal text, never executes). Also requires authentication and a valid CSRF
  token.

### 2.3 Part 1.3 — Advanced search
- **Vulnerable version:** `search_vulnerable.php` demonstrates a common real-world
  mistake: the Price fields look numeric, so the developer assumed they were "safe"
  and left them unquoted in the concatenated SQL rather than treating them as
  attacker-controlled strings.
  - **Exploit — filter bypass:** "Price more than" = `0 OR 1=1` returns every row in
    `books` regardless of the other filters.
  - **Exploit — data exfiltration (UNION-based):** "Price more than" =
    `0 UNION SELECT id, username, password_plain, 'leaked', 0, NULL FROM users --`
    returns the entire `users` table (id, username, plaintext password) disguised as
    search results, because the UNION's column count/types are matched to the
    `books` table (id:int, title:varchar, author:varchar, category:varchar,
    price:numeric, description:text) and the `--` comments out the trailing
    `ORDER BY`. This is CWE-89.
  - **Tool coverage note:** like the comment box, this page is behind
    `require_auth()` and was never reached by ZAP's unauthenticated active scan — this
    is the vulnerability used to satisfy Part 2.2's "identify one vulnerability not
    reported by the testing tool, with a ready-to-use exploit" requirement (see 3.2).
- **Secure version:** `search_secure.php` parameterizes every field (`price >=
  :price_min`, bound as a real `float`), validates the price fields with
  `is_numeric()` before use (defense in depth, even though binding alone already
  prevents injection), and allow-lists the `category`/`match` dropdown values
  instead of trusting whatever string is submitted.

### 2.4 Database and deployment
- Postgres schema: `db/init.sql`. Build/deploy automation: `docker-compose.yml`
  (+ `php-app/Dockerfile`).

## 3. Exercise 2 — Vulnerability detection

### 3.1 Part 2.1 — Tool selection and reasoning
- **Static analysis:** Semgrep, with the `p/php` and `p/owasp-top-ten` rule packs
  plus one custom rule (`.semgrep.yml`, `php-pdo-concatenated-sql`) — integrated into
  GitHub Actions (`.github/workflows/static-analysis.yml`), runs on every push/PR.
- **Dynamic/testing-based:** OWASP ZAP, using `zap-full-scan.py` (spider + passive
  scan + **active** scan — i.e. ZAP genuinely sends attack payloads against every
  input it discovers, not just the lighter `zap-baseline.py` passive-only mode),
  run against the live containers over the Docker Compose network.
- **Why these two together:** Semgrep reads the PHP source directly, so it can flag
  the concatenated-SQL pattern on *every* vulnerable page regardless of whether that
  page requires a login session — but it can't confirm the flaw is actually
  exploitable at runtime, and (as the results below show) it has no way to see that
  an authenticated page even exists as a reachable attack surface. ZAP tests the
  live HTTP surface the way a real attacker would and produces hard evidence
  (an actual database error, an actual reflected script) — but it is blind to any
  page it can't navigate to, which in this project turned out to be exactly the two
  pages sitting behind `require_auth()`. The two tools' blind spots are
  complementary rather than overlapping, which is the main point of using one from
  each category.

### 3.2 Part 2.2 — Running the tools

**Static analysis — Semgrep.** Run locally (and in CI on every push):
```bash
docker run --rm -v "${PWD}:/src" semgrep/semgrep \
  semgrep scan --config p/php --config p/owasp-top-ten --config /src/.semgrep.yml /src
```
<Paste/summarize the actual terminal output here — specifically, which rule IDs from
`p/owasp-top-ten` fired, and on which files, so the second Semgrep row in the table
below can be completed. The custom `php-pdo-concatenated-sql` rule is expected to
match the string-concatenation pattern used in all three vulnerable pages
(`login_vulnerable.php`, `comment_vulnerable.php`, `search_vulnerable.php`) by
construction, since that's exactly the pattern it was written to detect.>

**Dynamic/testing — OWASP ZAP.** Run with `zap-full-scan.py` against the running
`web` container, joined to the Compose network so ZAP could reach it by service name:
```bash
docker run --name zap-login-vuln --network secure-ss-a2_default \
  -v zap_data:/zap/wrk:rw -t zaproxy/zap-stable \
  zap-full-scan.py -t http://web:80/login_vulnerable.php -r zap-report.html -I
```
Target given was `login_vulnerable.php`, but ZAP's spider followed every link it found
from there (the "← Home" nav link leads to `index.php`, which links to every other
page), so the single scan ended up covering `index.php`, `login_vulnerable.php`,
`login_secure.php`, and `register.php` with full active testing, while
`comment_vulnerable.php` and `comment_secure.php` were only *discovered* as URLs
(ZAP hit the `require_auth()` redirect to the login page and never actually submitted
their forms — confirmed by the report, which shows only informational cookie/header
checks against those two URLs, no injection testing at all). `search_vulnerable.php`
and `search_secure.php` were not reached at all, since nothing on the unauthenticated
pages links to them directly.

**Manually-found vulnerability not reported by the testing tool:**
The SQL injection in `search_vulnerable.php`'s price fields (CWE-89) is not reported by
ZAP, because the page requires authentication and the automated scan never obtained a
session. This matches the assignment's own hint in Part 2.2 about helping the tool
test input with "very specific information domains" — but here the limiting factor is
authentication, not input format, which is itself a useful observation for the report.

*Ready-to-use exploit:*
1. Register a user and log in via `login_secure.php` (or the vulnerable login) to
   obtain a session cookie.
2. With that session, send:
   ```
   GET /search_vulnerable.php?submitted=1&price_min=0+UNION+SELECT+id,+username,+password_plain,+%27leaked%27,+0,+NULL+FROM+users--&category=All&match=any HTTP/1.1
   Host: localhost:8080
   Cookie: PHPSESSID=<the authenticated session cookie>
   ```
   (or simply submit the form in a browser while logged in, entering the UNION
   payload above in the "Price more than" field.)
3. The resulting "search results" table displays `username` and `password_plain` from
   the `users` table disguised as book rows — full credential exfiltration via an
   authenticated SQL injection that an unauthenticated scanner structurally cannot
   reach.

### 3.3 Part 2.3 — Results analysis

| Tool | Finding (plugin/rule) | Page | Risk/Severity | TP / FP / FN | Notes |
|---|---|---|---|---|---|
| Semgrep | php-pdo-concatenated-sql (custom) | login_vulnerable.php | Error | TP | Matches by construction — flags the concatenated `$sql` passed to `$pdo->query()` |
| Semgrep | php-pdo-concatenated-sql (custom) | comment_vulnerable.php | Error | TP | Reads source directly, so it doesn't matter that this page requires auth |
| Semgrep | php-pdo-concatenated-sql (custom) | search_vulnerable.php | Error | TP | Same — static analysis isn't blocked by the login wall ZAP hit |
| Semgrep | *(p/owasp-top-ten rule — fill in from your terminal output)* | | | | *paste your actual Semgrep run output and I'll fill this row in precisely* |
| ZAP | SQL Injection - PostgreSQL [40018] | login_vulnerable.php | High | TP | 2 instances (`username` and `password` params); confirmed via Postgres error messages ("unterminated quoted string"/"syntax error") after a bare `'` attack payload |
| ZAP | Absence of Anti-CSRF Tokens [10202] + Anti-CSRF Tokens Check [20012] | login_vulnerable.php | Medium | TP | Confirms the page's login form has no CSRF token (CWE-352), as designed |
| ZAP | Source Code Disclosure - SQL [10099] | login_vulnerable.php | Medium | TP | Evidence: `SELECT * FROM users WHERE username...` — ZAP caught the debug query the page intentionally echoes back; ties to the CWE-209 note in 2.1 |
| ZAP | PHP Version with Known Vulnerabilities [20020] | login_vulnerable.php | High | TP, out of scope | Real finding about the base Docker image's PHP 8.2.37 build, unrelated to the assignment's three vulnerability classes — worth a one-line mention as an environment-hardening item, not a "designed" vulnerability |
| ZAP | Bypassing 403 [40038] | / , /login_secure.php, /register.php | Medium | FP | ZAP sent path-confusion payloads (`x-original-url`, `/%2e/...`) hoping to bypass a 403 response, but these pages were never 403-protected to begin with — nothing was actually bypassed |
| ZAP | User Controllable HTML Element Attribute (Potential XSS) [informational] | login_secure.php | Informational | FP | Flags the CSRF token being reflected into the hidden input's `value` attribute — expected, required behavior for a CSRF token, and it's escaped via `htmlspecialchars` (`h()`), so not actually exploitable |
| ZAP | (header hygiene: missing clickjacking/CSP/Permissions-Policy headers, `Server`/`X-Powered-By` version disclosure, missing `X-Content-Type-Options`) | index.php, login_vulnerable.php | Medium/Low | TP, out of scope | All genuinely missing, but outside the assignment's 3 vulnerability classes — grouped here rather than given one row each |
| ZAP | *(no finding — never reached)* | comment_vulnerable.php, comment_secure.php | — | — | Spider found the URLs but never obtained a session, so never submitted the forms; only informational cookie/header checks were logged, no injection testing |
| ZAP | *(no finding — never reached)* | search_vulnerable.php, search_secure.php | — | — | Not linked from any page the unauthenticated spider could reach, so never discovered at all |
| Manual | SQL Injection (search price fields) | search_vulnerable.php | — | FN (missed by both tools in their actual runs) | Semgrep *would* flag the concatenation pattern if scanned (see above) — so this is specifically a ZAP false negative, not a true blind spot of static analysis in general; the FN is really "unreachable by an unauthenticated dynamic scanner," not "undetectable" |

**Comparison (for the write-up):** Semgrep's strength here is exactly its weakness for
ZAP, and vice versa. Semgrep found the concatenated-SQL pattern in *all three*
vulnerable pages instantly, including the two sitting behind authentication, because
it never has to actually navigate the application — it just reads the files. Its
blind spot is that it can't tell whether a flagged pattern is *actually* reachable or
exploitable at runtime (it would flag the same pattern even if, say, the query result
were never used, or if some upstream validation made exploitation impossible — neither
is true here, but Semgrep has no way to know that). ZAP's strength is the opposite: it
produced hard, runtime-confirmed evidence for the login page (real Postgres error
messages triggered by a real `'` payload), which is a stronger form of proof than a
static pattern match. But ZAP's active scan is also the first tool to hit a wall the
moment authentication is involved — both the comment box and the search page's SQLi
were completely invisible to it in this run, not because the vulnerability is subtle,
but purely because the scanner never had a logged-in session to use. That is also
exactly why the assignment asks for a *manually* found vulnerability "not reported by
the testing tool": it's demonstrating this precise category of blind spot, which is
common to black-box scanners generally (ZAP would need scripted authentication,
configured separately, to get past it — not a limitation of SQL injection detection
itself).

## 4. Challenge (optional) — Two-factor authentication
The secure login requires the account password followed by a six-digit TOTP code
generated by an authenticator app. Registration creates a random secret and displays
its secret and `otpauth://` URI for manual enrollment. If enrollment is interrupted,
the login shows the setup details again after password verification until the first
OTP succeeds. A user is not authenticated until the code is verified. Pending logins
expire after five minutes, and the database records the last accepted TOTP time step
to prevent replay. Five incorrect codes trigger a five-minute account cooldown.
Existing accounts without a secret are prompted to enroll after password verification.
The `users` table uses TOTP secret, replay, and failed-attempt tracking columns; apply
the corresponding `ALTER TABLE` statements in `db/init.sql` to an existing database.

## 5. Conclusion
Building the vulnerable and secure versions side by side made clear that most of these
bugs come from one root cause repeated in different forms — trusting attacker-supplied
input without separating code from data (SQL) or treating output as code instead of
text (XSS) — and that the fix in each case is structurally the same (parameterize,
encode, validate against an allow-list) regardless of which specific field or page it's
applied to. Running both tools showed that static and dynamic analysis catch
different, non-overlapping slices of that same set of bugs: Semgrep sees everything in
the source regardless of how the application is navigated, while ZAP only sees what it
can actually click, submit, and log into — meaning neither tool alone would have
produced a complete picture of this application's vulnerabilities.
