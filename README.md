# header-scanner

Grades a website's HTTP security headers from A to F and tells you the exact header to add for each miss. A single static binary with no dependencies and no telemetry.

```
$ header-scanner https://kamas.dev
https://kamas.dev
Grade A  (94/100)  HTTP 200

  [PASS] Strict-Transport-Security          20/20
  [WARN] Content-Security-Policy            18.75/25
         why: style-src allows 'unsafe-inline'
         fix: remove 'unsafe-inline' from style-src (use nonces or hashes)
  [PASS] X-Frame-Options / frame-ancestors  15/15
  [PASS] X-Content-Type-Options             10/10
  [PASS] Referrer-Policy                    10/10
  [PASS] Permissions-Policy                 10/10
  [PASS] Cross-Origin-Opener-Policy         5/5
  [PASS] Cross-Origin-Resource-Policy       5/5
```

## Install

Download the latest linux-amd64 binary from the releases page and check it:

```
sha256sum -c SHA256SUMS
chmod +x header-scanner-linux-amd64
sudo mv header-scanner-linux-amd64 /usr/local/bin/header-scanner
```

Or build it with Go 1.24 or newer:

```
go install github.com/zxndmxn/header-scanner@latest
```

Optional bash completion:

```
header-scanner --completion bash > ~/.local/share/bash-completion/completions/header-scanner
```

## Usage

```
header-scanner [flags] URL...
  --json              emit JSON
  --file PATH         read URLs from a file (one per line, # comments), - for stdin
  --summary           one line per URL, worst first
  --compare old.json  show what improved or got worse against a saved --json run
  --min-grade B       lowest passing grade, A to F
  --timeout 10s       per-request timeout
  --follow=false      grade the first response instead of the redirect target
  --no-color          disable colour (also off when piped, with NO_COLOR set, or TERM=dumb)
  --completion bash   print a bash completion script
  --version
```

A URL without a scheme is treated as https. Redirects are followed (max 10) and the final response is graded. Only response headers are read; the body is never downloaded. Output is coloured only on a terminal. `--json` is never coloured.

**Exit codes:** `0` every URL at or above `--min-grade`, `1` at least one below it, `2` usage or fetch error.

### Summary

For many URLs, `--summary` prints grade, score, URL and the check that lost the most points, lowest score first:

```
$ header-scanner --follow=false --summary https://kamas.dev http://kamas.dev
F    0  http://kamas.dev   Content-Security-Policy (-25)
A   94  https://kamas.dev  Content-Security-Policy (-6)
```

### Compare

Save a run, change your headers, then see what moved:

```
header-scanner --json https://example.com > old.json
header-scanner --compare old.json https://example.com
```

Each URL shows the old and new grade, and every check that improved or got worse. URLs only in one of the two runs are listed as new or not rescanned. With `--json` the same data is emitted as `{"compare": [...], "not_rescanned": [...], "errors": [...]}`. `--compare` and `--summary` cannot be combined.

## What is graded (100 points)

| Header | Pts | Full marks | Half marks |
|---|---|---|---|
| Content-Security-Policy | 25 | script/default-src set, no unsafe-inline, unsafe-eval or wildcard | policy present but weak |
| Strict-Transport-Security | 20 | HTTPS final URL, max-age >= 1 year | max-age >= 180 days |
| X-Frame-Options / frame-ancestors | 15 | DENY, SAMEORIGIN or a restricted frame-ancestors | none |
| X-Content-Type-Options | 10 | nosniff | none |
| Referrer-Policy | 10 | no-referrer, same-origin, strict-origin, strict-origin-when-cross-origin | origin, origin-when-cross-origin, no-referrer-when-downgrade |
| Permissions-Policy | 10 | present | none |
| Cross-Origin-Opener-Policy | 5 | same-origin | same-origin-allow-popups |
| Cross-Origin-Resource-Policy | 5 | same-origin, same-site | cross-origin |

| Set-Cookie flags | 10 | every cookie has Secure, HttpOnly, SameSite=Lax/Strict | some cookies weak (averaged) |

The cookie check only counts when the response sets cookies; the score is normalised to 100 either way.

Not scored, warn only: `Server` and `X-Powered-By` headers that carry a version number (for example `nginx/1.18.0`).

CSP quality: a policy that allows `'unsafe-inline'`, `'unsafe-eval'` or a wildcard (`*`, `https:`, `http:`, `data:`) in script-src (or default-src when there is no script-src) gets half marks. The same in style-src or object-src costs a quarter.

Grades: A 90+, B 80+, C 65+, D 50+, F below.

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests use local httptest servers only. No telemetry.
- Use only on systems you own or are authorized to test.

## Build

```
go build -o header-scanner .
go test -race ./...
```

## License

MIT
