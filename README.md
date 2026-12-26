# header-scanner

**Grades a site's security headers A to F and hands you the fix for each miss.**

<img src="docs/hero.svg" width="480" alt="A report card giving kamas.dev an A, 94 of 100">

One static binary, no runtime dependencies, no telemetry. It reads response headers and never downloads the body.

## Try it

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

Download the Linux amd64 binary and verify its checksum.

```
release=https://github.com/zxndmxn/header-scanner/releases/download/v0.3.3
curl -fsSLO "$release/header-scanner-linux-amd64"
curl -fsSLO "$release/SHA256SUMS"
sha256sum -c SHA256SUMS
chmod +x header-scanner-linux-amd64
sudo mv header-scanner-linux-amd64 /usr/local/bin/header-scanner
```

With Go 1.26.12 or newer, run `go install github.com/zxndmxn/header-scanner@v0.3.3`.

## Use

```
header-scanner https://example.com
header-scanner --summary --file urls.txt          # worst first
header-scanner --min-grade B https://example.com  # exit 1 below B
header-scanner --json https://example.com > old.json
header-scanner --compare old.json https://example.com
```

<details>
<summary><b>All flags, proxies and exit codes</b></summary>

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

- Flags go before URLs. A flag after a URL, or a negative `--timeout`, is an error.
- A `--file` line over 8192 bytes is reported with its line number, skipped, and counted as an error (exit 2). The other URLs are still scanned.
- Passwords in URLs are shown as `xxxxx`. Control and formatting characters in anything printed are replaced with `?`, and long values are cut.
- Requests honour the `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` environment variables, so a configured proxy sees your scans.

**Exit codes:** `0` every URL at or above `--min-grade`, `1` at least one below it, `2` usage or fetch error.

</details>

<details>
<summary><b>Summary and compare</b></summary>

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

</details>

<details>
<summary><b>What is graded</b></summary>

| Header | Pts | Full marks | Half marks |
|---|---|---|---|
| Content-Security-Policy | 25 | script sources restricted, no unsafe or wildcard sources | script-src or default-src missing or weak |
| Strict-Transport-Security | 20 | HTTPS final URL, max-age >= 1 year | max-age >= 180 days |
| X-Frame-Options / frame-ancestors | 15 | DENY, SAMEORIGIN or a restricted frame-ancestors | none |
| X-Content-Type-Options | 10 | nosniff | none |
| Referrer-Policy | 10 | no-referrer, same-origin, strict-origin, strict-origin-when-cross-origin | origin, origin-when-cross-origin, no-referrer-when-downgrade |
| Permissions-Policy | 10 | present, no sensitive feature open to `*` | a sensitive feature allows `*` |
| Cross-Origin-Opener-Policy | 5 | same-origin | same-origin-allow-popups |
| Cross-Origin-Resource-Policy | 5 | same-origin, same-site | cross-origin |
| Set-Cookie flags | 10 | every cookie has Secure, HttpOnly, SameSite=Lax or Strict | some flags missing (averaged over cookies) |

The cookie check only counts when the response sets cookies; the score is normalised to 100 either way. `SameSite=None` does not count.

Not scored, warn only: `Server` and `X-Powered-By` headers that carry a version number (for example `nginx/1.18.0`).

**CSP.** `'unsafe-inline'`, `'unsafe-eval'` or a wildcard (`*`, `https:`, `http:`, `data:`, `https://*`) in script-src, script-src-elem, or default-src when there is no script-src, gets half marks. The same in style-src or object-src costs a quarter. As browsers do, `'unsafe-inline'` is ignored when a nonce or hash is in the same list, and `'strict-dynamic'` makes browsers ignore `'unsafe-inline'` and host or scheme sources. When a response carries several policies, all are enforced, so the strictest one is graded.

**Framing and features.** The sensitive features for Permissions-Policy are camera, microphone, geolocation, payment, usb, serial, bluetooth, hid, display-capture and midi. A frame-ancestors wildcard (`*`, `https:`, `https://*`) scores nothing.

**Referrer-Policy.** With several values, the last one browsers recognise is graded.

**Repeated headers.** HSTS uses the first header only (RFC 6797 8.1). A repeated `Cross-Origin-Opener-Policy` or `Cross-Origin-Resource-Policy` scores nothing, because browsers ignore it. Identical repeats of other headers count once.

Grades: A 90+, B 80+, C 65+, D 50+, F below.

</details>

<details>
<summary><b>Bash completion, build and test</b></summary>

```
mkdir -p ~/.local/share/bash-completion/completions
header-scanner --completion bash > ~/.local/share/bash-completion/completions/header-scanner
```

```
go build -o header-scanner .
go test -race ./...
```

To rebuild a release binary byte for byte, use a clean checkout of its tag:

```
git checkout v0.3.3
GOTOOLCHAIN=go1.26.12 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags "-s -w -X main.version=v0.3.3" -o header-scanner-linux-amd64 .
```

</details>

---

Use it only on systems you own or are authorized to test.

[Third-party license notices](THIRD_PARTY_NOTICES).

By [zxndmxn](https://github.com/zxndmxn) · [kamas.dev](https://kamas.dev) · [MIT](LICENSE)
