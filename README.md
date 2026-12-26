# ioc-enrich

A command line tool that takes indicators of compromise (IPs, domains, URLs, file hashes), asks
several threat intelligence services about them in parallel, and prints one combined verdict per
indicator as a table or JSON.

## Status: not verified against the live APIs

**None of the seven sources has a recorded run against its live API.** The test suite mocks every
HTTP call, and no manual run with real keys is recorded. Treat every request format and response
parser as unproven, and compare the first results with each vendor's website. See
[Known problems](#known-problems) for places where the code is likely wrong.

## Sources

| Source name | IOC types | Key variable | Used with `--commercial-safe` |
|---|---|---|---|
| `virustotal` | IPv4, IPv6, domain, URL, MD5, SHA1, SHA256 | `VT_API_KEY` | No |
| `abuseipdb` | IPv4, IPv6 | `ABUSEIPDB_API_KEY` | Yes |
| `otx` (AlienVault OTX) | IPv4, IPv6, domain, URL, MD5, SHA1, SHA256 | `OTX_API_KEY` | Yes |
| `threatfox` (abuse.ch) | IPv4, IPv6, domain, URL, MD5, SHA1, SHA256 | `ABUSECH_AUTH_KEY` | Yes |
| `malwarebazaar` (abuse.ch) | MD5, SHA1, SHA256 | `ABUSECH_AUTH_KEY` | Yes |
| `urlhaus` (abuse.ch) | domain, URL, MD5, SHA256 | `ABUSECH_AUTH_KEY` | Yes |
| `shodan_internetdb` | IPv4 | none needed | No |

A source that needs a key and has none still appears in the output, with the verdict `ERROR` and
the detail `no_api_key`. Use `--sources` to ask only the ones you have keys for.

## Install

You need [uv](https://docs.astral.sh/uv/) and Python 3.13 (uv can download it). From a clone of
this repository:

```bash
uv sync
uv run ioc-enrich --help
```

To install the command for your user instead, run `uv tool install .` and then use `ioc-enrich`.

## Configure

Set the variables in your environment, or copy `.env.example` to `.env` and fill it in. The `.env`
file is read from the directory you run the command in. Environment variables win over `.env`.

| Variable | Default | Meaning |
|---|---|---|
| `VT_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `ABUSECH_AUTH_KEY` | unset | API keys |
| `IOCENRICH_COMMERCIAL_SAFE` | `false` | Skip the sources marked non-commercial |
| `IOCENRICH_ENABLED_SOURCES` | empty (all) | Comma-separated source names |
| `IOCENRICH_CACHE_ENABLED` | `true` | In-memory cache for the current run |
| `IOCENRICH_FORMAT` | `table` | `table` or `json` |
| `IOCENRICH_HTTP_TIMEOUT_CONNECT` | `5.0` | Seconds |
| `IOCENRICH_HTTP_TIMEOUT_READ` | `15.0` | Seconds |

## Usage

```bash
uv run ioc-enrich 192.0.2.1
uv run ioc-enrich 'hxxps://malware[.]example[.]com/payload' 44d88612fea8a8f36de82e1278abb02f
uv run ioc-enrich --file iocs.txt --format json
cat iocs.txt | uv run ioc-enrich --sources abuseipdb,otx
uv run ioc-enrich 192.0.2.1 --commercial-safe
```

| Option | Meaning |
|---|---|
| `IOCS...` | One or more indicators as arguments |
| `--file`, `-f` PATH | Read indicators from a file, one per line |
| `--sources` TEXT | Comma-separated source names; overrides the configured list |
| `--commercial-safe` / `--no-commercial-safe` | Skip, or keep, the non-commercial sources |
| `--format` TEXT | `table` or `json` |
| `--no-cache` | Turn the in-memory cache off for this run |
| `--verbose`, `-v` | Debug logging to stderr, including the HTTP client's (which can show your indicators) |
| `--help` | Show help |

Standard input is read only when no indicator came from the arguments or from `--file`.

Common defanging is reversed before lookup: `hxxp` and `hxxps`, `[.]`, `(.)`, `{.}`, `[@]`, `(@)`,
one pair of surrounding brackets, and zero-width characters. Duplicates are looked up once. An
indicator of an unrecognised type is listed as `UNKNOWN` and sent to no source.

## Output

The table has one row per indicator: the indicator, its type, the combined verdict, one column per
source (verdict, with the source's score in brackets where it has one) and the time. The reason
behind an `ERROR` is shown only in JSON, as `detail`.

JSON output is an array like this (the values are made up to show the shape):

```json
[
  {
    "ioc": "192.0.2.1",
    "ioc_type": "ipv4",
    "aggregate_verdict": "suspicious",
    "sources": [
      {"source": "abuseipdb", "verdict": "suspicious", "score": 40.0, "detail": null, "cached": false},
      {"source": "otx", "verdict": "error", "score": null, "detail": "no_api_key", "cached": false}
    ],
    "enabled_sources": ["abuseipdb", "otx"],
    "enriched_at": "2026-01-01T00:00:00+00:00"
  }
]
```

### Verdicts

| Source | `MALICIOUS` | `SUSPICIOUS` | `CLEAN` |
|---|---|---|---|
| `virustotal` | 3 or more engines say malicious | 1 or 2 malicious, or any suspicious | none, and at least one harmless or undetected |
| `abuseipdb` | confidence score 75 or more | 25 to 74 | below 25 |
| `otx` | 3 or more pulses | 1 or 2 pulses | never |
| `threatfox` | confidence 75 or more | 25 to 74 | never |
| `malwarebazaar` | hash is listed | never | never |
| `urlhaus` | URL online with a threat | URL offline | never |
| `shodan_internetdb` | never | known CVEs listed | listed with no CVEs |

The combined verdict is the most severe of `MALICIOUS`, `SUSPICIOUS` and `CLEAN`. `UNKNOWN` and
`ERROR` are ignored, so a run where every source failed reads `UNKNOWN`. A `CLEAN` can rest on a
single source and is not proof that an indicator is safe.

### Exit code

The exit code is 1 when there are no indicators, the input file cannot be read, or no source is left
after filtering. It is 0 otherwise, **even if every lookup failed**. Check `detail` in the JSON
output if you use this in a pipeline.

## What leaves your machine

Every indicator is sent to each selected third-party service. That includes private IP addresses
and internal domain names if you pass them. Query strings and fragments are removed from URLs
first; the host, the path and any `user:password@` part are kept. Do not submit anything you are
not allowed to share.

## Limits and terms

The limits below are the ones built into the tool and the free tier terms as the author understood
them. They may be out of date. **Read the current terms of every source before you use it**, above all at work.

| Source | Client-side limit in the tool | Free tier, as understood when this was written |
|---|---|---|
| VirusTotal | 4 per minute | 4 per minute, 500 per day; no commercial use of the public API key |
| AbuseIPDB | 1000 per day | 1000 per day; check the terms for use at scale |
| AlienVault OTX | 100 per minute | 10,000 per hour; commercial use not confirmed |
| ThreatFox, MalwareBazaar, URLhaus | 10 per minute each | Fair use for security research and non-commercial tools; check before commercial use |
| Shodan InternetDB | 1 per 2 seconds | Non-commercial use only; no published rate limit |

`--commercial-safe` removes VirusTotal and Shodan InternetDB. That is the author's reading, not
legal advice, and it does not make the remaining sources cleared for commercial use.

The limits and the cache live in memory for one run only. Daily quotas are not tracked between
runs. After an HTTP 429 the tool waits 10 seconds and retries once (large batches can be slow).

## Known problems

Not fixed yet. The items marked "unconfirmed" come from reading the code against vendor
documentation as remembered, without any live call.

- The exit code is 0 when every lookup fails.
- An indicator containing Rich markup such as `a[/]b` crashes the table output.
- Blank lines in a `--file` input show up as empty `UNKNOWN` rows.
- An unrecognised `--format` value silently gives the table.
- An unrecognised `--sources` name is ignored; if none is left, the error message talks about
  `--commercial-safe` and is printed twice.
- Credentials in a URL (`user:password@host`) are sent to the sources.
- Domains with a punycode top-level domain (`xn--...`) are classified as unknown.
- The cache never carries over to the next run, so it does little.
- URLhaus sends SHA256 hashes as `md5_hash`.
- Unconfirmed: the abuse.ch sources send the key as `auth_key` in a JSON body. abuse.ch documents
  an `Auth-Key` HTTP header, and form-encoded requests for URLhaus and MalwareBazaar.
- Unconfirmed: URLhaus domain and hash answers have no top-level `url_status`, so those lookups
  would always be `UNKNOWN`.
- Unconfirmed: ThreatFox may answer `no_result` where the code expects `no_results`, which would
  report `ERROR` instead of `UNKNOWN`.
- Unconfirmed: URL lookups at OTX put the URL into the request path without encoding it.
- GreyNoise and Spamhaus have leftover settings (`GREYNOISE_API_KEY`, limiter entries) but no
  implementation, and the `dnspython` dependency is unused.

## Development

```bash
uv sync
uv run pytest          # offline; all HTTP is mocked; fails below 85% coverage
uv run ruff check .
```

The tests take about a minute and a half, mostly spent in the real 429 retry waits.

## License

GPL-3.0-only. See [LICENSE](LICENSE).

Copyright (C) 2026 secopdotdev
