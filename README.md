# Alida Sentinel

Alida Sentinel watches the software you run for newly published vulnerabilities. You give it CycloneDX SBOMs of what is deployed and a prompt file describing the deployment. Each scan:

1. fetches the vulnerability feeds and records a snapshot of each (source, SHA-256, version): the [OSV](https://osv.dev) export for every ecosystem the SBOMs use, the [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog, [EPSS](https://www.first.org/epss/) scores and the [official Kubernetes CVE feed](https://kubernetes.io/docs/reference/issues-security/official-cve-feed/);
2. matches the SBOMs against the OSV databases with `osv-scanner --offline`;
3. diffs the findings against the previous complete scan of the same scope;
4. asks an LLM, with your prompt file as context, how soon each new finding needs a human: **now**, **this week** or **digest**;
5. posts **now** findings to Slack immediately and the rest in a daily digest.

The first scan of a scope is a baseline: it posts one summary of what is already there and calls no LLM. Later scans alert only on what is new.

It is built on [Alida Core](https://github.com/fmw/alida-core): the LLM call, attestations and the run ledger come from there. Data lives in PostgreSQL.

## Requirements

- A JDK (21 is what it is tested on) and the Clojure CLI, or the [container image](#container-image)
- [osv-scanner](https://github.com/google/osv-scanner) v2 on `PATH`, or its path in the config
- PostgreSQL 13 or later; the schema is migrated on every start
- An LLM provider supported by Alida Core (OpenAI, Azure OpenAI or Vertex AI), optional

## Usage

```bash
clojure -M:run scan    --config FILE --prompt FILE --sbom PATH [--sbom PATH ...] [--scope NAME]
clojure -M:run digest  --config FILE [--scope NAME]
clojure -M:run migrate --config FILE
```

| Argument | Meaning |
|---|---|
| `--config FILE` | YAML config, see below. |
| `--prompt FILE` | The deployment context for the LLM (scan only), see [The prompt file](#the-prompt-file). |
| `--sbom PATH` | A CycloneDX JSON file, or a directory whose `*.cdx.json` files are all read (not recursively). Repeatable; at least one (scan only). |
| `--scope NAME` | What the scan covers, default `default`. Diffs, alerts and digests are kept per scope, so use one scope per environment when several share a database. |

`scan` runs one scan. Only one process works on a scope at a time; a second fails while the first runs. At the end of a scan the pending **now** alerts are posted, and the digest too when the daily digest time has passed and today's digest is not out yet. Scheduling `scan` regularly (hourly, say) is therefore enough. `digest` posts the pending digest entries at once, whatever the time. `migrate` only migrates the database.

Exit codes: `0` success, `1` failure, `2` a usage error. On a failure the message is on stderr. A scan that fails before its results are saved is marked as an error in the ledger. When a Slack post fails, `scan` and `digest` exit 1, so whatever watches the exit code notices a broken webhook. The scan's results are saved by then and it stays complete: its alerts stay pending for the next run, which does not judge its findings again. On success the last line on stdout is a JSON summary of the run, including `stale_feeds` (see [Configuration](#configuration)) and `unscanned_purls` (see [SBOMs](#sboms)); the lines before it are JSON log events.

### Container image

`ghcr.io/fmw/alida-sentinel` holds the CLI and osv-scanner on a Java 21 runtime, for `linux/amd64` and `linux/arm64`. Its entrypoint is the CLI, so the arguments are those above:

```bash
docker run --rm \
  -v "$PWD/config.yaml:/config/config.yaml:ro" -v "$PWD/context.md:/config/context.md:ro" -v "$PWD/sboms:/sboms:ro" \
  -v sentinel-feeds:/var/cache/alida-sentinel \
  ghcr.io/fmw/alida-sentinel:main scan --config /config/config.yaml --prompt /config/context.md --sbom /sboms
```

It runs as uid 10001 and writes only to `/var/cache/alida-sentinel`, the `feeds.cache_dir` of the example config, and to `/tmp`, so a read-only root filesystem works with a volume on each. Images are tagged by branch, `sha-<commit>` and, from a `v*` git tag, by version; pin a digest for anything scheduled.

### Levels and routing

| Level | Delivery |
|---|---|
| now | a Slack message at once |
| this week | the next digest, in its own section |
| digest | the next digest |

A digest too long for one Slack message (Slack cuts text past 40,000 characters) is split over several, numbered "part 1 of 3" and so on. If one of them fails, it and the later parts stay pending and the digest is retried on the next run. An entry lists at most ten subjects, new ones first, then "and N more".

- The level the CVSS score suggests (9.0 and up: now, 7.0 and up: this week, else digest) is an input, not a floor. The score is osv-scanner's; for an advisory that carries its CVSS vectors only per affected package, as Bitnami's do, it is the highest base score among those vectors. The LLM may choose a lower level, but it must give a reason; a lower verdict without one keeps the CVSS level. The reason is stored in the attestation and shown in the alert.
- A finding in CISA KEV never goes below this week, whatever the LLM says.
- A finding the LLM did not judge, because verification is off or the provider failed, is still alerted, marked **not judged**, at its CVSS level with the KEV floor. After three provider failures in a row the rest of the scan's findings are not judged rather than retried one by one.

A finding is one vulnerability in one package, across every subject that contains it, so a library shared by many images is judged and alerted once. It is new when one of its subjects did not have it in the previous complete scan; a version bump that stays vulnerable is not new, a newly scanned subject is. A vulnerability whose advisory later gains a CVE alias stays known.

The Kubernetes feed adds the official advisory's link to findings whose CVE it lists; matching itself is osv-scanner's alone.

## SBOMs

CycloneDX JSON, as osv-scanner reads it (spec 1.4 to 1.7). The file name must end in `.cdx.json`: osv-scanner recognises the format by it.

- `components[].purl` is what is matched, in nested `components` too; components without a purl are ignored. OS packages need their distro, as in `pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12` or `pkg:apk/alpine/busybox@1.36.1-r15`.
- osv-scanner skips, without an error, purls it has no OSV ecosystem for, such as RPM packages (`pkg:rpm/...`, Red Hat UBI images included), `pkg:generic` and `pkg:oci`. A scan logs an `alida.sentinel.run/unscanned-purls` event per purl kind, with the count and the subjects, and its summary lists the counts under `unscanned_purls`, such as `{"rpm/redhat": 312}`.
- `metadata.component.name` names the subject, such as a container image repository. It must stay the same across versions, because the diff keys on it: leave tags and digests out. Without it the file name, minus `.cdx.json`, is used.
- `metadata.component.version` is the subject's current version, tag or digest. It is shown in alerts but not keyed on.
- To cover Kubernetes itself, add a component `pkg:golang/k8s.io/kubernetes@v<version>`.
- One file per subject is the expected layout. Two files with the same subject name are merged.

### Subject properties

`metadata.properties` entries whose name starts with `alida-sentinel:` are passed to the LLM with the subject, verbatim. Other properties are ignored. The recommended names:

| Property | Example | Meaning |
|---|---|---|
| `alida-sentinel:exposure` | `internet-facing`, `internal`, `none` | Who can reach the subject over the network. |
| `alida-sentinel:workload` | `web frontend, 3 replicas` | What the subject does where it runs. |
| `alida-sentinel:notes` | `runs only during the nightly import` | Anything else that changes the risk. |

Any other `alida-sentinel:` name is passed along too. Like the prompt file, these values go to the LLM provider.

[`examples/sboms/web.cdx.json`](examples/sboms/web.cdx.json) is a small example.

## The prompt file

The prompt file tells the LLM about your deployment: what runs where, what is exposed, what holds sensitive data, what an outage costs. It is plain UTF-8 text or Markdown, at most 64 KiB and not empty. [`examples/context.md`](examples/context.md) is an example.

**The file is sent to the LLM provider** as part of the system prompt, after Sentinel's own instructions. Keep secrets, credentials and anything you would not send to that provider out of it.

Its content is part of the attestation's verification input hash, so editing it means findings are judged afresh rather than reusing earlier verdicts. Only new findings are judged, though: an edit does not re-judge what is already known.

## Configuration

`${VAR}` references are resolved from the environment. [`examples/config.yaml`](examples/config.yaml):

```yaml
database:
  jdbc_url: ${SENTINEL_DATABASE_URL}
  user: ${SENTINEL_DATABASE_USER}
  password: ${SENTINEL_DATABASE_PASSWORD}

verification:
  provider: openai
  model: gpt-5.6-terra
  api_key: ${OPENAI_API_KEY}
  prompt_policy_version: "1"

notifications:
  slack_webhook_url: ${SENTINEL_SLACK_WEBHOOK_URL}

feeds:
  cache_dir: /var/cache/alida-sentinel

digest:
  time: "09:00"
  timezone: UTC
```

The example uses `gpt-5.6-terra`, the balanced member of the GPT-5.6 family; `gpt-5.6-sol` suits when judgement quality matters most, `gpt-5.6-luna` when cost does.

| Key | Default | Meaning |
|---|---|---|
| `database` | required | `jdbc_url`, `user` or `username`, `password`, `max_pool_size`. |
| `verification` | absent: no LLM | Alida Core's verification section: provider, model, credentials, retries, attestations. `enabled: false` turns the LLM off while keeping the section. See the [Alida Core README](https://github.com/fmw/alida-core#configuration). |
| `notifications.slack_webhook_url` | absent: nothing is posted | A Slack incoming webhook. Alerts stay pending while it is missing or failing, and go out on a later run. Only a failing one makes the command exit 1. |
| `notifications.label` | none | Prefixes every Slack message, as in `[label]`. |
| `feeds.cache_dir` | required | Where the feeds are kept between runs. The OSV exports are large; keep this on persistent storage. Downloads are conditional, so an unchanged feed is not fetched again. |
| `feeds.osv_base_url` | `https://osv-vulnerabilities.storage.googleapis.com` | The OSV export; `<base>/<ecosystem>/all.zip` is fetched. |
| `feeds.kev_url` | CISA's KEV JSON | |
| `feeds.epss_url` | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | Gzipped or plain CSV. |
| `feeds.kubernetes_url` | the official Kubernetes CVE feed, JSON | |
| `feeds.max_stale_hours` | `48` | How old a cached copy may be when its feed cannot be fetched. |
| `osv_scanner.path` | `osv-scanner` | |
| `digest.time` | `09:00` | `HH:MM`, 24-hour. |
| `digest.timezone` | `UTC` | An IANA zone such as `Europe/Paris`. |

A feed URL may also be a `file:` URL, for a mirror on local disk. HTTP redirects are followed, except from https to http. Every feed is fetched before osv-scanner runs, so a feed that cannot be used fails the scan before any scanning. When a fetch fails and an earlier copy is cached, the scan uses that copy, marks the snapshot stale and lists the feed with the copy's age under `stale_feeds` in the run summary. A copy older than `feeds.max_stale_hours`, or no cached copy at all, fails the scan, so a feed that broke for good stops the scans instead of leaving them running blind.

## What is recorded

Alongside Alida Core's ledger tables, each scan writes:

- `alida_sentinel_feed_snapshots`: per feed, its source, the URL it was finally fetched from after redirects, SHA-256, version (KEV catalog version, EPSS score date, Kubernetes feed update time), when the copy used was fetched, and whether it was unchanged or stale.
- `alida_sentinel_findings`: every finding of the scan, whether it is new, its CVSS, KEV and EPSS data, the LLM verdict and reasoning, the resulting level, and the verification input hash and attestor of its attestation.
- `alida_sentinel_alerts`: the alert queue, with delivery status and attempts.
- `alida_sentinel_digests`: the digest slots claimed per scope.

The run's metadata in `alida_runs` holds the SBOM hashes and subjects and the prompt file's hash. Its `verification_verdict` is the most urgent level among the scan's new findings.

Verdicts are reused through Alida Core attestations: a finding that hashes the same as an earlier one, here or in a trusted database, reuses that verdict instead of calling the provider. One judgement is one finding, so the verdicts live in `alida_sentinel_findings` rather than in core's one-per-run `alida_verifications`.

## Development

```bash
bb test          # unit tests
bb lint          # clj-kondo
bb integration   # needs ALIDA_TEST_DATABASE_URL (and _USER, _PASSWORD) and osv-scanner on PATH
clojure -T:build uber  # target/alida-sentinel.jar, the jar the container image runs
bb demo          # the CLI end to end; needs SENTINEL_DATABASE_URL (and _USER, _PASSWORD) and osv-scanner
```

The integration tests create and drop a temporary database for each test, so the URL must name a database on a server where the user may create databases. They run osv-scanner against generated OSV exports and stub the LLM provider and Slack.

`bb demo` runs the real CLI on the example SBOM: fake feed items in local files, a stub LLM provider and a Slack sink on a local port. It shows the baseline, a **now** alert, a digest entry, and a **not judged** alert with the LLM off. It uses a fresh scope each time.

## License

MIT. See [LICENSE](LICENSE).
