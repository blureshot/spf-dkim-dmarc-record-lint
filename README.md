# spf-dkim-dmarc-record-lint

An offline linter for the DNS records behind email authentication: SPF, DKIM and DMARC. Give it a zone file, a JSON export or a plain list of TXT records and it reports syntax errors, risky settings and an SPF DNS lookup count, without sending a single DNS query. That makes it usable in CI on records that are not published yet, in code review of a DNS change, or on an export from your DNS provider.

Python 3.10+, standard library only, one file. Runs as a CLI or as a GitHub Action.

## What it checks

**SPF** (RFC 7208)
- exactly one `v=spf1` record per name; misspelled versions
- every term parses: qualifiers, `all`, `include`, `a`, `mx`, `ptr`, `ip4`, `ip6`, `exists`, `redirect=`, `exp=`; unknown mechanisms are errors
- valid IPv4 and IPv6 addresses and prefixes, right address family, host bits set, very wide networks
- DNS lookup budget: `include`, `a`, `mx`, `ptr`, `exists` and `redirect` each cost one lookup; includes and redirects found in the same dump are followed and counted, others are listed as unresolved. Over 10 is an error
- `+all` (anyone passes) is an error, `?all` and a missing `all` are warnings, `ptr` is a warning
- terms after `all`, `redirect=` next to `all`, include loops, records over 450 characters

**DKIM** (RFC 6376, RFC 8301, RFC 8463)
- `v=DKIM1` first and exact, known tags, no duplicates, `<selector>._domainkey.<domain>` name
- `k=rsa` or `k=ed25519`; `p=` present, valid base64, decodes to a key
- RSA key length read from the key itself: under 1024 bits is an error, under 2048 a warning; ed25519 keys must be 32 bytes
- empty `p=` reported as a revoked key, `h=sha1` and `t=y` (testing) as warnings

**DMARC** (RFC 7489)
- `v=DMARC1` first, `p=` present and right after it, at `_dmarc.<domain>`
- `p=`, `sp=`, `np=` are none, quarantine or reject; `p=none` and `sp=none` under an enforcing policy are warnings
- `adkim=` and `aspf=` are r or s, `pct=` is 0 to 100, `ri=` is a number, `fo=` options
- `rua=` and `ruf=` are `mailto:` URIs; reports sent to another domain are flagged, because that domain has to publish an authorization record
- more than one DMARC record, and domains with SPF but no DMARC record

## CLI

```
python3 email_auth_lint.py examples/example.com.zone
python3 email_auth_lint.py records.json --format json
python3 email_auth_lint.py dump.txt --domain example.com --strict
cat dump.txt | python3 email_auth_lint.py --format markdown
```

```
$ python3 email_auth_lint.py tests/fixtures/bad.txt --domain bad.example
bad.example (SPF, 0 SPF lookups)
  error   spf-multiple             2 SPF records at one name; RFC 7208 treats this as a permerror. Merge them into one
  error   spf-plus-all             '+all' lets any server on the internet pass SPF for this domain
  warning dmarc-missing            no DMARC record for this domain in the dump
2 error(s), 1 warning(s); checked 1 SPF, 0 DKIM, 0 DMARC
```

Exit code 0 when there are no errors (and no warnings with `--strict`), 1 when there are, 2 when an input cannot be read. Output formats: `text`, `json`, `markdown`, `github` (workflow annotations).

Options: `--input-format auto|zone|json|plain`, `--origin example.com` for zone files without `$ORIGIN`, `--domain` (repeatable), `--max-lookups 10`, `--strict`, `--quiet-info`.

### Input formats

Zone file (BIND style, `$ORIGIN`, `@`, TTL, class, multi-string records in parentheses):

```
$ORIGIN example.com.
@               IN TXT "v=spf1 mx include:_spf.example.net -all"
sel1._domainkey IN TXT ( "v=DKIM1; k=rsa; "
                         "p=MIIBIjANBgkq..." )
_dmarc          IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@example.com"
```

Plain text, one record per line, `name value`, `name TXT "value"` or `name: value`; `#` starts a comment.

JSON, any of:

```json
{"example.com": ["v=spf1 mx -all"], "_dmarc.example.com": "v=DMARC1; p=reject"}
[{"name": "example.com", "type": "TXT", "value": "v=spf1 mx -all"}]
{"records": [{"name": "s1._domainkey.example.com", "value": ["v=DKIM1; p=", "MIIB..."]}]}
```

Non-TXT records in JSON are skipped, so a full DNS export works.

## GitHub Action

```yaml
- uses: actions/checkout@v4
- uses: blureshot/spf-dkim-dmarc-record-lint@v1
  with:
    files: dns/example.com.zone
```

| Input | Default | Meaning |
|---|---|---|
| `files` | required | Dumps to check, separated by spaces, commas or new lines |
| `input-format` | `auto` | `auto`, `zone`, `json` or `plain` |
| `origin` | | Origin for zone files without `$ORIGIN` |
| `domains` | | Only report these domains and subdomains |
| `max-lookups` | `10` | SPF lookup limit |
| `strict` | `false` | Fail on warnings too |

Outputs: `errors`, `warnings`. The step writes a Markdown table to the job summary and adds annotations for each finding. A full workflow is in `examples/workflow.yml`.

## Limits

The linter works only on the records you give it. It cannot see what is published right now, cannot resolve includes that are not in the dump and does not evaluate SPF macros. The lookup count for unresolved includes is a lower bound. A clean result means the records are well formed, not that mail will be delivered.

## Tests

```
python -m unittest discover -s tests -v
```

The tests run offline. The CI workflow also runs the Action itself against the fixtures.

## Related

[Bulko](https://bulko.io/?utm_source=github&utm_campaign=email-auth-lint) is a pay-as-you-go platform for B2B email campaigns, an SMTP relay and an email verifier, sending from your own verified domain.

## License

MIT
