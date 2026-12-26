#!/usr/bin/env python3
"""Offline linter for SPF, DKIM and DMARC TXT records.

Reads a dump of TXT records (plain text, JSON or a BIND zone file), finds the
email authentication records in it and checks them against RFC 7208 (SPF),
RFC 6376 (DKIM) and RFC 7489 (DMARC). It never queries DNS: include and
redirect targets are only followed when they are present in the same dump.
Standard library only.
"""
from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import re
import sys

__version__ = "1.0.0"

ERROR, WARNING, INFO = "error", "warning", "info"
SPF_LOOKUP_LIMIT = 10
SPF_SIZE_HINT = 450

SPF_MECHANISMS = {"all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"}
SPF_LOOKUP_TERMS = {"include", "a", "mx", "ptr", "exists", "redirect"}
DMARC_TAGS = {"v", "p", "sp", "rua", "ruf", "adkim", "aspf", "pct", "fo", "rf", "ri", "np", "psd", "t"}
DKIM_TAGS = {"v", "h", "k", "n", "p", "s", "t", "g"}


# ---------------------------------------------------------------- parsing

def _unquote_txt(value: str) -> str:
    """Join the quoted strings of a TXT record ("a" "b" -> ab). Unquoted text is returned as is."""
    v = value.strip()
    if '"' not in v:
        return v
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', v)
    return "".join(re.sub(r"\\(.)", r"\1", p) for p in parts)


def _norm_name(name: str, origin: str = "") -> str:
    n = name.strip()
    if n == "@":
        n = origin
    elif origin and not n.endswith(".") and n:
        n = n + "." + origin
    return n.rstrip(".").lower()


def parse_zone(text: str, origin: str = "") -> list[dict]:
    """TXT records from a BIND style zone file. Handles $ORIGIN, @, TTL, class and ( ... ) continuations."""
    records = []
    origin = origin.rstrip(".").lower()
    last = origin
    buf = ""
    depth = 0
    lines = []
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if depth:
            buf += " " + line.strip()
        else:
            buf = line
        depth += line.count("(") - line.count(")")
        if depth <= 0:
            lines.append(buf.replace("(", " ").replace(")", " "))
            buf, depth = "", 0
    for line in lines:
        if not line.strip():
            continue
        if line.startswith("$ORIGIN"):
            origin = line.split()[1].rstrip(".").lower()
            continue
        if line.startswith("$"):
            continue
        m = re.match(r'^(\S+)?\s+(?:(\d+[smhdw]?)\s+)?(?:(IN|CH|HS)\s+)?(?:(\d+[smhdw]?)\s+)?TXT\s+(.*)$', line, re.I)
        if not m:
            continue
        name = _norm_name(m.group(1), origin) if m.group(1) else last
        last = name
        records.append({"name": name, "value": _unquote_txt(m.group(5))})
    return records


def _strip_comment(line: str) -> str:
    out, quoted, esc = [], False, False
    for ch in line:
        if esc:
            out.append(ch)
            esc = False
            continue
        if ch == "\\":
            esc = True
        elif ch == '"':
            quoted = not quoted
        elif ch == ";" and not quoted:
            break
        out.append(ch)
    return "".join(out)


def parse_plain(text: str) -> list[dict]:
    """One record per line: `name value`, `name TXT value` or `name: value`. # starts a comment."""
    records = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r'^(\S+?):?\s+(?:(?:IN\s+)?TXT\s+)?(.+)$', line, re.I)
        if not m:
            continue
        records.append({"name": _norm_name(m.group(1)), "value": _unquote_txt(m.group(2))})
    return records


def parse_json(text: str) -> list[dict]:
    """{"name": "value"} or {"name": ["v1", "v2"]} or [{"name": .., "value"|"txt"|"data": ..}, ...]."""
    data = json.loads(text)
    records = []
    if isinstance(data, dict):
        if isinstance(data.get("records"), list):
            data = data["records"]
        else:
            for name, values in data.items():
                for v in values if isinstance(values, list) else [values]:
                    records.append({"name": _norm_name(name), "value": _unquote_txt(str(v))})
            return records
    for item in data:
        if not isinstance(item, dict):
            continue
        if str(item.get("type", "TXT")).upper() != "TXT":
            continue
        value = item.get("value", item.get("txt", item.get("data", item.get("content", ""))))
        if isinstance(value, list):
            value = "".join(_unquote_txt(str(x)) for x in value)
        records.append({"name": _norm_name(str(item.get("name", ""))), "value": _unquote_txt(str(value))})
    return records


def parse_records(text: str, fmt: str = "auto", origin: str = "") -> list[dict]:
    if fmt == "auto":
        s = text.lstrip()
        if s.startswith("{") or s.startswith("["):
            fmt = "json"
        elif re.search(r"^\s*\$ORIGIN|\sIN\s+TXT\s|^\S+\s+\d+\s+TXT\s", text, re.M | re.I) or "(" in text:
            fmt = "zone"
        else:
            fmt = "plain"
    if fmt == "json":
        return parse_json(text)
    if fmt == "zone":
        return parse_zone(text, origin)
    return parse_plain(text)


# ---------------------------------------------------------------- helpers

def kind(record: dict) -> str | None:
    v = record["value"].strip().lower()
    n = record["name"]
    if re.match(r"^v=spf1(\s|$)", v):
        return "spf"
    if n.startswith("_dmarc.") or n == "_dmarc" or v.startswith("v=dmarc1"):
        return "dmarc"
    if "._domainkey." in n or n.endswith("._domainkey") or v.startswith("v=dkim1"):
        return "dkim"
    return None


def _issue(level, code, message, name=""):
    return {"level": level, "code": code, "message": message, "name": name}


def parse_tags(value: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Tag=value list (DKIM, DMARC). Returns pairs in order and malformed parts."""
    tags, bad = [], []
    for part in value.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            bad.append(part)
            continue
        k, v = part.split("=", 1)
        tags.append((k.strip().lower(), re.sub(r"\s+", "", v) if k.strip().lower() == "p" else v.strip()))
    return tags, bad


# ---------------------------------------------------------------- SPF

DOMAIN_SPEC_RE = re.compile(r"^(?:[A-Za-z0-9_%{}.+\-=!]+)$")


def spf_terms(value: str) -> list[dict]:
    terms = []
    for raw in value.split()[1:]:
        t = {"raw": raw, "qualifier": "+", "kind": None, "name": None, "arg": None, "cidr4": None, "cidr6": None}
        m = re.match(r"^([A-Za-z][A-Za-z0-9_.\-]*)=(.*)$", raw)
        if m and m.group(1).lower() not in SPF_MECHANISMS:
            t.update(kind="modifier", name=m.group(1).lower(), arg=m.group(2))
            terms.append(t)
            continue
        body = raw
        if body[:1] in "+-~?":
            t["qualifier"], body = body[0], body[1:]
        m = re.match(r"^([A-Za-z0-9]+)(?:([:=])(.*))?$", body) or re.match(r"^([A-Za-z0-9]+)(/.*)$", body)
        if not m:
            t.update(kind="invalid", name=body)
            terms.append(t)
            continue
        name = m.group(1).lower()
        rest = body[len(m.group(1)):]
        t["kind"] = "mechanism" if name in SPF_MECHANISMS else "unknown"
        t["name"] = name
        arg = rest[1:] if rest.startswith(":") else (None if not rest else rest)
        if name in ("a", "mx") and arg is not None:
            cm = re.match(r"^(.*?)(?:/(\d+))?(?://(\d+))?$", arg)
            arg, t["cidr4"], t["cidr6"] = (cm.group(1) or None), cm.group(2), cm.group(3)
        t["arg"] = arg
        terms.append(t)
    return terms


def lint_spf(name: str, value: str, index: dict, seen=None) -> dict:
    """Lint one SPF record. Returns issues and the DNS lookup count (with nested includes found in index)."""
    seen = set(seen or ()) | {name}
    issues = []
    lookups = 0
    unresolved = []
    if len(value) > SPF_SIZE_HINT:
        issues.append(_issue(WARNING, "spf-size", "record is %d characters; RFC 7208 section 3.4 suggests staying under %d so the answer fits in one UDP packet" % (len(value), SPF_SIZE_HINT), name))
    if not value.lower().startswith("v=spf1"):
        issues.append(_issue(ERROR, "spf-version", "record must start with 'v=spf1'", name))
    terms = spf_terms(value)
    all_seen = False
    all_term = None
    redirect = None
    modifiers = {}
    for t in terms:
        if all_seen and t["kind"] == "mechanism":
            issues.append(_issue(WARNING, "spf-after-all", "'%s' comes after 'all' and is never evaluated" % t["raw"], name))
        if t["kind"] == "invalid":
            issues.append(_issue(ERROR, "spf-syntax", "cannot parse term '%s'" % t["raw"], name))
            continue
        if t["kind"] == "unknown":
            issues.append(_issue(ERROR, "spf-unknown-mechanism", "unknown mechanism '%s' makes the whole record a permerror" % t["raw"], name))
            continue
        if t["kind"] == "modifier":
            if t["name"] in modifiers and t["name"] in ("redirect", "exp"):
                issues.append(_issue(ERROR, "spf-duplicate-modifier", "modifier '%s' appears more than once" % t["name"], name))
            modifiers[t["name"]] = t["arg"]
            if t["name"] == "redirect":
                redirect = t["arg"]
                lookups += 1
            elif t["name"] not in ("exp",):
                issues.append(_issue(INFO, "spf-unknown-modifier", "unknown modifier '%s' is ignored by receivers" % t["raw"], name))
            if not t["arg"]:
                issues.append(_issue(ERROR, "spf-syntax", "modifier '%s' has no value" % t["raw"], name))
            continue
        n, arg = t["name"], t["arg"]
        if n in SPF_LOOKUP_TERMS:
            lookups += 1
        if n == "all":
            all_seen, all_term = True, t
            if arg is not None:
                issues.append(_issue(ERROR, "spf-syntax", "'all' takes no argument", name))
            if t["qualifier"] == "+":
                issues.append(_issue(ERROR, "spf-plus-all", "'%s' lets any server on the internet pass SPF for this domain" % t["raw"], name))
            elif t["qualifier"] == "?":
                issues.append(_issue(WARNING, "spf-neutral-all", "'?all' gives no protection; use '~all' or '-all'", name))
        elif n in ("ip4", "ip6"):
            if not arg:
                issues.append(_issue(ERROR, "spf-syntax", "'%s' needs an address" % t["raw"], name))
                continue
            try:
                net = ipaddress.ip_network(arg, strict=False)
            except ValueError:
                issues.append(_issue(ERROR, "spf-bad-ip", "'%s' is not a valid %s address or network" % (t["raw"], n), name))
                continue
            if (n == "ip4") != (net.version == 4):
                issues.append(_issue(ERROR, "spf-bad-ip", "'%s' uses the wrong address family" % t["raw"], name))
            elif "/" in arg and ipaddress.ip_network(arg, strict=False).network_address != ipaddress.ip_address(arg.split("/")[0]):
                issues.append(_issue(INFO, "spf-host-bits", "'%s' has host bits set; it is read as %s" % (t["raw"], net), name))
            if net.prefixlen < (8 if net.version == 4 else 32):
                issues.append(_issue(WARNING, "spf-wide-network", "'%s' authorizes %s addresses" % (t["raw"], "{:,}".format(net.num_addresses)), name))
        elif n == "ptr":
            issues.append(_issue(WARNING, "spf-ptr", "'ptr' is slow and unreliable; RFC 7208 section 5.5 says it should not be used", name))
        elif n in ("include", "exists"):
            if not arg:
                issues.append(_issue(ERROR, "spf-syntax", "'%s' needs a domain" % t["raw"], name))
                continue
            if n == "include":
                sub = _follow(arg.lower().rstrip("."), index, seen, issues, name, "include")
                if sub is None:
                    unresolved.append(arg)
                else:
                    lookups += sub
        if n in ("a", "mx"):
            for c, mx in ((t["cidr4"], 32), (t["cidr6"], 128)):
                if c is not None and not (0 <= int(c) <= mx):
                    issues.append(_issue(ERROR, "spf-bad-cidr", "'%s' has an invalid prefix length" % t["raw"], name))
        if arg and n not in ("ip4", "ip6") and not DOMAIN_SPEC_RE.match(arg):
            issues.append(_issue(ERROR, "spf-bad-domain", "'%s' does not look like a domain" % t["raw"], name))
    if redirect is not None and all_term is not None:
        issues.append(_issue(WARNING, "spf-redirect-ignored", "'redirect=' is ignored because the record has an 'all' mechanism", name))
    elif redirect:
        sub = _follow(redirect.lower().rstrip("."), index, seen, issues, name, "redirect")
        if sub is None:
            unresolved.append(redirect)
        else:
            lookups += sub
    if all_term is None and redirect is None:
        issues.append(_issue(WARNING, "spf-no-all", "no 'all' and no 'redirect=': mail from other servers gets a neutral result; end the record with '~all' or '-all'", name))
    return {"issues": issues, "lookups": lookups, "unresolved": unresolved}


def _follow(target, index, seen, issues, name, how):
    if target in seen:
        issues.append(_issue(ERROR, "spf-loop", "%s:%s points back to a record already being evaluated" % (how, target), name))
        return 0
    recs = [r for r in index.get(target, []) if kind(r) == "spf"]
    if not recs:
        return None
    if len(recs) > 1:
        issues.append(_issue(ERROR, "spf-multiple", "%s target %s has %d SPF records" % (how, target, len(recs)), name))
    sub = lint_spf(target, recs[0]["value"], index, seen)
    for i in sub["issues"]:
        if i["code"] == "spf-loop" and not any(x["code"] == "spf-loop" for x in issues):
            issues.append(_issue(ERROR, "spf-loop", "%s:%s leads to a loop (%s)" % (how, target, i["message"]), name))
    return sub["lookups"]


# ---------------------------------------------------------------- DKIM

def _der_len(data, i):
    b = data[i]
    if b < 0x80:
        return b, i + 1
    n = b & 0x7F
    return int.from_bytes(data[i + 1:i + 1 + n], "big"), i + 1 + n


def rsa_key_bits(der: bytes) -> int | None:
    """Modulus size of an RSA public key in SubjectPublicKeyInfo or PKCS#1 DER form. None if not parsable."""
    try:
        def seq(data, i):
            if data[i] != 0x30:
                raise ValueError
            ln, j = _der_len(data, i + 1)
            return j, j + ln
        start, _ = seq(der, 0)
        if der[start] == 0x30:  # SubjectPublicKeyInfo: AlgorithmIdentifier first
            _, alg_end = seq(der, start)
            if der[alg_end] != 0x03:
                raise ValueError
            ln, j = _der_len(der, alg_end + 1)
            inner = der[j + 1:j + ln]  # skip unused-bits byte
            start, _ = seq(inner, 0)
            der = inner
        if der[start] != 0x02:
            raise ValueError
        ln, j = _der_len(der, start + 1)
        modulus = der[j:j + ln].lstrip(b"\x00")
        return int.from_bytes(modulus, "big").bit_length()
    except (ValueError, IndexError):
        return None


def lint_dkim(name: str, value: str) -> dict:
    issues = []
    tags, bad = parse_tags(value)
    info = {"key_type": None, "key_bits": None}
    for b in bad:
        issues.append(_issue(ERROR, "dkim-syntax", "cannot parse '%s'; tags must look like tag=value" % b, name))
    d = {}
    for i, (k, v) in enumerate(tags):
        if k in d:
            issues.append(_issue(ERROR, "dkim-duplicate-tag", "tag '%s' appears more than once" % k, name))
        d[k] = v
        if k == "v" and i != 0:
            issues.append(_issue(ERROR, "dkim-version", "'v=' must be the first tag", name))
        if k not in DKIM_TAGS:
            issues.append(_issue(INFO, "dkim-unknown-tag", "unknown tag '%s' is ignored" % k, name))
    if "._domainkey" not in name:
        issues.append(_issue(WARNING, "dkim-name", "DKIM keys are published at <selector>._domainkey.<domain>", name))
    if "v" in d and d["v"] != "DKIM1":
        issues.append(_issue(ERROR, "dkim-version", "'v=%s' must be exactly 'v=DKIM1'" % d["v"], name))
    k = d.get("k", "rsa").lower()
    info["key_type"] = k
    if k not in ("rsa", "ed25519"):
        issues.append(_issue(ERROR, "dkim-key-type", "unknown key type 'k=%s'; use rsa or ed25519" % k, name))
    if "h" in d:
        hs = [x.strip().lower() for x in d["h"].split(":")]
        if "sha1" in hs:
            issues.append(_issue(WARNING, "dkim-sha1", "'h=' allows sha1, which RFC 8301 forbids for signing; use sha256", name))
        for h in hs:
            if h not in ("sha1", "sha256"):
                issues.append(_issue(WARNING, "dkim-hash", "unknown hash algorithm '%s'" % h, name))
    if "t" in d:
        flags = [x.strip().lower() for x in d["t"].split(":")]
        if "y" in flags:
            issues.append(_issue(WARNING, "dkim-testing", "'t=y' marks the key as testing; receivers may treat signatures as unsigned", name))
    if "p" not in d:
        issues.append(_issue(ERROR, "dkim-no-key", "missing required 'p=' public key", name))
        return {"issues": issues, **info}
    p = d["p"]
    if p == "":
        issues.append(_issue(INFO, "dkim-revoked", "empty 'p=' means this key is revoked", name))
        return {"issues": issues, **info}
    try:
        raw = base64.b64decode(p + "=" * (-len(p) % 4), validate=True)
    except ValueError:
        issues.append(_issue(ERROR, "dkim-bad-base64", "'p=' is not valid base64", name))
        return {"issues": issues, **info}
    if k == "ed25519":
        info["key_bits"] = len(raw) * 8
        if len(raw) != 32:
            issues.append(_issue(ERROR, "dkim-key-length", "an ed25519 key is 32 bytes, this one is %d" % len(raw), name))
    elif k == "rsa":
        bits = rsa_key_bits(raw)
        info["key_bits"] = bits
        if bits is None:
            issues.append(_issue(ERROR, "dkim-bad-key", "'p=' does not decode to an RSA public key", name))
        elif bits < 1024:
            issues.append(_issue(ERROR, "dkim-key-length", "RSA key is %d bits; RFC 8301 requires at least 1024" % bits, name))
        elif bits < 2048:
            issues.append(_issue(WARNING, "dkim-key-length", "RSA key is %d bits; 2048 is the common recommendation" % bits, name))
    return {"issues": issues, **info}


# ---------------------------------------------------------------- DMARC

def lint_dmarc(name: str, value: str) -> dict:
    issues = []
    tags, bad = parse_tags(value)
    for b in bad:
        issues.append(_issue(ERROR, "dmarc-syntax", "cannot parse '%s'; tags must look like tag=value" % b, name))
    if not name.startswith("_dmarc."):
        issues.append(_issue(ERROR, "dmarc-name", "DMARC records are published at _dmarc.<domain>", name))
    d = {}
    for k, v in tags:
        if k in d:
            issues.append(_issue(ERROR, "dmarc-duplicate-tag", "tag '%s' appears more than once" % k, name))
        d[k] = v
        if k not in DMARC_TAGS:
            issues.append(_issue(INFO, "dmarc-unknown-tag", "unknown tag '%s' is ignored" % k, name))
    if not tags or tags[0] != ("v", "DMARC1"):
        issues.append(_issue(ERROR, "dmarc-version", "record must start with 'v=DMARC1'", name))
    if len(tags) > 1 and tags[1][0] != "p" and "p" in d:
        issues.append(_issue(WARNING, "dmarc-order", "'p=' should come right after 'v=DMARC1'; some receivers require it", name))
    policy = d.get("p")
    if policy is None:
        issues.append(_issue(ERROR, "dmarc-no-policy", "missing required 'p=' tag", name))
    elif policy.lower() not in ("none", "quarantine", "reject"):
        issues.append(_issue(ERROR, "dmarc-policy", "'p=%s' must be none, quarantine or reject" % policy, name))
    elif policy.lower() == "none":
        issues.append(_issue(WARNING, "dmarc-p-none", "'p=none' only monitors; spoofed mail is still delivered", name))
    for tag in ("sp", "np"):
        if tag in d and d[tag].lower() not in ("none", "quarantine", "reject"):
            issues.append(_issue(ERROR, "dmarc-policy", "'%s=%s' must be none, quarantine or reject" % (tag, d[tag]), name))
    if policy and policy.lower() in ("quarantine", "reject") and d.get("sp", "").lower() == "none":
        issues.append(_issue(WARNING, "dmarc-sp-none", "subdomains are left at 'sp=none' while the domain enforces", name))
    for tag in ("adkim", "aspf"):
        if tag in d and d[tag].lower() not in ("r", "s"):
            issues.append(_issue(ERROR, "dmarc-alignment", "'%s=%s' must be r (relaxed) or s (strict)" % (tag, d[tag]), name))
    if "pct" in d:
        if not re.fullmatch(r"\d{1,3}", d["pct"]) or int(d["pct"]) > 100:
            issues.append(_issue(ERROR, "dmarc-pct", "'pct=%s' must be an integer from 0 to 100" % d["pct"], name))
        elif int(d["pct"]) < 100:
            issues.append(_issue(INFO, "dmarc-pct-partial", "'pct=%s' applies the policy to only part of failing mail" % d["pct"], name))
    if "ri" in d and not re.fullmatch(r"\d+", d["ri"]):
        issues.append(_issue(ERROR, "dmarc-ri", "'ri=' must be a number of seconds", name))
    if "fo" in d:
        for opt in d["fo"].split(":"):
            if opt.strip() not in ("0", "1", "d", "s"):
                issues.append(_issue(ERROR, "dmarc-fo", "'fo=' option '%s' must be 0, 1, d or s" % opt.strip(), name))
    domain = name[len("_dmarc."):] if name.startswith("_dmarc.") else name
    for tag in ("rua", "ruf"):
        if tag not in d:
            if tag == "rua":
                issues.append(_issue(INFO, "dmarc-no-rua", "no 'rua=' address, so you get no aggregate reports", name))
            continue
        for uri in [u.strip() for u in d[tag].split(",") if u.strip()]:
            m = re.fullmatch(r"mailto:([^@\s!]+)@([A-Za-z0-9.\-]+)(?:!\d+[kmgt]?)?", uri, re.I)
            if not m:
                issues.append(_issue(ERROR, "dmarc-uri", "'%s' in %s= must be a mailto: address" % (uri, tag), name))
                continue
            host = m.group(2).lower().rstrip(".")
            if host != domain and not host.endswith("." + domain) and not domain.endswith("." + host):
                issues.append(_issue(INFO, "dmarc-external-report", "reports go to %s; that domain must publish %s._report._dmarc.%s for receivers to send them" % (host, domain, host), name))
    return {"issues": issues, "policy": (policy or "").lower() or None}


# ---------------------------------------------------------------- driver

def lint(records: list[dict], max_lookups: int = SPF_LOOKUP_LIMIT, domains=None) -> dict:
    index: dict[str, list[dict]] = {}
    for r in records:
        index.setdefault(r["name"], []).append(r)
    results = []
    by_name: dict[str, dict] = {}

    def entry(name):
        if name not in by_name:
            by_name[name] = {"name": name, "spf": None, "dkim": None, "dmarc": None, "issues": []}
            results.append(by_name[name])
        return by_name[name]

    for name, recs in index.items():
        spf = [r for r in recs if kind(r) == "spf"]
        dmarc = [r for r in recs if kind(r) == "dmarc"]
        dkim = [r for r in recs if kind(r) == "dkim"]
        for r in recs:
            if kind(r) is None and r["value"].lower().startswith(("spf1", "v=spf", "v =spf1")):
                entry(name)["issues"].append(_issue(ERROR, "spf-version", "'%s...' looks like SPF but does not start with 'v=spf1 '" % r["value"][:20], name))
        if spf:
            e = entry(name)
            if len(spf) > 1:
                e["issues"].append(_issue(ERROR, "spf-multiple", "%d SPF records at one name; RFC 7208 treats this as a permerror. Merge them into one" % len(spf), name))
            res = lint_spf(name, spf[0]["value"].strip(), index)
            e["spf"] = {"record": spf[0]["value"], "lookups": res["lookups"], "unresolved_includes": res["unresolved"]}
            e["issues"] += res["issues"]
            n = res["lookups"]
            if n > max_lookups:
                e["issues"].append(_issue(ERROR, "spf-too-many-lookups", "%d DNS lookups, over the limit of %d (RFC 7208 section 4.6.4)" % (n, max_lookups), name))
            elif res["unresolved"]:
                e["issues"].append(_issue(INFO, "spf-lookups-partial", "%d DNS lookup(s) counted; includes not in the dump add more: %s" % (n, ", ".join(res["unresolved"])), name))
            if res["unresolved"] and n <= max_lookups and n >= max_lookups - 1:
                e["issues"].append(_issue(WARNING, "spf-near-limit", "already at %d lookups before counting %d unresolved include(s)" % (n, len(res["unresolved"])), name))
        if dmarc:
            e = entry(name)
            if len(dmarc) > 1:
                e["issues"].append(_issue(ERROR, "dmarc-multiple", "%d DMARC records at one name; receivers ignore all of them" % len(dmarc), name))
            res = lint_dmarc(name, dmarc[0]["value"].strip())
            e["dmarc"] = {"record": dmarc[0]["value"], "policy": res["policy"]}
            e["issues"] += res["issues"]
        if dkim:
            e = entry(name)
            if len(dkim) > 1:
                e["issues"].append(_issue(ERROR, "dkim-multiple", "%d DKIM records at one selector" % len(dkim), name))
            res = lint_dkim(name, dkim[0]["value"].strip())
            e["dkim"] = {"record": dkim[0]["value"], "key_type": res["key_type"], "key_bits": res["key_bits"]}
            e["issues"] += res["issues"]
    # domain level: SPF without DMARC
    for r in list(results):
        if r["spf"] and "_domainkey" not in r["name"] and not r["name"].startswith("_"):
            if "_dmarc." + r["name"] not in by_name and not any(r["name"].endswith("." + d["name"][7:]) for d in results if d["dmarc"]):
                r["issues"].append(_issue(WARNING, "dmarc-missing", "no DMARC record for this domain in the dump", r["name"]))
    if domains:
        wanted = {d.lower().rstrip(".") for d in domains}
        results = [r for r in results if any(r["name"] == w or r["name"].endswith("." + w) for w in wanted)]
    errors = sum(1 for r in results for i in r["issues"] if i["level"] == ERROR)
    warnings = sum(1 for r in results for i in r["issues"] if i["level"] == WARNING)
    return {"records": results, "errors": errors, "warnings": warnings,
            "checked": {"spf": sum(1 for r in results if r["spf"]), "dkim": sum(1 for r in results if r["dkim"]),
                        "dmarc": sum(1 for r in results if r["dmarc"])}}


def to_text(rep: dict, show_info: bool = True) -> str:
    out = []
    for r in rep["records"]:
        kinds = [k.upper() for k in ("spf", "dkim", "dmarc") if r[k]]
        extra = ""
        if r["spf"]:
            extra = ", %d SPF lookups" % r["spf"]["lookups"]
        if r["dkim"] and r["dkim"]["key_bits"]:
            extra += ", %s %d-bit key" % (r["dkim"]["key_type"], r["dkim"]["key_bits"])
        out.append("%s (%s%s)" % (r["name"], "/".join(kinds) or "-", extra))
        shown = [i for i in r["issues"] if show_info or i["level"] != INFO]
        if not shown:
            out.append("  ok")
        for i in shown:
            out.append("  %-7s %-24s %s" % (i["level"], i["code"], i["message"]))
    out.append("%d error(s), %d warning(s); checked %d SPF, %d DKIM, %d DMARC" % (
        rep["errors"], rep["warnings"], rep["checked"]["spf"], rep["checked"]["dkim"], rep["checked"]["dmarc"]))
    return "\n".join(out) + "\n"


def to_markdown(rep: dict) -> str:
    out = ["## Email authentication records", "",
           "%d error(s), %d warning(s). Checked %d SPF, %d DKIM and %d DMARC records." % (
               rep["errors"], rep["warnings"], rep["checked"]["spf"], rep["checked"]["dkim"], rep["checked"]["dmarc"]), ""]
    out += ["| Name | Type | Level | Code | Message |", "|---|---|---|---|---|"]
    for r in rep["records"]:
        t = "/".join(k.upper() for k in ("spf", "dkim", "dmarc") if r[k]) or "-"
        if not r["issues"]:
            out.append("| `%s` | %s | ok | | |" % (r["name"], t))
        for i in r["issues"]:
            out.append("| `%s` | %s | %s | `%s` | %s |" % (r["name"], t, i["level"], i["code"], i["message"].replace("|", "\\|")))
    return "\n".join(out) + "\n"


def to_github(rep: dict) -> str:
    lines = []
    for r in rep["records"]:
        for i in r["issues"]:
            lvl = {"error": "error", "warning": "warning"}.get(i["level"], "notice")
            msg = i["message"].replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
            lines.append("::%s title=%s %s::%s" % (lvl, i["code"], r["name"], msg))
    return "\n".join(lines) + ("\n" if lines else "")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="email-auth-lint", description="Offline linter for SPF, DKIM and DMARC TXT records. Makes no DNS queries.")
    p.add_argument("files", nargs="*", help="Record dumps (plain text, JSON or zone file). - or nothing reads stdin.")
    p.add_argument("--input-format", choices=["auto", "plain", "json", "zone"], default="auto")
    p.add_argument("--origin", default="", help="Origin for zone files without $ORIGIN, for example example.com")
    p.add_argument("--domain", action="append", help="Only report this domain and its subdomains. Repeatable.")
    p.add_argument("--format", choices=["text", "json", "markdown", "github"], default="text")
    p.add_argument("--max-lookups", type=int, default=SPF_LOOKUP_LIMIT, help="SPF DNS lookup limit (default 10).")
    p.add_argument("--strict", action="store_true", help="Exit with 1 on warnings too.")
    p.add_argument("--quiet-info", action="store_true", help="Hide info level notes in text output.")
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    a = p.parse_args(argv)
    records = []
    for f in a.files or ["-"]:
        try:
            text = sys.stdin.read() if f == "-" else open(f, encoding="utf-8").read()
            records += parse_records(text, a.input_format, a.origin)
        except OSError as exc:
            print("email-auth-lint: %s" % exc, file=sys.stderr)
            return 2
        except ValueError as exc:
            print("email-auth-lint: %s: cannot parse: %s" % (f, exc), file=sys.stderr)
            return 2
    rep = lint(records, a.max_lookups, a.domain)
    if a.format == "json":
        print(json.dumps(rep, indent=2))
    elif a.format == "markdown":
        print(to_markdown(rep), end="")
    elif a.format == "github":
        print(to_github(rep), end="")
    else:
        print(to_text(rep, not a.quiet_info), end="")
    if not any(rep["checked"].values()):
        print("email-auth-lint: no SPF, DKIM or DMARC records found in the input", file=sys.stderr)
        return 1
    if rep["errors"] or (a.strict and rep["warnings"]):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
