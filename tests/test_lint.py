import io
import json
import os
import re
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout

ROOT = os.path.join(os.path.dirname(__file__), "..")
FIX = os.path.join(os.path.dirname(__file__), "fixtures")
sys.path.insert(0, ROOT)
import email_auth_lint as L  # noqa: E402



def recs(*pairs):
    return [{"name": n, "value": v} for n, v in pairs]


def codes(rep, name=None):
    return [i["code"] for r in rep["records"] if name is None or r["name"] == name for i in r["issues"]]


def fixture_key(bits):
    text = open(os.path.join(FIX, "good.zone" if bits == 2048 else "bad.txt")).read()
    if bits == 2048:
        rep = L.parse_zone(text)
        return [r for r in rep if r["name"].startswith("sel1.")][0]["value"].split("p=")[1]
    line = [l for l in text.splitlines() if l.startswith("old." if bits == 512 else "mid.")][0]
    return line.split("p=")[1].strip()


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = L.main(list(args))
    return rc, out.getvalue(), err.getvalue()


class Parsing(unittest.TestCase):
    def test_zone_origin_at_and_continuation(self):
        r = L.parse_zone(open(os.path.join(FIX, "good.zone")).read())
        names = [x["name"] for x in r]
        self.assertIn("example.com", names)
        self.assertIn("sel1._domainkey.example.com", names)
        self.assertIn("_spf.example.net", names)
        dkim = [x for x in r if x["name"] == "sel1._domainkey.example.com"][0]["value"]
        self.assertTrue(dkim.startswith("v=DKIM1; k=rsa; p=MII"))
        self.assertNotIn('"', dkim)

    def test_zone_semicolon_inside_quotes_is_not_a_comment(self):
        r = L.parse_zone('_dmarc.example.com. 300 IN TXT "v=DMARC1; p=reject" ; trailing comment\n')
        self.assertEqual(r, [{"name": "_dmarc.example.com", "value": "v=DMARC1; p=reject"}])

    def test_zone_origin_argument(self):
        r = L.parse_zone('@ IN TXT "v=spf1 -all"\n', origin="example.net")
        self.assertEqual(r[0]["name"], "example.net")

    def test_plain_formats(self):
        r = L.parse_plain('# comment\nexample.com v=spf1 -all\nexample.com TXT "v=spf1 mx -all"\nexample.com: v=spf1 a -all\n')
        self.assertEqual([x["value"] for x in r], ["v=spf1 -all", "v=spf1 mx -all", "v=spf1 a -all"])
        self.assertEqual({x["name"] for x in r}, {"example.com"})

    def test_json_formats(self):
        a = L.parse_json('{"example.com": ["v=spf1 -all", "other"], "_dmarc.example.com": "v=DMARC1; p=reject"}')
        self.assertEqual(len(a), 3)
        b = L.parse_records(open(os.path.join(FIX, "records.json")).read())
        self.assertEqual(len(b), 3)  # MX record skipped
        self.assertTrue(b[2]["value"].startswith("v=DKIM1; k=rsa; p=MII"))

    def test_auto_detect(self):
        self.assertEqual(L.parse_records('[{"name":"a.example","value":"v=spf1 -all"}]')[0]["name"], "a.example")
        self.assertEqual(L.parse_records("$ORIGIN example.com.\n@ IN TXT \"v=spf1 -all\"\n")[0]["name"], "example.com")
        self.assertEqual(L.parse_records("a.example v=spf1 -all\n")[0]["value"], "v=spf1 -all")

    def test_kind(self):
        self.assertEqual(L.kind({"name": "x.example", "value": "v=spf1 -all"}), "spf")
        self.assertEqual(L.kind({"name": "_dmarc.x.example", "value": "v=DMARC1; p=none"}), "dmarc")
        self.assertEqual(L.kind({"name": "s._domainkey.x.example", "value": "k=rsa; p=abc"}), "dkim")
        self.assertIsNone(L.kind({"name": "x.example", "value": "v=spf10"}))


class Spf(unittest.TestCase):
    def test_good_record(self):
        rep = L.lint(recs(("example.com", "v=spf1 mx ip4:192.0.2.0/24 -all"), ("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:d@example.com")))
        self.assertEqual(rep["errors"], 0)
        self.assertEqual(rep["warnings"], 0)
        self.assertEqual(rep["records"][0]["spf"]["lookups"], 1)

    def test_plus_all_is_error(self):
        self.assertIn("spf-plus-all", codes(L.lint(recs(("a.example", "v=spf1 +all")))))
        self.assertIn("spf-plus-all", codes(L.lint(recs(("a.example", "v=spf1 all")))))

    def test_neutral_all_and_missing_all(self):
        self.assertIn("spf-neutral-all", codes(L.lint(recs(("a.example", "v=spf1 mx ?all")))))
        self.assertIn("spf-no-all", codes(L.lint(recs(("a.example", "v=spf1 mx")))))

    def test_ptr_warning(self):
        self.assertIn("spf-ptr", codes(L.lint(recs(("a.example", "v=spf1 ptr -all")))))

    def test_lookup_count_and_limit(self):
        inc = " ".join("include:i%d.example" % i for i in range(10))
        rep = L.lint(recs(("a.example", "v=spf1 mx %s -all" % inc)))
        self.assertEqual(rep["records"][0]["spf"]["lookups"], 11)
        self.assertIn("spf-too-many-lookups", codes(rep))
        rep = L.lint(recs(("a.example", "v=spf1 mx %s -all" % inc)), max_lookups=15)
        self.assertNotIn("spf-too-many-lookups", codes(rep))

    def test_ip_mechanisms_do_not_count(self):
        rep = L.lint(recs(("a.example", "v=spf1 ip4:192.0.2.1 ip4:198.51.100.0/24 ip6:2001:db8::/48 -all")))
        self.assertEqual(rep["records"][0]["spf"]["lookups"], 0)

    def test_nested_includes_are_followed_inside_the_dump(self):
        rep = L.lint(recs(
            ("a.example", "v=spf1 include:b.example -all"),
            ("b.example", "v=spf1 include:c.example a mx ~all"),
            ("c.example", "v=spf1 exists:%{i}.x.example a ~all"),
        ))
        a = [r for r in rep["records"] if r["name"] == "a.example"][0]
        self.assertEqual(a["spf"]["lookups"], 1 + 3 + 2)
        self.assertEqual(a["spf"]["unresolved_includes"], [])

    def test_unresolved_include_is_reported(self):
        rep = L.lint(recs(("a.example", "v=spf1 include:_spf.vendor.example -all")))
        self.assertEqual(rep["records"][0]["spf"]["unresolved_includes"], ["_spf.vendor.example"])
        self.assertIn("spf-lookups-partial", codes(rep))

    def test_include_loop(self):
        rep = L.lint(recs(("a.example", "v=spf1 include:b.example -all"), ("b.example", "v=spf1 include:a.example -all")))
        self.assertIn("spf-loop", codes(rep, "a.example"))

    def test_redirect(self):
        rep = L.lint(recs(("a.example", "v=spf1 redirect=b.example"), ("b.example", "v=spf1 mx -all")))
        a = [r for r in rep["records"] if r["name"] == "a.example"][0]
        self.assertEqual(a["spf"]["lookups"], 2)
        self.assertNotIn("spf-no-all", codes(rep, "a.example"))
        self.assertIn("spf-redirect-ignored", codes(L.lint(recs(("a.example", "v=spf1 redirect=b.example -all")))))

    def test_multiple_spf_records(self):
        self.assertIn("spf-multiple", codes(L.lint(recs(("a.example", "v=spf1 -all"), ("a.example", "v=spf1 mx -all")))))

    def test_bad_terms(self):
        c = codes(L.lint(recs(("a.example", "v=spf1 ip4:300.0.0.1 ip6:192.0.2.1 foo:bar include: -all"))))
        self.assertEqual(c.count("spf-bad-ip"), 2)
        self.assertIn("spf-unknown-mechanism", c)
        self.assertIn("spf-syntax", c)

    def test_terms_after_all(self):
        self.assertIn("spf-after-all", codes(L.lint(recs(("a.example", "v=spf1 -all mx")))))

    def test_wide_network_and_host_bits(self):
        c = codes(L.lint(recs(("a.example", "v=spf1 ip4:10.0.0.0/4 ip4:192.0.2.5/24 -all"))))
        self.assertIn("spf-wide-network", c)
        self.assertIn("spf-host-bits", c)

    def test_a_mx_cidr(self):
        self.assertIn("spf-bad-cidr", codes(L.lint(recs(("a.example", "v=spf1 a/33 -all")))))
        rep = L.lint(recs(("a.example", "v=spf1 a:mail.example/24//64 mx/28 -all")))
        self.assertNotIn("spf-bad-cidr", codes(rep))
        self.assertEqual(rep["records"][0]["spf"]["lookups"], 2)

    def test_size_hint(self):
        long = "v=spf1 " + " ".join("ip4:192.0.2.%d" % i for i in range(1, 40)) + " -all"
        self.assertIn("spf-size", codes(L.lint(recs(("a.example", long)))))

    def test_misspelled_version(self):
        self.assertIn("spf-version", codes(L.lint(recs(("a.example", "v=spf2 -all"), ("a.example", "v=spf1 -all"), ("b.example", "spf1 mx -all")))))

    def test_missing_dmarc_warning(self):
        self.assertIn("dmarc-missing", codes(L.lint(recs(("a.example", "v=spf1 -all")))))
        self.assertNotIn("dmarc-missing", codes(L.lint(recs(("a.example", "v=spf1 -all"), ("_dmarc.a.example", "v=DMARC1; p=reject")))))


class Dkim(unittest.TestCase):
    def test_rsa_key_sizes(self):
        self.assertEqual(L.lint_dkim("s._domainkey.a.example", "v=DKIM1; k=rsa; p=" + fixture_key(2048))["key_bits"], 2048)
        r = L.lint_dkim("s._domainkey.a.example", "v=DKIM1; p=" + fixture_key(1024))
        self.assertEqual(r["key_bits"], 1024)
        self.assertIn("dkim-key-length", [i["code"] for i in r["issues"] if i["level"] == "warning"])
        r = L.lint_dkim("s._domainkey.a.example", "v=DKIM1; p=" + fixture_key(512))
        self.assertIn("dkim-key-length", [i["code"] for i in r["issues"] if i["level"] == "error"])

    def test_key_with_spaces_from_split_strings(self):
        k = fixture_key(2048)
        r = L.lint_dkim("s._domainkey.a.example", "v=DKIM1; p=" + k[:100] + " " + k[100:])
        self.assertEqual(r["key_bits"], 2048)

    def test_ed25519(self):
        r = L.lint_dkim("s._domainkey.a.example", "v=DKIM1; k=ed25519; p=DfsSxMTt43lirmxhHIOVYMk9TU42geoPA05AKFTwULQ=")
        self.assertEqual(r["issues"], [])
        r = L.lint_dkim("s._domainkey.a.example", "v=DKIM1; k=ed25519; p=AAAA")
        self.assertIn("dkim-key-length", [i["code"] for i in r["issues"]])

    def test_missing_revoked_and_broken_keys(self):
        c = lambda v: [i["code"] for i in L.lint_dkim("s._domainkey.a.example", v)["issues"]]
        self.assertIn("dkim-no-key", c("v=DKIM1; k=rsa"))
        self.assertIn("dkim-revoked", c("v=DKIM1; p="))
        self.assertIn("dkim-bad-base64", c("v=DKIM1; p=***"))
        self.assertIn("dkim-bad-key", c("v=DKIM1; p=AAAAAAAA"))

    def test_version_type_and_flags(self):
        c = lambda v: [i["code"] for i in L.lint_dkim("s._domainkey.a.example", v)["issues"]]
        self.assertIn("dkim-version", c("k=rsa; v=DKIM1; p="))
        self.assertIn("dkim-version", c("v=DKIM2; p="))
        self.assertIn("dkim-key-type", c("v=DKIM1; k=dsa; p="))
        self.assertIn("dkim-sha1", c("v=DKIM1; h=sha1:sha256; p="))
        self.assertIn("dkim-testing", c("v=DKIM1; t=y; p="))
        self.assertIn("dkim-syntax", c("v=DKIM1; garbage; p="))

    def test_dkim_name_check(self):
        self.assertIn("dkim-name", [i["code"] for i in L.lint_dkim("a.example", "v=DKIM1; p=")["issues"]])


class Dmarc(unittest.TestCase):
    def c(self, v, name="_dmarc.a.example"):
        return [i["code"] for i in L.lint_dmarc(name, v)["issues"]]

    def test_good(self):
        self.assertEqual(self.c("v=DMARC1; p=reject; sp=reject; rua=mailto:r@a.example; adkim=s; aspf=s; pct=100; fo=1"), [])

    def test_version_and_policy(self):
        self.assertIn("dmarc-version", self.c("p=reject; v=DMARC1"))
        self.assertIn("dmarc-no-policy", self.c("v=DMARC1; rua=mailto:r@a.example"))
        self.assertIn("dmarc-policy", self.c("v=DMARC1; p=block"))
        self.assertIn("dmarc-p-none", self.c("v=DMARC1; p=none; rua=mailto:r@a.example"))
        self.assertIn("dmarc-order", self.c("v=DMARC1; rua=mailto:r@a.example; p=reject"))

    def test_subdomain_policy(self):
        self.assertIn("dmarc-policy", self.c("v=DMARC1; p=reject; sp=maybe"))
        self.assertIn("dmarc-sp-none", self.c("v=DMARC1; p=reject; sp=none"))

    def test_alignment_pct_ri_fo(self):
        c = self.c("v=DMARC1; p=quarantine; adkim=x; aspf=relaxed; pct=101; ri=daily; fo=2")
        self.assertEqual(c.count("dmarc-alignment"), 2)
        for code in ("dmarc-pct", "dmarc-ri", "dmarc-fo"):
            self.assertIn(code, c)
        self.assertIn("dmarc-pct-partial", self.c("v=DMARC1; p=reject; pct=25"))

    def test_report_uris(self):
        self.assertIn("dmarc-uri", self.c("v=DMARC1; p=reject; rua=r@a.example"))
        self.assertIn("dmarc-external-report", self.c("v=DMARC1; p=reject; rua=mailto:x@reports.example.net"))
        self.assertNotIn("dmarc-external-report", self.c("v=DMARC1; p=reject; rua=mailto:x@a.example!10m,mailto:y@mail.a.example"))
        self.assertIn("dmarc-no-rua", self.c("v=DMARC1; p=reject"))

    def test_name_and_duplicates(self):
        self.assertIn("dmarc-name", self.c("v=DMARC1; p=reject", name="a.example"))
        self.assertIn("dmarc-duplicate-tag", self.c("v=DMARC1; p=reject; p=none"))
        rep = L.lint(recs(("_dmarc.a.example", "v=DMARC1; p=reject"), ("_dmarc.a.example", "v=DMARC1; p=none")))
        self.assertIn("dmarc-multiple", codes(rep))


class Cli(unittest.TestCase):
    def test_good_zone_passes(self):
        rc, out, _ = run(os.path.join(FIX, "good.zone"))
        self.assertEqual(rc, 0)
        self.assertIn("0 error(s), 0 warning(s)", out)

    def test_bad_fails_and_json(self):
        rc, out, _ = run(os.path.join(FIX, "bad.txt"), "--format", "json")
        self.assertEqual(rc, 1)
        d = json.loads(out)
        self.assertGreater(d["errors"], 5)
        self.assertEqual(d["checked"], {"spf": 3, "dkim": 2, "dmarc": 1})

    def test_strict_fails_on_warnings(self):
        f = os.path.join(FIX, "records.json")
        self.assertEqual(run(f)[0], 0)
        self.assertEqual(run(f, "--strict")[0], 1)

    def test_domain_filter_and_markdown(self):
        rc, out, _ = run(os.path.join(FIX, "bad.txt"), "--domain", "weird.example", "--format", "markdown")
        self.assertIn("| Name | Type | Level | Code | Message |", out)
        self.assertNotIn("ptr.example", out)
        self.assertIn("_dmarc.weird.example", out)

    def test_github_annotations(self):
        rc, out, _ = run(os.path.join(FIX, "bad.txt"), "--format", "github")
        self.assertTrue(out.startswith("::"))
        self.assertIn("::error title=spf-plus-all bad.example::", out)

    def test_no_records_and_missing_file(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("www.example google-site-verification=abc\n")
        rc, _, err = run(fh.name)
        os.unlink(fh.name)
        self.assertEqual(rc, 1)
        self.assertIn("no SPF, DKIM or DMARC records", err)
        self.assertEqual(run("/nonexistent.zone")[0], 2)

    def test_bad_json_input(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write("{broken")
        rc, _, err = run(fh.name)
        os.unlink(fh.name)
        self.assertEqual(rc, 2)


class Hygiene(unittest.TestCase):
    def test_no_network_imports(self):
        src = open(os.path.join(ROOT, "email_auth_lint.py")).read()
        for mod in ("socket", "urllib", "http.client", "subprocess"):
            self.assertNotRegex(src, r"^\s*(import|from) %s" % re.escape(mod), mod)

    def test_text_style(self):
        banned = re.compile("[\u2013\u2014]")
        for f in ("README.md", "action.yml", "email_auth_lint.py", "examples/workflow.yml"):
            t = open(os.path.join(ROOT, f), encoding="utf-8").read()
            self.assertIsNone(banned.search(t), "%s: %s" % (f, banned.search(t)))


if __name__ == "__main__":
    unittest.main()
