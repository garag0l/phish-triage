import os
import sys
import unittest

HERE = os.path.dirname(__file__)
sys.path.insert(0, os.path.join(HERE, "..", "scripts"))
import phish_triage as p  # noqa: E402

EX = os.path.join(HERE, "..", "examples")


def run(name):
    with open(os.path.join(EX, name), "rb") as f:
        return p.analyse(f.read())


def signals(report):
    return {f["signal"] for f in report["findings"]}


class Phish(unittest.TestCase):
    def setUp(self):
        self.r = run("phish-sample.eml")

    def test_verdict_is_phishing(self):
        self.assertEqual(self.r["verdict"], "likely phishing")

    def test_spf_fail_flagged(self):
        self.assertIn("SPF fail", signals(self.r))

    def test_dmarc_fail_flagged(self):
        self.assertIn("DMARC fail", signals(self.r))

    def test_brand_impersonation_flagged(self):
        self.assertIn("Brand impersonation in display name", signals(self.r))

    def test_reply_to_mismatch_flagged(self):
        self.assertIn("Reply-To differs from From", signals(self.r))

    def test_ip_url_flagged(self):
        self.assertTrue(any("raw IP" in f["evidence"] for f in self.r["findings"]))

    def test_anchor_mismatch_flagged(self):
        self.assertIn("Link text disguises destination", signals(self.r))

    def test_lure_language_flagged(self):
        self.assertIn("Urgency / lure language", signals(self.r))

    def test_iocs_are_defanged(self):
        for u in self.r["iocs"]["urls"]:
            self.assertNotIn("http://", u)
            self.assertNotIn("https://", u)
            self.assertNotIn(".", u.replace("[.]", ""))
        self.assertIn("185[.]220[.]101[.]47", self.r["iocs"]["ips"])

    def test_originating_ip_extracted(self):
        self.assertEqual(self.r["iocs"]["ips"], ["185[.]220[.]101[.]47"])


class Attachment(unittest.TestCase):
    def setUp(self):
        self.r = run("phish-attachment.eml")

    def test_dangerous_attachment_flagged(self):
        self.assertIn("Dangerous attachment", signals(self.r))

    def test_double_extension_flagged(self):
        self.assertIn("Double extension", signals(self.r))

    def test_lookalike_domain_flagged(self):
        self.assertIn("Lookalike sender domain", signals(self.r))

    def test_softfail_flagged(self):
        self.assertTrue(any("softfail" in f["evidence"] for f in self.r["findings"]))

    def test_attachment_in_iocs(self):
        self.assertIn("invoice.pdf.exe", self.r["iocs"]["attachments"])

    def test_verdict_is_phishing(self):
        self.assertEqual(self.r["verdict"], "likely phishing")


class Legit(unittest.TestCase):
    def setUp(self):
        self.r = run("legit-sample.eml")

    def test_verdict_clean(self):
        self.assertEqual(self.r["verdict"], "no strong phishing signals")

    def test_no_findings(self):
        self.assertEqual(self.r["findings"], [])

    def test_score_zero(self):
        self.assertEqual(self.r["score"], 0)

    def test_sender_domain(self):
        self.assertEqual(self.r["iocs"]["sender_domain"], "github.com")


class Units(unittest.TestCase):
    def test_reg_domain_two_label(self):
        self.assertEqual(p.reg_domain("mail.paypa1-secure.com"), "paypa1-secure.com")

    def test_reg_domain_couk(self):
        self.assertEqual(p.reg_domain("login.hsbc.co.uk"), "hsbc.co.uk")

    def test_defang(self):
        self.assertEqual(p.defang("http://a.com/x"), "hxxp://a[.]com/x")

    def test_host_of_bad_url(self):
        self.assertEqual(p.host_of("not a url"), "")

    def test_freemail_org_name(self):
        raw = (b"From: \"IT Security Team\" <helpdesk@gmail.com>\r\n"
               b"Subject: hello\r\n\r\nbody\r\n")
        self.assertIn("Org display name on free webmail", signals(p.analyse(raw)))

    def test_punycode_url(self):
        raw = (b"From: a@b.com\r\nSubject: s\r\nContent-Type: text/plain\r\n\r\n"
               b"go to http://xn--pple-43d.com/login now\r\n")
        r = p.analyse(raw)
        self.assertTrue(any("punycode" in f["evidence"] for f in r["findings"]))

    def test_shortener_flagged(self):
        raw = (b"From: a@b.com\r\nSubject: s\r\nContent-Type: text/plain\r\n\r\n"
               b"click https://bit.ly/abc123\r\n")
        r = p.analyse(raw)
        self.assertTrue(any("shortener" in f["evidence"] for f in r["findings"]))


if __name__ == "__main__":
    unittest.main()
