import unittest

from app.detection import analyze_domain, is_official_domain, normalize_domain
from app.domain_context import build_domain_context, registrable_domain


class DomainContextTests(unittest.TestCase):
    def test_scope_and_case_context_agree(self):
        domain, original = normalize_domain("https://Login.Faß.co.uk./review")
        assert domain == "login.xn--fa-hia.co.uk" and original == "login.faß.co.uk"
        assert is_official_domain(domain, ["Faß.co.uk"])
        assert not is_official_domain("fass.co.uk", ["Faß.co.uk"])
        assert build_domain_context(original, [])["registrable_domain"] == "xn--fa-hia.co.uk"
        names = {s.name for s in analyze_domain("acme.co.uk", "acme.co.uk", "Acme", [])}
        assert "exact_brand_nonofficial" in names and "deceptive_subdomain" not in names
        assert is_official_domain("shop.acme.pages.dev", ["acme.pages.dev"])
        assert not is_official_domain("other.pages.dev", ["acme.pages.dev"])

    def test_platform_tenant_suppresses_registry_age(self):
        context = build_domain_context("brand-login.pages.dev", [])
        self.assertEqual(context["domain_type"], "platform_tenant")
        self.assertEqual(context["hosting_provider"]["name"], "Cloudflare Pages")
        self.assertFalse(context["registration_relevant"])
        self.assertIsNone(context["registration_date"])

    def test_registered_domain_keeps_compound_suffix(self):
        self.assertEqual(registrable_domain("login.brand.com.ro"), "brand.com.ro")

    def test_registrar_contact_is_read_from_rdap_vcard(self):
        evidence = [{"evidence_type": "rdap", "payload": {"events": [], "raw": {"entities": [{"roles": ["registrar"], "handle": "REG", "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"], ["email", {}, "text", "abuse@example.test"]]]}]}}}]
        context = build_domain_context("brand-login.example", evidence)
        self.assertEqual(context["registrar"], {"name": "Example Registrar", "contact": "abuse@example.test"})


if __name__ == "__main__":
    unittest.main()
