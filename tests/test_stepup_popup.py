"""Tests for module oidc.stepup: the step-up popup page"""

import uuid
from unittest.mock import patch

from django.test import TestCase

from oidc.stepup import render_step_up_popup
from tests.error_reports import escaped_frames, reported_locals


class TestPopupRendering(TestCase):
    """Tests for function render_step_up_popup"""

    def test_it_posts_the_grant_to_the_configured_origin(self):
        """A string result is the grant."""
        html = render_step_up_popup("https://app.example", grant="g-1")

        self.assertIn('"https://app.example"', html)
        self.assertIn('"grant": "g-1"', html)

    def test_a_result_that_is_not_a_string_is_not_sent_as_a_grant(self):
        """``"True"`` or a dict as text could pass for a grant."""
        for result in (True, {"g": 1}, 7):
            with self.subTest(result=result):
                html = render_step_up_popup("https://app.example", grant=result)

                self.assertIn('"verified": true', html)
                self.assertNotIn('"grant"', html)

    def test_it_reports_a_failure_without_a_grant(self):
        """A refusal sends its reason to the opener, and never a grant or a
        success, even when a grant is passed."""
        html = render_step_up_popup(
            "https://app.example", grant="g-1", reason="claim_absent"
        )

        self.assertIn('"error": "claim_absent"', html)
        self.assertNotIn('"verified"', html)
        self.assertNotIn('"grant"', html)
        self.assertNotIn("g-1", html)

    def test_an_empty_or_non_text_reason_is_a_refusal(self):
        """As in redeem_step_up, a refusal without a usable reason is
        ``state_unbound``. It is never sent as a success."""
        for reason in ("", False, 0, 7):
            with self.subTest(reason=reason):
                html = render_step_up_popup(
                    "https://app.example", grant="g-1", reason=reason
                )

                self.assertIn('"error": "state_unbound"', html)
                self.assertNotIn('"verified"', html)
                self.assertNotIn('"grant"', html)

    def test_a_verified_step_up_with_no_grant_is_not_a_failure(self):
        """The mixin allows applications that set a flag or write an audit
        record instead of minting a grant, so a verified step-up with no grant
        must read as success, not error."""
        html = render_step_up_popup("https://app.example", grant=None, reason=None)

        self.assertIn('"verified": true', html)
        self.assertNotIn('"error"', html)
        self.assertNotIn('"grant"', html)

    def test_the_script_carries_the_csp_nonce(self):
        """A strict Content-Security-Policy would block the script otherwise."""
        html = render_step_up_popup("https://app.example", grant="g", nonce="n-1")

        self.assertIn('<script nonce="n-1">', html)

    def test_the_nonce_cannot_break_out_of_its_attribute(self):
        """The nonce is HTML-escaped, so a quote cannot end the attribute."""
        html = render_step_up_popup(
            "https://app.example", grant="g", nonce='n"><script>x'
        )

        self.assertIn('<script nonce="n&quot;&gt;&lt;script&gt;x">', html)
        self.assertEqual(html.count("<script"), 1)

    def test_a_nonce_that_is_not_text_is_left_out(self):
        """The page is made after the state is spent, so an error here is a
        server error with no message to the opener. The page still posts
        the result, as it does with no nonce. A text nonce is sent, as the
        test above shows."""
        for nonce in (b"n-1", 5, ["n-1"]):
            with self.subTest(nonce=nonce):
                html = render_step_up_popup(
                    "https://app.example", grant="g", nonce=nonce
                )

                self.assertIn("<script>", html)
                self.assertIn('"grant": "g"', html)

    def test_an_empty_grant_is_not_sent(self):
        """An empty string is no grant. The step-up is verified alone."""
        html = render_step_up_popup("https://app.example", grant="")

        self.assertIn('"verified": true', html)
        self.assertNotIn('"grant"', html)

    def test_a_wildcard_origin_renders_nothing(self):
        """A ``*`` target would send the grant to any page."""
        self.assertEqual(render_step_up_popup("*", grant="g-1"), "")

    def test_a_target_that_is_not_a_credential_free_http_url_renders_nothing(self):
        """postMessage throws for a target that a browser cannot parse,
        inside a popup where nobody sees it. A URL with credentials or port 0
        names no origin to post to."""
        for origin in (
            "app.example",
            "https://app example",
            "https://user@app.example",
            "https://app.example:0",
            "https://[app",
            "https://[v1.x]",
            "http://[fe80::1%25eth0]",
            "https://1.2.3.256",
            "javascript://app.example",
            " https://app.example",
            "https://app.example\n",
            "null",
            None,
            42,
        ):
            with self.subTest(origin=origin):
                self.assertEqual(render_step_up_popup(origin, grant="g-1"), "")

    def test_the_result_goes_to_the_origin_of_the_url(self):
        """As a browser reads a postMessage target, so a deployment that set
        a URL with a path or a trailing slash keeps working."""
        for origin, expected in (
            ("https://app.example", "https://app.example"),
            ("https://app.example/", "https://app.example"),
            ("https://app.example/path?x=1#y", "https://app.example"),
            ("http://localhost:3000", "http://localhost:3000"),
            ("http://[::1]:8000/", "http://[::1]:8000"),
            ("https://1.2.3.4:8443", "https://1.2.3.4:8443"),
        ):
            with self.subTest(origin=origin):
                html = render_step_up_popup(origin, grant="g-1")

                self.assertIn(f'"g-1"}}, "{expected}");', html)

    def test_an_international_host_renders(self):
        """A browser converts the name to ASCII, so it is a valid target."""
        self.assertTrue(render_step_up_popup("https://bücher.example", grant="g-1"))

    def test_an_unset_origin_renders_nothing(self):
        """postMessage(data, "") throws inside a popup, where nobody sees it.
        Empty lets the caller refuse loudly instead."""
        self.assertEqual(render_step_up_popup("", grant="g-1"), "")

    def test_it_cannot_be_broken_out_of(self):
        """The payload is a JavaScript value, and an unescaped </script> in it
        would end the block early."""
        html = render_step_up_popup("https://app.example", reason="</script>x")

        self.assertNotIn("</script>x", html)
        self.assertEqual(html.count("</script>"), 1)

    def test_an_error_report_does_not_show_the_grant(self):
        """The page and the message hold the grant. A bare decorator hides
        each local."""
        grant = f"grant-{uuid.uuid4().hex}"
        with patch("oidc.stepup.escape", side_effect=RuntimeError("escape failed")):
            frames = escaped_frames(
                lambda: render_step_up_popup(
                    "https://app.example", grant=grant, nonce="n-1"
                ),
                RuntimeError,
                "render_step_up_popup",
            )
        self.assertEqual(frames[0].f_locals["grant"], grant)

        self.assertNotIn(grant, repr(reported_locals(frames[0])))
