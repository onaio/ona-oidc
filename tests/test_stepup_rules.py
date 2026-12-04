"""Tests for module oidc.stepup_rules: the URL rules"""

from django.test import SimpleTestCase

from oidc.stepup_rules import is_http_url, origin_of

GOOD_URL = "https://kc.example:8443/realms/r/auth?p=B2C_1_mfa"

#: urlsplit drops a tab or a line break anywhere, and a C0 character at the
#: start, so the parts that it gives can pass where the text does not.
SPACES_AND_CONTROLS = ("\x00", "\t", "\n", "\r", " ", "\x0b", "\x1f", "\x7f", "\xa0")


def _with_char_at_each_place(url: str, char: str):
    """``url`` with ``char`` at the start, at the end, in the host, in the
    path and in the query."""
    return (
        f"{char}{url}",
        f"{url}{char}",
        url.replace("kc.example", f"kc{char}.example"),
        url.replace("/realms/", f"/realms{char}/"),
        url.replace("p=", f"p{char}="),
    )


class TestIsHttpUrl(SimpleTestCase):
    """Tests for function is_http_url"""

    def test_a_url_with_a_port_a_path_and_a_query_is_accepted(self):
        """The positive half of the test below."""
        self.assertTrue(is_http_url(GOOD_URL))

    def test_a_space_or_control_character_anywhere_is_refused(self):
        """The provider gets the URL as it is written. A check of the text
        that urlsplit leaves would pass a URL that fails after the user
        proves a factor."""
        for char in SPACES_AND_CONTROLS:
            for url in _with_char_at_each_place(GOOD_URL, char):
                with self.subTest(url=url):
                    self.assertFalse(is_http_url(url))


class TestOriginOf(SimpleTestCase):
    """Tests for function origin_of"""

    def test_the_origin_of_a_good_url_is_given(self):
        """The path, the query and the fragment are dropped, as a browser
        drops them from a postMessage target."""
        self.assertEqual(origin_of(f"{GOOD_URL}#x"), "https://kc.example:8443")

    def test_a_space_or_control_character_anywhere_gives_no_origin(self):
        """The rule of every other URL setting. Padding is refused too, so
        the setting reads as it is written."""
        for char in SPACES_AND_CONTROLS:
            for url in _with_char_at_each_place(GOOD_URL, char):
                with self.subTest(url=url):
                    self.assertIsNone(origin_of(url))
