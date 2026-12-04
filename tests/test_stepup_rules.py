"""Tests for module oidc.stepup_rules: the URL and text rules"""

import enum

from django.test import SimpleTestCase

from oidc.stepup_rules import as_level, is_http_url, origin_of

GOOD_URL = "https://kc.example:8443/realms/r/auth?p=B2C_1_mfa"

#: urlsplit drops a tab or a line break anywhere, and a C0 character at the
#: start, so the parts that it gives can pass where the text does not.
SPACES_AND_CONTROLS = ("\x00", "\t", "\n", "\r", " ", "\x0b", "\x1f", "\x7f", "\xa0")

#: Characters that do not print and are not whitespace. IDNA maps some of
#: them away in a host, so the host that a check reads can differ from the
#: text that the provider gets.
HIDDEN = ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff", "\u00ad", "\x85", "\x9f")

#: Characters that Python prints but that show as nothing: a combining
#: grapheme joiner, Hangul and Khitan fillers, Khmer vowels, Mongolian and
#: other variation selectors, and the braille blank.
PRINTED_BLANK = (
    "\u034f",
    "\u115f",
    "\u1160",
    "\u17b4",
    "\u17b5",
    "\u180b",
    "\u180d",
    "\u180f",
    "\u2800",
    "\u3164",
    "\ufe00",
    "\ufe0f",
    "\uffa0",
    "\U00016fe4",
    "\U000e0100",
    "\U000e01ef",
)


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

    def test_a_character_that_does_not_print_is_refused_anywhere(self):
        """A zero-width space is not whitespace, so a rule that looks only
        for spaces and ASCII controls passes it. The positive half is the
        first test of this class."""
        for char in HIDDEN:
            for url in _with_char_at_each_place(GOOD_URL, char):
                with self.subTest(url=url):
                    self.assertFalse(is_http_url(url))

    def test_a_character_that_prints_blank_is_refused_anywhere(self):
        """Python prints these, so a rule that reads only isprintable()
        passes them. The positive half is the first test of this class."""
        for char in PRINTED_BLANK:
            self.assertTrue(char.isprintable(), repr(char))
            for url in _with_char_at_each_place(GOOD_URL, char):
                with self.subTest(url=url):
                    self.assertFalse(is_http_url(url))

    def test_an_enum_member_is_refused(self):
        """str() and urlencode give "Url.KC" for a member of an enum that
        mixes in str, so the provider would not get the URL."""

        class Url(str, enum.Enum):
            KC = GOOD_URL

        self.assertEqual(Url.KC, GOOD_URL)
        self.assertTrue(is_http_url(GOOD_URL))
        self.assertFalse(is_http_url(Url.KC))


class TestAsLevel(SimpleTestCase):
    """Tests for function as_level"""

    def test_a_level_with_a_character_that_does_not_print_is_refused(self):
        """The provider does not send the hidden character back, so such a
        level never matches."""
        self.assertEqual(as_level("gold"), "gold")
        for char in HIDDEN + PRINTED_BLANK:
            with self.subTest(char=char):
                self.assertIsNone(as_level(f"go{char}ld"))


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

    def test_a_character_that_does_not_print_gives_no_origin(self):
        """The popup origin follows the rule of the other URL settings."""
        for char in HIDDEN:
            for url in _with_char_at_each_place(GOOD_URL, char):
                with self.subTest(url=url):
                    self.assertIsNone(origin_of(url))
