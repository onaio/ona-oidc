"""Tests for module oidc.stepup_rules"""

import enum
import sys
from urllib.parse import quote

from django.test import SimpleTestCase

from oidc.stepup_rules import (
    as_level,
    endpoint_query_problem,
    is_http_url,
    issuer_problem,
    origin_of,
    parse_levels,
    pkce_length_problem,
    prompt_problem,
    requested_level_problem,
    seconds_setting,
)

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

    def test_a_host_with_a_trailing_dot_is_refused(self):
        """A name and an IPv4 address. The same URL with no dot passes."""
        for host in ("kc.example", "127.0.0.1", "localhost"):
            with self.subTest(host=host):
                self.assertTrue(is_http_url(f"https://{host}/auth"))
                self.assertFalse(is_http_url(f"https://{host}./auth"))
                self.assertIsNone(origin_of(f"https://{host}.:8443"))

    def test_a_zone_id_or_port_zero_is_refused(self):
        """No request can reach an IPv6 zone id or port 0. The same URL
        without either passes."""
        for good, bad in (
            ("https://[fe80::1]/auth", "https://[fe80::1%25eth0]/auth"),
            ("https://kc.example:8443/auth", "https://kc.example:0/auth"),
        ):
            with self.subTest(url=bad):
                self.assertTrue(is_http_url(good))

                accepted = is_http_url(bad)

                self.assertFalse(accepted)

    def test_text_around_a_bracketed_host_is_refused(self):
        """Some Python versions, such as 3.11.6, give a valid IPv6 host for
        an authority with text after ``]``, but Requests refuses the URL.
        Only an optional port may follow the bracket."""
        for url, accepted in (
            ("https://[::1]/token", True),
            ("https://[::1]:8443/token", True),
            ("https://[::1]x/token", False),
            ("https://[::1]x:8443/token", False),
            ("https://x[::1]/token", False),
        ):
            with self.subTest(url=url):
                self.assertIs(is_http_url(url), accepted)

    def test_a_literal_backslash_is_refused_and_an_encoded_one_is_not(self):
        """A browser reads a backslash in the path as a slash, but Requests
        encodes it, so the two can reach different provider routes."""
        self.assertTrue(is_http_url("https://idp.example/a%5Cb"))
        for url in ("https://idp.example/a\\b", "https://idp.example\\a/b"):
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


class TestIssuerProblem(SimpleTestCase):
    """Tests for function issuer_problem"""

    def test_a_placeholder_in_braces_or_angle_brackets_is_refused(self):
        """No token carries a placeholder, so the iss check would refuse
        every token. The message names both forms."""
        real = "https://login.microsoftonline.com/0000-1111/v2.0"
        self.assertIsNone(issuer_problem({"ISSUER": real}))
        for placeholder in ("<tenant-id>", "{tenantid}"):
            with self.subTest(placeholder=placeholder):
                problem = issuer_problem(
                    {"ISSUER": real.replace("0000-1111", placeholder)}
                )

                self.assertIn("{tenantid}", problem)
                self.assertIn("<tenant-id>", problem)


class TestEndpointQueryProblem(SimpleTestCase):
    """Tests for function endpoint_query_problem"""

    def test_a_repeated_member_name_in_the_claims_query_is_refused(self):
        """json.loads keeps the last member, so a claim of the first one
        would be lost. The message names the member. The same claims with
        no repeat pass."""
        good = '{"id_token":{"email":{"essential":true},"acr":null}}'
        self.assertIsNone(endpoint_query_problem(f"{GOOD_URL}&claims={quote(good)}"))
        for claims, name in (
            ('{"id_token":{"email":null},"id_token":{"acr":null}}', "id_token"),
            ('{"id_token":{"acr":null,"acr":{"value":"gold"}}}', "acr"),
            ('{"id_token":{"acr":{"value":"a","value":"b"}}}', "value"),
        ):
            with self.subTest(claims=claims):
                problem = endpoint_query_problem(f"{GOOD_URL}&claims={quote(claims)}")

                self.assertIn(f"more than once: {name!r}", problem)


class TestRequestedLevelProblem(SimpleTestCase):
    """Tests for function requested_level_problem"""

    def test_a_scalar_values_member_is_refused(self):
        """OpenID Connect defines values as an array, and the endpoint
        claims go to the provider as written. A list passes."""
        for values, accepted in (('["gold"]', True), ('"gold"', False)):
            claims = quote(f'{{"id_token":{{"acr":{{"values":{values}}}}}}}')
            with self.subTest(values=values):
                problem = requested_level_problem(
                    f"{GOOD_URL}&claims={claims}", "acr", ("gold",)
                )

                if accepted:
                    self.assertIsNone(problem)
                else:
                    self.assertIn("as a JSON array", problem)


class TestPkceLengthProblem(SimpleTestCase):
    """Tests for function pkce_length_problem"""

    def test_a_length_that_int_cannot_read_is_refused(self):
        """OpenIDClient reads the length with int(), which refuses text of
        more digits than the limit, also when most are leading zeros."""
        self.addCleanup(sys.set_int_max_str_digits, sys.get_int_max_str_digits())
        sys.set_int_max_str_digits(4300)
        self.assertIsNone(pkce_length_problem({"PKCE_CODE_VERIFIER_LENGTH": "064"}))

        problem = pkce_length_problem({"PKCE_CODE_VERIFIER_LENGTH": "0" * 5000 + "64"})

        self.assertIn("PKCE_CODE_VERIFIER_LENGTH must be", problem)


class TestAsLevel(SimpleTestCase):
    """Tests for function as_level"""

    def test_a_level_with_a_character_that_does_not_print_is_refused(self):
        """The provider does not send the hidden character back, so such a
        level never matches."""
        self.assertEqual(as_level("gold"), "gold")
        for char in HIDDEN + PRINTED_BLANK:
            with self.subTest(char=char):
                self.assertIsNone(as_level(f"go{char}ld"))

    def test_a_number_too_long_to_write_as_text_is_no_level(self):
        """Python refuses to write an int of more than 4300 digits as text. A
        setting with one is not a level; it does not raise. A token cannot
        hold one, because the JSON parser refuses it."""
        self.addCleanup(sys.set_int_max_str_digits, sys.get_int_max_str_digits())
        sys.set_int_max_str_digits(4300)
        self.assertEqual(as_level(10**10), "10000000000")
        self.assertIsNone(as_level(10**5000))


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


class TestParseLevels(SimpleTestCase):
    """Tests for function parse_levels"""

    def test_a_list_keeps_its_order_and_ints_become_text(self):
        """Providers send levels back as text, so ``2`` must compare as "2"."""
        self.assertEqual(parse_levels(["gold", 2]), ("gold", "2"))

    def test_a_set_is_sorted(self):
        """Every process then sends ``acr_values`` in the same order."""
        self.assertEqual(parse_levels({"silver", "gold"}), ("gold", "silver"))

    def test_values_that_are_not_levels_raise(self):
        """Each problem raises, so the system check can name it."""
        for value in ("gold", 2, None, [], ["gold", ""], ["a b"], [True], [1.5]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse_levels(value)


class TestSecondsSetting(SimpleTestCase):
    """Tests for function seconds_setting"""

    def test_an_unset_value_gives_the_default(self):
        """Missing, None and ``""`` all mean the default."""
        for config in ({}, {"T": None}, {"T": ""}):
            with self.subTest(config=config):
                self.assertEqual(seconds_setting(config, "T", 300), 300)

    def test_ints_and_digit_text_are_read_as_seconds(self):
        """Settings that come from the environment are text."""
        self.assertEqual(seconds_setting({"T": 60}, "T", 300), 60)
        self.assertEqual(seconds_setting({"T": "60"}, "T", 300), 60)

    def test_a_bad_value_gives_none_not_the_default(self):
        """None lets the system check report a value that is set but wrong."""
        for value in (0, -1, "1.5", True, 86401, " 60"):
            with self.subTest(value=value):
                self.assertIsNone(seconds_setting({"T": value}, "T", 300))

    def test_the_minimum_can_allow_zero(self):
        """``MAX_AGE`` is 0 by default."""
        self.assertEqual(seconds_setting({"T": 0}, "T", 300, minimum=0), 0)


class TestPromptProblem(SimpleTestCase):
    """Tests for function prompt_problem"""

    def test_a_false_or_zero_prompt_is_not_text(self):
        """Only ``None`` and ``""`` mean no prompt. ``False`` and ``0`` are
        not text, so the check reports them and does not skip them."""
        self.assertIsNone(prompt_problem({"PROMPT": "login"}))
        for prompt in (False, 0):
            with self.subTest(prompt=prompt):
                self.assertIn("must be text", prompt_problem({"PROMPT": prompt}))

    def test_none_in_any_case_is_refused(self):
        """A provider can read ``NONE`` as ``none`` and show no prompt, so
        the user would not prove a factor."""
        for prompt in ("none", "NONE", "None", "login None"):
            with self.subTest(prompt=prompt):
                problem = prompt_problem({"PROMPT": prompt})

                self.assertIn("must not include none", problem)
