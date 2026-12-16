"""Tests for module oidc.error_report_redaction"""

from collections import deque, namedtuple
from urllib.parse import quote

from django.http import HttpResponseRedirect
from django.test import SimpleTestCase, override_settings
from django.utils.datastructures import MultiValueDict

from oidc.error_report_redaction import (
    SUBSTITUTE,
    ExceptionSummary,
    holds_secret,
    is_hidden_cookie,
    is_hidden_meta_name,
    is_named_pair,
    is_other_sequence,
    is_request_header_name,
    meta_header_name,
    redact_cause,
    redact_key,
    redact_parameters,
    redact_query,
    redact_text,
    redact_uri,
    redirect_summary,
)

_Pair = namedtuple("_Pair", "name value")


class _TupleSubclass(tuple):
    """A tuple subclass that is not a namedtuple."""


class _UnprintableError(Exception):
    """An error whose text cannot be made."""

    def __str__(self):
        raise ValueError("no text")


def _encoded(text: str, times: int) -> str:
    """``text`` percent-encoded ``times`` times."""
    for _ in range(times):
        text = quote(text, safe="")
    return text


class TestHoldsSecret(SimpleTestCase):
    """Tests for function holds_secret"""

    def test_a_hidden_name_with_a_value_holds_a_secret(self):
        """A hidden name at the start, or after ``?``, ``&``, ``#`` or
        ``;``, holds a secret."""
        for text in ("code=x", "/cb?code=x", "a=1&state=x", "#nonce=x", ";sid=x"):
            with self.subTest(text=text):
                self.assertTrue(holds_secret(text))

    def test_other_names_hold_no_secret(self):
        """A hidden name inside another name, or with no value, is not a
        secret."""
        for text in ("barcode=x", "code", "lang=sw", "/orders/code", ""):
            with self.subTest(text=text):
                self.assertFalse(holds_secret(text))

    def test_text_encoded_up_to_three_times_holds_a_secret(self):
        """The function decodes the text up to three times."""
        for times in (1, 2, 3):
            with self.subTest(times=times):
                self.assertTrue(holds_secret(_encoded("/cb?code=x", times)))

    def test_text_encoded_four_times_is_not_found(self):
        """The decode limit is three. The README names this limit."""
        self.assertTrue(holds_secret(_encoded("/cb?code=x", 3)))

        self.assertFalse(holds_secret(_encoded("/cb?code=x", 4)))


class TestRedactQuery(SimpleTestCase):
    """Tests for function redact_query"""

    def test_the_value_of_a_hidden_name_is_hidden(self):
        """Other values stay."""
        self.assertEqual(redact_query("code=abc&lang=sw"), f"code={SUBSTITUTE}&lang=sw")

    def test_a_value_that_holds_a_query_with_a_hidden_name_is_hidden(self):
        """Such as a ``next`` URL that holds the callback query."""
        self.assertEqual(
            redact_query("next=%2Fcb%3Fcode%3Dabc&lang=sw"),
            f"next={SUBSTITUTE}&lang=sw",
        )

    def test_a_name_that_holds_a_secret_hides_the_whole_query(self):
        """The name itself can hold the credential."""
        self.assertEqual(redact_query("%2Fcb%3Fcode%3Dabc=1&lang=sw"), SUBSTITUTE)

    def test_a_query_with_no_secret_is_returned_unchanged(self):
        """The function does not encode the query again."""
        query = "lang=sw&q=a%20b&empty="

        self.assertIs(redact_query(query), query)


class TestRedactParameters(SimpleTestCase):
    """Tests for function redact_parameters"""

    def test_the_id_token_in_a_copied_session_is_hidden(self):
        """The callback keeps the raw ID token as ``oidc_id_token`` in the
        session for logout."""
        redacted = redact_parameters(
            MultiValueDict({"oidc_id_token": ["secret"], "lang": ["sw"]})
        )

        self.assertEqual(redacted.getlist("oidc_id_token"), [SUBSTITUTE])
        self.assertEqual(redacted.getlist("lang"), ["sw"])
        self.assertTrue(holds_secret("oidc_id_token=secret"))

    def test_the_login_continuation_key_in_a_copied_form_is_hidden(self):
        """The username form posts ``login_continuation``, the single-use key
        of a verified login."""
        redacted = redact_parameters(
            MultiValueDict({"login_continuation": ["secret"], "username": ["ann"]})
        )

        self.assertEqual(redacted.getlist("login_continuation"), [SUBSTITUTE])
        self.assertEqual(redacted.getlist("username"), ["ann"])
        self.assertEqual(
            redact_query("login_continuation=secret&lang=sw"),
            f"login_continuation={SUBSTITUTE}&lang=sw",
        )


class TestRedactText(SimpleTestCase):
    """Tests for function redact_text"""

    def test_a_uri_keeps_its_path_and_hides_the_value(self):
        """The path and the other parameters stay."""
        self.assertEqual(
            redact_text("/stepup/callback?code=abc&lang=sw"),
            f"/stepup/callback?code={SUBSTITUTE}&lang=sw",
        )

    def test_a_bare_query_is_redacted(self):
        """Text with no ``?``, such as ``QUERY_STRING``, is a query."""
        self.assertEqual(
            redact_text("state=abc&lang=sw"), f"state={SUBSTITUTE}&lang=sw"
        )

    def test_an_encoded_secret_before_the_question_mark_hides_all(self):
        """The path itself holds the query, so it cannot stay."""
        self.assertEqual(redact_text("%2Fcb%3Fcode%3Dabc?lang=sw"), SUBSTITUTE)

    def test_text_with_no_secret_is_returned_unchanged(self):
        """Such as a path or a user agent."""
        for text in (
            "/orders?state_filter=open",
            "Mozilla/5.0",
            "",
            "zipcode=12345&x_state=open",
        ):
            with self.subTest(text=text):
                self.assertEqual(redact_text(text), text)

    def test_a_quoted_query_hides_its_first_value(self):
        """An error can quote a raw query. The quote mark is not part of the
        first name, so that value is hidden too."""
        for quote_mark in ("'", '"', "%27"):
            with self.subTest(quote_mark=quote_mark):
                redacted = redact_text(f"{quote_mark}code=abc&lang=sw")
                self.assertNotIn("abc", redacted)
                self.assertIn("lang=sw", redacted)

    def test_text_after_a_quoted_url_keeps_its_diagnosis(self):
        """An error can quote the callback URL and then say what failed. Only
        the quoted part is a query, so the text after it stays."""
        for quote_mark in ("'", '"'):
            message = (
                f"callback {quote_mark}https://app.example/cb?code=abc&state=xyz"
                f"{quote_mark} failed: the session store was down"
            )
            with self.subTest(quote_mark=quote_mark):
                redacted = redact_text(message)

                self.assertNotIn("abc", redacted)
                self.assertNotIn("xyz", redacted)
                self.assertTrue(
                    redacted.endswith(
                        f"{quote_mark} failed: the session store was down"
                    ),
                    redacted,
                )

    def test_a_credential_outside_the_quotes_is_hidden(self):
        """When text outside the quotes also assigns a credential, the whole
        text is read as a query."""
        redacted = redact_text("'note' code=abc&lang=sw")

        self.assertNotIn("abc", redacted)
        self.assertIn("lang=sw", redacted)


class TestRedactUri(SimpleTestCase):
    """Tests for function redact_uri"""

    def test_a_credential_in_the_fragment_is_hidden(self):
        """An implicit flow sends the token in the fragment."""
        for uri in (
            "https://app.example/cb#code=secret",
            "https://app.example/cb#id%5Ftoken=secret",
            "https://app.example/cb?lang=en#access_token=secret",
        ):
            with self.subTest(uri=uri):
                self.assertNotIn("secret", redact_uri(uri))

    def test_the_query_and_the_fragment_keep_their_other_values(self):
        """Each part is redacted apart and keeps the values with no
        credential."""
        self.assertEqual(
            redact_uri("/cb?code=one&lang=en#nonce=two&tab=info"),
            f"/cb?code={SUBSTITUTE}&lang=en#nonce={SUBSTITUTE}&tab=info",
        )

    def test_a_uri_with_no_credential_is_returned_unchanged(self):
        """Such as a page anchor."""
        for uri in ("/docs?page=2#section-3", "/docs#top", "/docs"):
            with self.subTest(uri=uri):
                self.assertEqual(redact_uri(uri), uri)


class TestRedactKey(SimpleTestCase):
    """Tests for function redact_key"""

    def test_text_and_bytes_keys_are_redacted_and_keep_their_type(self):
        """A key can be a URL, as text or as bytes."""
        url = "https://idp.example/auth?state=abc"
        for key in (url, url.encode(), bytearray(url.encode())):
            with self.subTest(key=type(key).__name__):
                redacted = redact_key(key)

                self.assertIs(type(redacted), type(key))
                self.assertNotIn("abc", str(redacted))
                self.assertIn("https://idp.example/auth?state=", str(redacted))

    def test_another_key_is_returned_unchanged(self):
        """An int or a tuple key has no text to redact."""
        for key in (7, ("code", "abc"), None):
            with self.subTest(key=key):
                self.assertIs(redact_key(key), key)


class TestMetaHeaderName(SimpleTestCase):
    """Tests for function meta_header_name"""

    def test_a_header_name_in_any_case_gives_its_meta_name(self):
        """``-`` becomes ``_`` and the name gets the ``HTTP_`` prefix."""
        for key in ("X-Step-Up-Token", "x-step-up-token", "X-STEP-UP-TOKEN"):
            with self.subTest(key=key):
                self.assertEqual(meta_header_name(key), "HTTP_X_STEP_UP_TOKEN")

    def test_a_meta_name_in_any_case_gives_itself_in_upper_case(self):
        """A key that starts with ``HTTP_`` is already a META name."""
        for key in ("HTTP_COOKIE", "http_cookie"):
            with self.subTest(key=key):
                self.assertEqual(meta_header_name(key), "HTTP_COOKIE")

    def test_a_key_that_names_no_header_gives_none(self):
        """An underscore, a space or a key that is not text names no
        header."""
        for key in ("auth_server", "a b", "", 7, b"Cookie"):
            with self.subTest(key=key):
                self.assertIsNone(meta_header_name(key))


class TestIsRequestHeaderName(SimpleTestCase):
    """Tests for function is_request_header_name"""

    def test_a_request_headers_name_or_a_meta_name_matches(self):
        """Each part of a ``request.headers`` name starts with a capital
        letter or a digit."""
        for key in ("X-Api-Key", "Cookie", "X-2Fa-Token", "HTTP_X_API_KEY"):
            with self.subTest(key=key):
                self.assertTrue(is_request_header_name(key))

    def test_a_lower_case_key_does_not_match(self):
        """Such as an auth server name, or a header name in lower case."""
        for key in ("keycloak", "x-api-key", "auth_server", 7):
            with self.subTest(key=key):
                self.assertFalse(is_request_header_name(key))


class TestIsHiddenCookie(SimpleTestCase):
    """Tests for function is_hidden_cookie"""

    def test_the_session_csrf_and_sso_cookies_are_hidden(self):
        """The names come from the settings, and ``SSO`` is the library's
        own cookie."""
        for key in ("sessionid", "csrftoken", "SSO"):
            with self.subTest(key=key):
                self.assertTrue(is_hidden_cookie(key))

    def test_the_login_browser_cookies_are_hidden(self):
        """The callback checks these values to find the browser that started
        a login."""
        for key in ("oidc_login_browser_query", "oidc_login_browser_form_post"):
            with self.subTest(key=key):
                self.assertTrue(is_hidden_cookie(key))

    def test_other_cookies_and_keys_that_are_not_text_are_shown(self):
        """Such as a language cookie, or the cookie name as bytes."""
        for key in ("lang", "sso", b"sessionid", None):
            with self.subTest(key=key):
                self.assertFalse(is_hidden_cookie(key))

    @override_settings(SESSION_COOKIE_NAME="ona_session", CSRF_COOKIE_NAME="ona_csrf")
    def test_the_configured_cookie_names_are_hidden(self):
        """A project can rename the session and CSRF cookies."""
        self.assertTrue(is_hidden_cookie("ona_session"))
        self.assertTrue(is_hidden_cookie("ona_csrf"))

        self.assertFalse(is_hidden_cookie("sessionid"))


class TestIsHiddenMetaName(SimpleTestCase):
    """Tests for is_hidden_meta_name"""

    def test_each_credential_header_is_hidden(self):
        """Django's rule does not match these names, and a project that
        changes ``hidden_settings`` must still hide them."""
        for name in (
            "HTTP_SSO",
            "CSRF_COOKIE",
            "HTTP_AUTHORIZATION",
            "HTTP_PROXY_AUTHORIZATION",
            "HTTP_COOKIE",
            "HTTP_X_STEP_UP_TOKEN",
            "HTTP_X_STEP_UP_GRANT",
            "HTTP_X_APP_GRANT_ID",
        ):
            with self.subTest(name=name):
                self.assertTrue(is_hidden_meta_name(name))

    def test_other_names_are_shown(self):
        """Only credential headers are hidden."""
        for name in ("HTTP_ACCEPT", "REMOTE_ADDR", "GRANT", None, b"HTTP_SSO"):
            with self.subTest(name=name):
                self.assertFalse(is_hidden_meta_name(name))


class TestRedirectSummary(SimpleTestCase):
    """Tests for function redirect_summary"""

    def test_a_credential_in_the_query_or_the_fragment_is_hidden(self):
        """An implicit flow sends the token in the fragment, with no query."""
        for url in ("/cb?code=secret&lang=en", "/cb#id_token=secret"):
            with self.subTest(url=url):
                summary = redirect_summary(HttpResponseRedirect(url))

                self.assertNotIn("secret", summary)
                self.assertIn("HttpResponseRedirect: 302", summary)

    def test_a_credential_in_the_fragment_keeps_the_query(self):
        """The query and the fragment are redacted apart, so the report keeps
        each name and each value that holds no credential."""
        summary = redirect_summary(
            HttpResponseRedirect("/callback?lang=en#id_token=secret&lang=sw")
        )

        self.assertIn(f"/callback?lang=en#id_token={SUBSTITUTE}&lang=sw", summary)

    def test_a_credential_in_both_parts_is_hidden(self):
        """Each part hides its own credential."""
        summary = redirect_summary(HttpResponseRedirect("/cb?code=one#nonce=two"))

        self.assertIn(f"/cb?code={SUBSTITUTE}#nonce={SUBSTITUTE}", summary)

    def test_a_url_with_no_credential_is_shown(self):
        """The report keeps the URL for debugging."""
        summary = redirect_summary(HttpResponseRedirect("/cb?lang=en#top"))

        self.assertIn("/cb?lang=en#top", summary)


class TestIsNamedPair(SimpleTestCase):
    """Tests for function is_named_pair"""

    def test_a_tuple_or_a_list_of_a_name_and_a_value_is_a_pair(self):
        """Such as a ``parse_qsl`` item, or the same after a JSON round
        trip."""
        for pair in (("code", "abc"), ["code", "abc"], (b"code", "abc")):
            with self.subTest(pair=pair):
                self.assertTrue(is_named_pair(pair))

    def test_a_subclass_of_two_items_is_not_a_pair(self):
        """A namedtuple has its own field names, and a pair would hide the
        wrong value. Another subclass shows its type in the report."""
        for value in (_Pair("lang", "sw"), _TupleSubclass(("lang", "sw"))):
            with self.subTest(shape=type(value).__name__):
                self.assertFalse(is_named_pair(value))


class TestIsOtherSequence(SimpleTestCase):
    """Tests for function is_other_sequence"""

    def test_a_list_a_tuple_and_a_namedtuple_are_not_other_sequences(self):
        """Their repr does not need a type name."""
        for value in ([1, 2], (1, 2), _Pair("lang", "sw")):
            with self.subTest(shape=type(value).__name__):
                self.assertFalse(is_other_sequence(value))

    def test_a_subclass_or_a_deque_is_another_sequence(self):
        """Its repr shows each item, under its own type name."""
        for value in (deque([1, 2]), _TupleSubclass((1, 2))):
            with self.subTest(shape=type(value).__name__):
                self.assertTrue(is_other_sequence(value))


class TestExceptionSummary(SimpleTestCase):
    """Tests for class ExceptionSummary"""

    def test_the_text_of_an_error_is_redacted(self):
        """The repr keeps the type name."""
        summary = ExceptionSummary(ValueError("/cb?code=secret"))

        self.assertEqual(repr(summary), f"ValueError('/cb?code={SUBSTITUTE}')")

    def test_an_error_with_no_text_gives_its_type_name(self):
        """An error whose ``__str__`` raises must not stop the report."""
        self.assertEqual(
            repr(ExceptionSummary(_UnprintableError())), "_UnprintableError"
        )


class TestRedactCause(SimpleTestCase):
    """Tests for function redact_cause"""

    def test_a_cause_with_a_credential_gives_its_redacted_text(self):
        """A cause with no credential stays as it is."""
        plain = ValueError("lang=sw")

        self.assertEqual(redact_cause(ValueError("code=secret")), f"code={SUBSTITUTE}")
        self.assertIs(redact_cause(plain), plain)
        self.assertIsNone(redact_cause(None))

    def test_a_cause_with_no_text_gives_its_type_name(self):
        """A cause whose ``__str__`` raises must not stop the report."""
        self.assertEqual(redact_cause(_UnprintableError()), "_UnprintableError")
