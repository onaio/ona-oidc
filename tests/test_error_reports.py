"""Tests for module oidc.error_reports"""

import html
import re
import sys
import uuid
from collections import namedtuple
from collections.abc import Mapping
from urllib.parse import parse_qs, parse_qsl, urlsplit

from django.core.cache import cache
from django.http.request import HttpHeaders
from django.test import RequestFactory, SimpleTestCase, override_settings
from django.utils.datastructures import MultiValueDict
from django.utils.functional import SimpleLazyObject
from django.views.debug import (
    ExceptionReporter,
    SafeExceptionReporterFilter,
    get_default_exception_reporter_filter,
)

from rest_framework.request import Request

from oidc.error_report_redaction import meta_header_name
from oidc.error_reports import (
    CallbackExceptionReporter,
    CallbackExceptionReporterFilter,
)
from oidc.stepup import build_step_up_url
from tests.error_reports import rendered_report
from tests.readme_views import StepUpCallback
from tests.stepup_fixtures import SERVERS


class _UnreadableMapping(Mapping):
    """A mapping whose entries raise when read. Its repr shows ``secret``."""

    def __init__(self, secret):
        self.secret = secret

    def __getitem__(self, key):
        raise ConnectionError("the store is down")

    def __iter__(self):
        raise ConnectionError("the store is down")

    def __len__(self):
        return 1

    def __repr__(self):
        return f"<_UnreadableMapping {self.secret}>"


class DocumentedCallback(StepUpCallback):
    """The callback view that the README shows, with a context check that
    raises before the code exchange."""

    def verify_step_up_context(self, request, context):
        raise RuntimeError("the application hook failed")


def _rendered_view_report(request) -> str:
    """The reports for an error that escapes :class:`DocumentedCallback`."""
    try:
        DocumentedCallback.as_view()(request)
    except RuntimeError:
        reporter = CallbackExceptionReporter(request, *sys.exc_info())
        return reporter.get_traceback_text() + reporter.get_traceback_html()
    raise AssertionError("the view should raise")


# The filters only redact when DEBUG is off, as in production.
@override_settings(DEBUG=False)
class TestCallbackErrorReports(SimpleTestCase):
    """The code and state must not reach an error report."""

    def setUp(self):
        cache.clear()
        # Made at run time, so the report's source context cannot hold them.
        self.code = f"code-{uuid.uuid4().hex}"
        self.state = f"state-{uuid.uuid4().hex}"
        self.uri = f"/stepup/callback?code={self.code}&state={self.state}&lang=sw"

    def _get_callback(self, filter_class):
        request = RequestFactory().get(self.uri, REQUEST_URI=self.uri, RAW_URI=self.uri)
        request.exception_reporter_filter = filter_class()
        return request

    def test_django_default_report_shows_the_query(self):
        """The leak the reporter and filter exist for."""
        request = self._get_callback(SafeExceptionReporterFilter)

        report = rendered_report(request, ExceptionReporter)

        self.assertIn(self.code, report)
        self.assertIn(self.state, report)

    def test_a_get_callback_report_hides_the_code_and_state(self):
        """The URL, the GET parameters, the query in META and the request in
        each frame are all redacted. Other parameters stay."""
        request = self._get_callback(CallbackExceptionReporterFilter)

        report = rendered_report(request, CallbackExceptionReporter)

        self.assertNotIn(self.code, report)
        self.assertNotIn(self.state, report)
        self.assertIn("lang=sw", report)
        self.assertIn(SafeExceptionReporterFilter.cleansed_substitute, report)

    def test_a_drf_request_in_a_frame_is_redacted(self):
        """The callback viewsets pass a DRF ``Request``, whose repr shows the
        full query."""
        request = self._get_callback(CallbackExceptionReporterFilter)
        self.assertIn(self.code, repr(Request(request)))

        report = rendered_report(
            request, CallbackExceptionReporter, hook_argument=Request(request)
        )

        self.assertNotIn(self.code, report)
        self.assertNotIn(self.state, report)

    def test_an_evaluated_lazy_request_in_a_frame_is_redacted(self):
        """A lazy object takes the class of what it wraps, so the request
        check finds the request in it."""
        request = self._get_callback(CallbackExceptionReporterFilter)
        lazy = SimpleLazyObject(lambda: request)
        self.assertEqual(lazy.method, "GET")
        self.assertIn(self.code, repr(lazy))

        report = rendered_report(request, CallbackExceptionReporter, lazy)

        self.assertNotIn(self.code, report)
        self.assertNotIn(self.state, report)
        self.assertIn("<SimpleLazyObject: GET", html.unescape(report))

    def test_a_request_inside_a_frame_container_is_redacted(self):
        """DRF's exception handler keeps the request in a context dict."""
        request = self._get_callback(CallbackExceptionReporterFilter)
        context = {"view": None, "request": Request(request)}
        self.assertIn(self.code, repr(context))

        report = rendered_report(
            request, CallbackExceptionReporter, hook_argument=context
        )

        self.assertNotIn(self.code, report)
        self.assertNotIn(self.state, report)

    def test_request_meta_in_a_frame_is_redacted(self):
        """A local can hold ``request.META``, whose ``QUERY_STRING`` and raw
        URIs carry the full query."""
        request = self._get_callback(CallbackExceptionReporterFilter)
        meta = request.META
        self.assertIn(self.code, meta["QUERY_STRING"])
        self.assertIn(self.code, meta["REQUEST_URI"])

        report = rendered_report(request, CallbackExceptionReporter, meta)

        self.assertNotIn(self.code, report)
        self.assertNotIn(self.state, report)
        self.assertIn("lang=sw", report)

    def test_a_dict_of_callback_parameters_in_a_frame_is_redacted(self):
        """Such as ``request.GET.dict()`` or a ``parse_qs`` result. Other
        parameters stay."""
        request = self._get_callback(CallbackExceptionReporterFilter)
        for parameters in (
            {"code": self.code, "state": self.state, "lang": "swahili"},
            parse_qs(urlsplit(self.uri).query) | {"lang": ["swahili"]},
        ):
            with self.subTest(parameters=type(parameters["code"]).__name__):
                self.assertIn(self.code, repr(parameters))

                report = rendered_report(request, CallbackExceptionReporter, parameters)

                self.assertNotIn(self.code, report)
                self.assertNotIn(self.state, report)
                self.assertIn("swahili", report)

    def test_a_list_of_parameter_pairs_in_a_frame_is_redacted(self):
        """Such as a ``parse_qsl`` result or ``list(request.GET.items())``.
        Other parameters stay."""
        lang = f"lang-{uuid.uuid4().hex}"
        query = f"code={self.code}&state={self.state}&lang={lang}"
        request = self._get_callback(CallbackExceptionReporterFilter)
        for source, pairs in (
            ("parse_qsl", parse_qsl(query)),
            ("GET.items", list(RequestFactory().get(f"/cb?{query}").GET.items())),
            # A JSON round trip turns each pair into a list.
            ("list pairs", [list(pair) for pair in parse_qsl(query)]),
            ("tuple of pairs", tuple(parse_qsl(query))),
        ):
            with self.subTest(source=source):
                self.assertIn(self.code, [value for _, value in pairs])

                report = rendered_report(request, CallbackExceptionReporter, pairs)

                self.assertNotIn(self.code, report)
                self.assertNotIn(self.state, report)
                self.assertIn(lang, report)
                # Only a list or tuple subclass shows its type name.
                self.assertNotIn("&lt;list:", report)
                self.assertNotIn("&lt;tuple:", report)
                if source == "list pairs":
                    self.assertIn(f"[&#x27;lang&#x27;, &#x27;{lang}&#x27;]", report)

    def test_a_hidden_name_in_a_meta_dict_in_a_frame_is_redacted(self):
        """Django hides a META value whose name contains TOKEN, such as the
        grant header that the README names, but only in its META table. A
        local that holds META gets the same rule. Other headers stay."""
        grant = f"grant-{uuid.uuid4().hex}"
        trace = f"trace-{uuid.uuid4().hex}"
        meta = (
            RequestFactory()
            .get("/gated", HTTP_X_STEP_UP_TOKEN=grant, HTTP_X_TRACE_ID=trace)
            .META
        )
        self.assertEqual(meta["HTTP_X_STEP_UP_TOKEN"], grant)
        request = self._get_callback(CallbackExceptionReporterFilter)

        report = rendered_report(request, CallbackExceptionReporter, meta)

        self.assertNotIn(grant, report)
        self.assertIn(trace, report)

    def test_a_hidden_meta_name_in_pairs_in_a_frame_is_redacted(self):
        """Such as ``list(request.META.items())``. A pair holds what a dict
        entry holds, so it gets the same rule. Other headers stay."""
        grant = f"grant-{uuid.uuid4().hex}"
        trace = f"trace-{uuid.uuid4().hex}"
        pairs = [("HTTP_X_STEP_UP_TOKEN", grant), ("HTTP_X_TRACE_ID", trace)]
        request = self._get_callback(CallbackExceptionReporterFilter)

        report = rendered_report(request, CallbackExceptionReporter, pairs)

        self.assertNotIn(grant, report)
        self.assertIn(trace, report)

    def test_a_hidden_header_name_in_a_frame_is_redacted(self):
        """``request.headers`` names a header as ``X-Step-Up-Token``, not as
        ``HTTP_X_STEP_UP_TOKEN``. The README tells readers to read the grant
        from it. The rule is the one for the META name, so ``Cookie`` is
        hidden as ``HTTP_COOKIE`` is. ``request.headers`` is not a dict, and
        its repr shows every value. Other headers stay."""
        grant = f"grant-{uuid.uuid4().hex}"
        session = f"session-{uuid.uuid4().hex}"
        bearer = f"bearer-{uuid.uuid4().hex}"
        proxy = f"proxy-{uuid.uuid4().hex}"
        trace = f"trace-{uuid.uuid4().hex}"
        agent = f"agent-{uuid.uuid4().hex}"
        headers = (
            RequestFactory()
            .get(
                "/gated",
                HTTP_X_STEP_UP_TOKEN=grant,
                HTTP_COOKIE=f"sessionid={session}",
                HTTP_AUTHORIZATION=f"Bearer {bearer}",
                HTTP_PROXY_AUTHORIZATION=f"Basic {proxy}",
                HTTP_X_TRACE_ID=trace,
                HTTP_USER_AGENT=agent,
            )
            .headers
        )
        self.assertIsInstance(headers, HttpHeaders)
        self.assertNotIsInstance(headers, dict)
        self.assertEqual(headers["X-Step-Up-Token"], grant)
        self.assertIn(session, headers["Cookie"])
        self.assertIn(bearer, headers["Authorization"])
        self.assertIn(proxy, headers["Proxy-Authorization"])
        request = self._get_callback(CallbackExceptionReporterFilter)
        for shape, local in (
            ("request.headers", headers),
            ("dict", dict(headers)),
            (
                "literal",
                {"X-Step-Up-Token": grant, "X-Trace-Id": trace, "User-Agent": agent},
            ),
            ("pairs", list(headers.items())),
        ):
            with self.subTest(shape=shape):
                report = rendered_report(request, CallbackExceptionReporter, local)

                self.assertNotIn(grant, report)
                self.assertNotIn(session, report)
                self.assertNotIn(bearer, report)
                self.assertNotIn(proxy, report)
                self.assertIn(trace, report)
                self.assertIn(agent, report)

    def test_the_authorization_headers_are_hidden_with_any_hidden_settings(self):
        """A project can set ``hidden_settings`` to a rule with no ``AUTH``.
        The Authorization headers then stay hidden in the META table, in ``request.META`` and in
        ``request.headers``. Other headers stay."""

        class _NoAuthRuleFilter(CallbackExceptionReporterFilter):
            hidden_settings = re.compile(
                "API|TOKEN|KEY|SECRET|PASS|SIGNATURE|HTTP_COOKIE", flags=re.I
            )

        bearer = f"bearer-{uuid.uuid4().hex}"
        proxy = f"proxy-{uuid.uuid4().hex}"
        trace = f"trace-{uuid.uuid4().hex}"
        request = RequestFactory().get(
            "/gated",
            HTTP_AUTHORIZATION=f"Bearer {bearer}",
            HTTP_PROXY_AUTHORIZATION=f"Basic {proxy}",
            HTTP_X_TRACE_ID=trace,
        )
        request.exception_reporter_filter = _NoAuthRuleFilter()
        self.assertFalse(_NoAuthRuleFilter.hidden_settings.search("AUTHORIZATION"))
        for shape, local in (
            ("the META table", None),
            ("request.META", request.META),
            ("request.headers", request.headers),
        ):
            with self.subTest(shape=shape):
                report = rendered_report(request, CallbackExceptionReporter, local)

                self.assertNotIn(bearer, report)
                self.assertNotIn(proxy, report)
                self.assertIn(trace, report)

    def test_a_lower_case_header_name_in_a_dict_is_hidden(self):
        """A dict can hold header names in lower case, as HTTP/2 sends them.
        A header name that the library hides is hidden in any case. Other
        keys stay, such as ``page`` or ``scope``."""
        hidden = {
            name: f"{name}-{uuid.uuid4().hex}"
            for name in (
                "authorization",
                "proxy-authorization",
                "cookie",
                "sso",
                "x-step-up-token",
                "x-step-up-grant",
                "http_x_step_up_grant",
            )
        }
        shown = {
            name: f"{name}-{uuid.uuid4().hex}"
            for name in ("page", "scope", "lang", "x-trace-id", "auth_server")
        }
        self.assertTrue(all(meta_header_name(name) for name in hidden))
        request = self._get_callback(CallbackExceptionReporterFilter)
        for shape, local in (
            ("dict", hidden | shown),
            ("pairs", list((hidden | shown).items())),
        ):
            with self.subTest(shape=shape):
                report = rendered_report(request, CallbackExceptionReporter, local)

                for value in hidden.values():
                    self.assertNotIn(value, report)
                for value in shown.values():
                    self.assertIn(value, report)

    def test_a_mapping_that_cannot_be_read_does_not_stop_the_report(self):
        """A mapping other than a dict is read entry by entry. When that
        raises, the report still renders, names the mapping's type, and does
        not show its repr."""
        secret = f"secret-{uuid.uuid4().hex}"
        mapping = _UnreadableMapping(secret)
        self.assertIn(secret, repr(mapping))
        request = self._get_callback(CallbackExceptionReporterFilter)

        report = rendered_report(request, CallbackExceptionReporter, mapping)

        self.assertIn("the application hook failed", report)
        self.assertIn("_UnreadableMapping: not readable", html.unescape(report))
        self.assertNotIn(secret, report)

    def test_a_lower_case_key_that_matches_django_rule_shows_its_value(self):
        """A lower-case key gets only the rule for the library's own hidden
        header names. Django's rule matches ``keycloak``, ``author`` and
        ``token``, but a frame dict keyed by an auth server name must show
        its values."""
        values = {
            name: f"{name}-{uuid.uuid4().hex}"
            for name in ("keycloak", "author", "token", "key")
        }
        hidden_names = SafeExceptionReporterFilter.hidden_settings
        self.assertTrue(
            all(hidden_names.search(meta_header_name(name)) for name in values)
        )
        request = self._get_callback(CallbackExceptionReporterFilter)
        for shape, local in (
            ("dict", values),
            ("pairs", list(values.items())),
        ):
            with self.subTest(shape=shape):
                report = rendered_report(request, CallbackExceptionReporter, local)

                for value in values.values():
                    self.assertIn(value, report)

    def test_a_hidden_name_outside_the_request_headers_shows_its_value(self):
        """Only a META header name, such as ``HTTP_X_STEP_UP_TOKEN``, or a
        ``request.headers`` name, such as ``X-Step-Up-Token``, gets Django's
        rule. These keys match it, so a rule for every key hides their values
        on every page."""
        hidden_names = SafeExceptionReporterFilter.hidden_settings
        values = {
            name: f"{name}-{uuid.uuid4().hex}"
            for name in ("auth_server", "author", "cache_key")
        }
        self.assertTrue(all(hidden_names.search(name) for name in values))
        request = self._get_callback(CallbackExceptionReporterFilter)
        for shape, local in (
            ("dict", values),
            ("pairs", list(values.items())),
        ):
            with self.subTest(shape=shape):
                report = rendered_report(request, CallbackExceptionReporter, local)

                for value in values.values():
                    self.assertIn(value, report)

    def test_a_lazy_object_that_raises_does_not_stop_the_report(self):
        """Such as ``request.user`` when the session store is down. A type
        check on it runs its setup again, which raises in the reporter, and
        the report is then not made."""
        request = self._get_callback(CallbackExceptionReporterFilter)
        # Made at run time, so only the evaluated setup can show it. With no
        # space, the report does not wrap it.
        outage = f"session-store-{uuid.uuid4().hex}-is-down"

        def unavailable_session_store():
            raise ConnectionError(outage)

        user = SimpleLazyObject(unavailable_session_store)

        report = rendered_report(request, CallbackExceptionReporter, user)

        self.assertIn("while evaluating", report)
        self.assertIn(f"ConnectionError({outage!r})", html.unescape(report))
        self.assertNotIn(self.code, report)
        self.assertNotIn(self.state, report)

    def test_a_form_post_callback_report_hides_the_code_and_state(self):
        """A provider that returns with form_post puts both in the POST
        parameters. Other fields stay."""
        lang = f"lang-{uuid.uuid4().hex}"
        request = RequestFactory().post(
            "/stepup/callback", {"code": self.code, "state": self.state, "lang": lang}
        )
        request.exception_reporter_filter = SafeExceptionReporterFilter()
        self.assertIn(self.code, rendered_report(request, ExceptionReporter))
        request.exception_reporter_filter = CallbackExceptionReporterFilter()

        report = rendered_report(request, CallbackExceptionReporter)

        self.assertNotIn(self.code, report)
        self.assertNotIn(self.state, report)
        self.assertIn(lang, report)

    @override_settings(
        DEFAULT_EXCEPTION_REPORTER_FILTER=(
            "oidc.error_reports.CallbackExceptionReporterFilter"
        )
    )
    def test_a_report_with_no_request_hides_the_code_in_the_error_text(self):
        """Django makes a report with no request for a logged error that
        has none. The report still renders."""
        # Django caches the default filter, and a settings override does not
        # clear the cache.
        get_default_exception_reporter_filter.cache_clear()
        self.addCleanup(get_default_exception_reporter_filter.cache_clear)
        try:
            raise RuntimeError(f"/stepup/callback?code={self.code}&lang=sw")
        except RuntimeError:
            reporter = CallbackExceptionReporter(None, *sys.exc_info())

        report = reporter.get_traceback_text()

        self.assertIsInstance(reporter.filter, CallbackExceptionReporterFilter)
        self.assertIn("RuntimeError", report)
        self.assertIn("lang=sw", report)
        self.assertNotIn(self.code, report)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS=SERVERS, STEP_UP_POPUP_ORIGIN="https://app.example"
    )
    def test_the_documented_callback_view_hides_the_code_and_state(self):
        """The view keeps both in locals, and the context check raises
        before the code exchange."""
        _, state = build_step_up_url("kc")
        uri = f"/stepup/callback?code={self.code}&state={state}"
        request = RequestFactory().get(uri)
        request.exception_reporter_filter = CallbackExceptionReporterFilter()

        report = _rendered_view_report(request)

        self.assertIn(", in get", report)
        self.assertIn("verify_step_up_context", report)
        self.assertNotIn(self.code, report)
        self.assertNotIn(state, report)

    @override_settings(
        OPENID_CONNECT_AUTH_SERVERS=SERVERS, STEP_UP_POPUP_ORIGIN="https://app.example"
    )
    def test_a_url_in_a_pair_or_in_a_key_is_redacted(self):
        """Such as the ``(url, state)`` that ``build_step_up_url`` gives, or
        a dict with the URL as a key. The URL shows without its state and
        nonce, and the value next to it is hidden, because it is often the
        same state. The rest of the URL stays."""
        url, state = build_step_up_url("kc")
        query = parse_qs(urlsplit(url).query)
        self.assertEqual(query["state"], [state])
        nonce = query["nonce"][0]
        request = self._get_callback(CallbackExceptionReporterFilter)
        substitute = SafeExceptionReporterFilter.cleansed_substitute
        for shape, local in (
            ("pair", (url, state)),
            ("dict key", {url: "started"}),
            ("QueryDict key", MultiValueDict({url: ["started"]})),
        ):
            with self.subTest(shape=shape):
                report = html.unescape(
                    rendered_report(request, CallbackExceptionReporter, local)
                )

                self.assertNotIn(nonce, report)
                self.assertNotIn(state, report)
                self.assertIn(f"state={substitute}", report)
                self.assertIn(urlsplit(url).path, report)

    def _get_with_cookies(self, filter_class, **extra):
        """A callback request with the session cookie, the library's ``SSO``
        cookie and its ``SSO`` header. Returns the request and the values."""
        values = {
            name: f"{name}-{uuid.uuid4().hex}" for name in ("session", "sso", "header")
        }
        request = RequestFactory().get(
            self.uri,
            HTTP_COOKIE=f"sessionid={values['session']}; SSO={values['sso']}",
            HTTP_SSO=values["header"],
            **extra,
        )
        request.exception_reporter_filter = filter_class()
        return request, values

    def test_a_report_hides_every_cookie_value_and_the_sso_header(self):
        """Django's rule hides only the session cookie and names such as
        ``csrftoken``. The ``SSO`` cookie and header carry a bearer JWT. The
        cookie names stay in the text and the HTML report."""
        request, values = self._get_with_cookies(SafeExceptionReporterFilter)
        default = rendered_report(request, ExceptionReporter)
        self.assertIn(values["sso"], default)
        self.assertIn(values["header"], default)
        request.exception_reporter_filter = CallbackExceptionReporterFilter()

        report = html.unescape(rendered_report(request, CallbackExceptionReporter))

        for value in values.values():
            self.assertNotIn(value, report)
        substitute = SafeExceptionReporterFilter.cleansed_substitute
        for name in ("sessionid", "SSO"):
            self.assertIn(f"\n{name} = {substitute!r}", report)
            self.assertIn(f"<td>{name}</td>", report)

    def test_the_cookies_and_the_sso_header_in_a_frame_are_hidden(self):
        """A local can hold ``request.COOKIES``, ``request.headers`` or
        ``request.META``. The cookie names and other headers stay."""
        trace = f"trace-{uuid.uuid4().hex}"
        request, values = self._get_with_cookies(
            CallbackExceptionReporterFilter, HTTP_X_TRACE_ID=trace
        )
        self.assertEqual(request.COOKIES["SSO"], values["sso"])
        self.assertEqual(request.headers["Sso"], values["header"])
        substitute = SafeExceptionReporterFilter.cleansed_substitute
        for shape, local, shown in (
            ("request.COOKIES", request.COOKIES, f"'sessionid': {substitute!r}"),
            ("request.headers", request.headers, trace),
            ("request.META", request.META, trace),
        ):
            with self.subTest(shape=shape):
                report = html.unescape(
                    rendered_report(request, CallbackExceptionReporter, local)
                )

                for value in values.values():
                    self.assertNotIn(value, report)
                self.assertIn(shown, report)

    def test_a_custom_cookie_in_a_frame_that_holds_request_cookies_is_hidden(
        self,
    ):
        """A local that is ``request.COOKIES`` hides every value, also for a
        cookie name that no rule knows, such as ``app_session``. The name
        stays."""
        secret = f"app-{uuid.uuid4().hex}"
        request = RequestFactory().get(self.uri, HTTP_COOKIE=f"app_session={secret}")
        request.exception_reporter_filter = CallbackExceptionReporterFilter()
        self.assertEqual(request.COOKIES["app_session"], secret)
        substitute = SafeExceptionReporterFilter.cleansed_substitute

        report = html.unescape(
            rendered_report(request, CallbackExceptionReporter, request.COOKIES)
        )

        self.assertNotIn(secret, report)
        self.assertIn(f"'app_session': {substitute!r}", report)

    def test_proxy_copies_of_the_request_uri_are_redacted(self):
        """Proxies and servers copy the request line into other headers and
        variables, and the browser sends the page URL as ``Referer``. Each is
        redacted in the META table and in a local that holds the headers or
        META. Other values stay."""
        trace = f"trace-{uuid.uuid4().hex}"
        request = RequestFactory().get(
            self.uri,
            HTTP_X_ORIGINAL_URI=self.uri,
            HTTP_REFERER=f"https://app.example{self.uri}",
            REDIRECT_QUERY_STRING=urlsplit(self.uri).query,
            HTTP_X_TRACE_ID=trace,
        )
        self.assertIn(self.code, request.headers["Referer"])
        request.exception_reporter_filter = CallbackExceptionReporterFilter()
        for shape, local in (
            ("the request", None),
            ("request.headers", request.headers),
            ("request.META", request.META),
        ):
            with self.subTest(shape=shape):
                report = rendered_report(request, CallbackExceptionReporter, local)

                self.assertNotIn(self.code, report)
                self.assertNotIn(self.state, report)
                self.assertIn(trace, report)
                self.assertIn("app.example/stepup/callback?code=", report)

    def test_a_container_below_the_depth_limit_is_not_shown(self):
        """The filter reads three levels of containers. A deeper container
        shows only its type, so a secret below the limit does not show. The
        levels above it stay."""
        lang = f"lang-{uuid.uuid4().hex}"
        nested = {"a": {"lang": lang, "b": {"c": {"code": self.code}}}}
        request = self._get_callback(CallbackExceptionReporterFilter)

        report = html.unescape(
            rendered_report(request, CallbackExceptionReporter, nested)
        )

        self.assertNotIn(self.code, report)
        self.assertIn("'c': '<dict: not shown>'", report)
        self.assertIn(lang, report)

    def test_other_shapes_that_hold_the_query_are_redacted(self):
        """A set, a dict view, a ``urlsplit`` result, and a URL or a query in
        text. Other parameters stay."""
        lang = f"lang-{uuid.uuid4().hex}"
        query = f"code={self.code}&state={self.state}&lang={lang}"
        request = RequestFactory().get(f"/stepup/callback?{query}")
        request.exception_reporter_filter = CallbackExceptionReporterFilter()
        for shape, local in (
            ("set", {("code", self.code), ("state", self.state), ("lang", lang)}),
            ("frozenset", frozenset(parse_qsl(query))),
            ("dict view", request.META.items()),
            ("urlsplit", urlsplit(f"https://app.example/cb?{query}")),
            # Hidden by its field name: no text in it holds "code=".
            ("namedtuple", namedtuple("Token", "code lang")(self.code, lang)),
            ("URL text", f"https://app.example/cb?{query}"),
            ("query text", query),
        ):
            with self.subTest(shape=shape):
                self.assertIn(self.code, repr(local))

                report = rendered_report(request, CallbackExceptionReporter, local)

                self.assertNotIn(self.code, report)
                self.assertNotIn(self.state, report)
                self.assertIn(lang, report)

    def test_a_header_name_with_a_digit_in_a_part_is_a_header_name(self):
        """``request.headers`` gives ``HTTP_X_2FA_TOKEN`` as ``X-2Fa-Token``,
        with a capital letter after the digit. Other headers stay."""
        token = f"token-{uuid.uuid4().hex}"
        trace = f"trace-{uuid.uuid4().hex}"
        headers = (
            RequestFactory()
            .get("/gated", HTTP_X_2FA_TOKEN=token, HTTP_X_TRACE_ID=trace)
            .headers
        )
        self.assertEqual(headers["X-2Fa-Token"], token)
        self.assertIn("X-2Fa-Token", dict(headers))
        request = self._get_callback(CallbackExceptionReporterFilter)
        for shape, local in (("request.headers", headers), ("dict", dict(headers))):
            with self.subTest(shape=shape):
                report = rendered_report(request, CallbackExceptionReporter, local)

                self.assertNotIn(token, report)
                self.assertIn(trace, report)

    def test_oauth_secrets_and_settings_names_in_a_frame_are_hidden(self):
        """Such as a token response, a PKCE stash or a server's settings. An
        upper-case key gets Django's rule for settings. Other keys stay."""
        hidden = {
            name: f"{name}-{uuid.uuid4().hex}"
            for name in (
                "refresh_token",
                "code_verifier",
                "nonce",
                "grant",
                "client_secret",
                "session_state",
                "sid",
                "CLIENT_SECRET",
                "JWT_SECRET_KEY",
            )
        }
        shown = {
            name: f"{name}-{uuid.uuid4().hex}"
            for name in ("scope", "auth_server", "CLIENT_ID")
        }
        request = self._get_callback(CallbackExceptionReporterFilter)
        for shape, local in (
            ("dict", hidden | shown),
            ("pairs", list((hidden | shown).items())),
            ("server settings", {"kc": hidden | shown}),
        ):
            with self.subTest(shape=shape):
                report = rendered_report(request, CallbackExceptionReporter, local)

                for value in hidden.values():
                    self.assertNotIn(value, report)
                for value in shown.values():
                    self.assertIn(value, report)


def _exchange_that_fails(url):
    """Raises an error whose text holds ``url``, with a cause and a note
    that hold it too. A local holds the cause."""
    try:
        raise ConnectionError(f"cannot reach {url}")
    except ConnectionError as cause:
        failure = cause
        error = RuntimeError(f"the step-up failed at {url}")
        error.add_note(f"the provider sent {url}")
        raise error from failure


@override_settings(DEBUG=False)
class TestExceptionTextInErrorReports(SimpleTestCase):
    """An error message can quote the callback URL. The report shows the
    message of the error, of each cause and of each local that holds an
    error."""

    def test_the_text_of_an_error_and_its_cause_is_redacted(self):
        """The text of the error, of its notes and of each cause hides the
        code and the state, for an explicit and an implicit cause. A local
        that holds the error shows its type and its redacted text."""
        code = f"code-{uuid.uuid4().hex}"
        state = f"state-{uuid.uuid4().hex}"
        url = f"https://app.example/stepup/callback?code={code}&state={state}"
        request = RequestFactory().get("/gated")
        request.exception_reporter_filter = CallbackExceptionReporterFilter()
        for shape, implicit in (("explicit cause", False), ("implicit cause", True)):
            with self.subTest(shape=shape):
                try:
                    try:
                        _exchange_that_fails(url)
                    except RuntimeError:
                        if not implicit:
                            raise
                        raise ValueError(f"the callback failed at {url}")
                except (RuntimeError, ValueError) as raised:
                    self.assertIn(code, str(raised))
                    reporter = CallbackExceptionReporter(request, *sys.exc_info())
                    report = html.unescape(
                        reporter.get_traceback_text() + reporter.get_traceback_html()
                    )

                self.assertNotIn(code, report)
                self.assertNotIn(state, report)
                self.assertIn("the step-up failed at https://app.example", report)
                self.assertIn("cannot reach https://app.example", report)
                self.assertIn("ConnectionError('cannot reach https://app", report)
                if not implicit:
                    # Django shows only the notes of the error that escapes.
                    self.assertIn("the provider sent https://app.example", report)

    def test_a_quoted_query_with_the_code_first_is_redacted(self):
        """An error can quote a raw callback query. The quote mark before the
        first name does not stop the redaction of the code."""
        code = f"code-{uuid.uuid4().hex}"
        state = f"state-{uuid.uuid4().hex}"
        request = RequestFactory().get("/gated")
        request.exception_reporter_filter = CallbackExceptionReporterFilter()
        for quote_mark in ("'", '"'):
            with self.subTest(quote_mark=quote_mark):
                query = f"{quote_mark}code={code}&state={state}{quote_mark}"
                try:
                    raise ValueError(f"bad callback query {query}")
                except ValueError as raised:
                    self.assertIn(code, str(raised))
                    reporter = CallbackExceptionReporter(request, *sys.exc_info())
                    text = reporter.get_traceback_text()
                    page = html.unescape(reporter.get_traceback_html())

                self.assertIn("bad callback query", text)
                self.assertNotIn(code, text)
                self.assertNotIn(state, text)
                self.assertNotIn(code, page)
                self.assertNotIn(state, page)
