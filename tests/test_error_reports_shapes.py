"""Tests for module oidc.error_reports: the names and shapes that it hides"""

import html
import logging
import uuid
from collections import UserList, deque
from collections.abc import Mapping
from types import MappingProxyType, SimpleNamespace
from urllib.parse import parse_qsl, quote, urlencode

from django import forms
from django.core import mail
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.forms.utils import ErrorList
from django.http import HttpResponseRedirect, QueryDict
from django.test import RequestFactory, SimpleTestCase, override_settings
from django.utils.datastructures import ImmutableList, MultiValueDict
from django.utils.functional import SimpleLazyObject
from django.utils.log import AdminEmailHandler
from django.views.debug import (
    SafeExceptionReporterFilter,
    get_default_exception_reporter_filter,
)

from rest_framework import serializers

from oidc.error_reports import (
    CallbackExceptionReporter,
    CallbackExceptionReporterFilter,
)
from tests.error_reports import escaped_frames, rendered_report, reported_locals
from tests.readme_views import start_step_up
from tests.stepup_fixtures import KEYCLOAK, SERVERS

SUBSTITUTE = SafeExceptionReporterFilter.cleansed_substitute
HIDDEN_NAMES = (
    "code",
    "state",
    "id_token",
    "access_token",
    "refresh_token",
    "code_verifier",
    "nonce",
    "grant",
    "client_secret",
    "session_state",
    "sid",
    "id_token_hint",
)


class _PairsMapping(Mapping):
    """A mapping that gives ``pairs`` as its items. Its repr shows them."""

    def __init__(self, pairs):
        self.pairs = pairs

    def __getitem__(self, key):
        return dict(self.pairs)[key]

    def __iter__(self):
        return iter([key for key, _ in self.pairs])

    def __len__(self):
        return len(self.pairs)

    def items(self):
        return list(self.pairs)

    def __repr__(self):
        return f"<_PairsMapping {self.pairs!r}>"


class _ListSubclass(list):
    pass


class _TupleSubclass(tuple):
    pass


class _ProfileSerializer(serializers.Serializer):
    email = serializers.EmailField()


def _form_errors(error):
    """The errors of a form field whose check gives ``error``."""

    class _NameForm(forms.Form):
        name = forms.CharField()

        def clean_name(self):
            raise ValidationError(error)

    form = _NameForm({"name": "taken"})
    form.is_valid()
    return form.errors["name"]


def _failing_exchange(values):
    """Keeps the values in variables with these names, as a token exchange
    does."""
    code = values["code"]
    nonce = values["nonce"]
    sid = values["sid"]
    scope = values["scope"]
    auth_server = values["auth_server"]
    del values
    size = len(code + nonce + sid + scope + auth_server)
    raise RuntimeError("the application hook failed", size)


def _values(*names):
    return {name: f"{name}-{uuid.uuid4().hex}" for name in names}


# The filters only redact when DEBUG is off, as in production.
@override_settings(DEBUG=False)
class TestErrorReportRedaction(SimpleTestCase):
    """Each name and shape that can hold a credential is hidden. Values that
    a reader needs stay."""

    def setUp(self):
        # Made at run time, so the report's source context cannot hold them.
        self.code = f"code-{uuid.uuid4().hex}"
        self.lang = f"lang-{uuid.uuid4().hex}"

    def _request(self, uri="/stepup/callback", **extra):
        request = RequestFactory().get(uri, **extra)
        request.exception_reporter_filter = CallbackExceptionReporterFilter()
        return request

    def _report(self, request, local=None):
        return html.unescape(rendered_report(request, CallbackExceptionReporter, local))

    def test_a_lone_surrogate_in_text_does_not_stop_the_report(self):
        """Text in a variable can hold a lone surrogate, which UTF-8 cannot
        encode. The report still renders and hides the code."""
        text = f"https://app.example/cb?code={self.code}&lang={self.lang}\udcff"

        report = self._report(self._request(), text)

        self.assertIn("the application hook failed", report)
        self.assertNotIn(self.code, report)
        self.assertIn(self.lang, report)

    def test_an_error_in_the_filter_hides_the_value(self):
        """A value that the filter cannot read shows only its type. The
        report still renders."""
        local = _PairsMapping([(["code"], self.code)])
        self.assertIn(self.code, repr(local))

        report = self._report(self._request(), local)

        self.assertIn("the application hook failed", report)
        self.assertIn("<_PairsMapping: not shown>", report)
        self.assertNotIn(self.code, report)

    def test_each_hidden_name_is_hidden_in_the_query_and_the_post(self):
        """The request URL, the GET and POST parameters, ``QUERY_STRING``
        and text in a variable. Other parameters, such as ``grant_type``,
        stay."""
        hidden = _values(*HIDDEN_NAMES)
        shown = {"scope": "openid", "grant_type": "authorization_code"}
        query = "&".join(f"{k}={v}" for k, v in (hidden | shown).items())
        uri = f"/stepup/callback?{query}"
        post = RequestFactory().post(f"/cb?{query}", hidden | shown)
        post.exception_reporter_filter = CallbackExceptionReporterFilter()
        for shape, request, local in (
            ("GET", self._request(uri, REQUEST_URI=uri), None),
            ("POST", post, None),
            ("text", self._request(), f"https://app.example{uri}"),
        ):
            with self.subTest(shape=shape):
                report = self._report(request, local)

                for value in hidden.values():
                    self.assertNotIn(value, report)
                self.assertIn("grant_type=authorization_code", report)
                self.assertIn("scope=openid", report)

    def test_a_query_dict_redacts_a_value_that_holds_the_query(self):
        """Such as ``next`` after a login redirect, in the GET and POST
        sections and in a variable. Other parameters stay."""
        fields = {"next": f"/cb?code={self.code}", "lang": self.lang}
        get = self._request("/login", data=fields)
        post = RequestFactory().post("/login", fields)
        post.exception_reporter_filter = CallbackExceptionReporterFilter()
        self.assertEqual(get.GET["next"], fields["next"])
        for shape, request, local in (
            ("GET", get, None),
            ("POST", post, None),
            ("request.GET", get, get.GET),
        ):
            with self.subTest(shape=shape):
                report = self._report(request, local)

                self.assertNotIn(self.code, report)
                self.assertIn(self.lang, report)

    def test_a_query_dict_hides_the_keys_that_a_dict_hides(self):
        """A cookie name, a header name and an upper-case name that Django
        hides in its settings table. Other keys stay."""
        hidden = _values("sessionid", "X-Step-Up-Token", "CLIENT_SECRET")
        shown = _values("lang", "CLIENT_ID")
        fields = hidden | shown
        for shape, local in (
            ("MultiValueDict", MultiValueDict({k: [v] for k, v in fields.items()})),
            ("QueryDict", QueryDict(urlencode(fields))),
        ):
            with self.subTest(shape=shape):
                self.assertEqual(local["sessionid"], hidden["sessionid"])

                report = self._report(self._request(), local)

                for value in hidden.values():
                    self.assertNotIn(value, report)
                for value in shown.values():
                    self.assertIn(value, report)

    def test_a_query_dict_with_a_repeated_name_keeps_each_value(self):
        """A dict of the items keeps only the last value of a name, so a
        hidden value could take the place of a shown one."""
        first = f"first-{uuid.uuid4().hex}"
        local = QueryDict(f"code={self.code}&code=x&lang={first}&lang={self.lang}")
        self.assertEqual(local.getlist("lang"), [first, self.lang])

        report = self._report(self._request(), local)

        self.assertNotIn(self.code, report)
        self.assertIn(first, report)
        self.assertIn(self.lang, report)

    def test_a_query_dict_below_the_depth_limit_is_not_shown(self):
        """A ``QueryDict`` follows the depth rule of other containers."""
        parameters = QueryDict(f"code={self.code}&lang={self.lang}")
        nested = {"a": {"b": {"c": parameters}}}

        report = self._report(self._request(), nested)

        self.assertIn("'c': '<QueryDict: not shown>'", report)
        self.assertNotIn(self.lang, report)
        self.assertNotIn(self.code, report)
        self.assertIn("'a': {'b': {'c'", report)

    def test_an_encoded_copy_of_the_query_is_hidden(self):
        """Such as ``next=%2Fcb%3Fcode%3D...`` in a login URL. The value that
        holds it is hidden. The path stays."""
        encoded = quote(f"/cb?code={self.code}", safe="")
        self.assertNotIn("code=", encoded)
        for shape, text, shown in (
            (
                "parameter",
                f"/login?next={encoded}&lang={self.lang}",
                f"/login?next={SUBSTITUTE}&lang={self.lang}",
            ),
            ("whole text", f"{encoded}&lang={self.lang}", None),
        ):
            with self.subTest(shape=shape):
                report = self._report(self._request(), text)

                self.assertNotIn(self.code, report)
                if shown:
                    self.assertIn(shown, report)
                else:
                    # With no path to keep, the whole value is hidden.
                    self.assertNotIn(self.lang, report)

    def test_a_hidden_name_after_a_hash_or_a_semicolon_is_hidden(self):
        """Such as a fragment that holds the code, a value with ``;`` in it,
        or a URL in HTML, where ``&`` is ``&amp;``. Other values stay."""
        for shape, text, shown in (
            (
                "fragment",
                f"https://app.example/cb#code={self.code}",
                f"code={SUBSTITUTE}",
            ),
            ("semicolon", f"/cb?lang={self.lang}&x=1;code={self.code}", self.lang),
            ("HTML", f"/cb?lang={self.lang}&amp;code={self.code}", self.lang),
        ):
            with self.subTest(shape=shape):
                report = self._report(self._request(), text)

                self.assertNotIn(self.code, report)
                if shown:
                    self.assertIn(shown, report)

    def test_a_copy_of_the_cookies_hides_the_credential_cookies(self):
        """Such as ``dict(request.COOKIES)``. The session and CSRF names come
        from the settings. The login browser cookies bind a pending login
        to its browser. Other cookies stay."""
        for session_name, csrf_name in (
            ("sessionid", "csrftoken"),
            ("appsession", "appcsrf"),
        ):
            hidden = _values(
                session_name,
                csrf_name,
                "SSO",
                "oidc_login_browser_query",
                "oidc_login_browser_form_post",
            )
            theme = f"theme-{uuid.uuid4().hex}"
            cookie = "; ".join(f"{k}={v}" for k, v in hidden.items())
            with (
                self.subTest(session=session_name),
                override_settings(
                    SESSION_COOKIE_NAME=session_name, CSRF_COOKIE_NAME=csrf_name
                ),
            ):
                request = self._request(HTTP_COOKIE=f"{cookie}; theme={theme}")
                copy = dict(request.COOKIES)
                self.assertEqual(copy, {**hidden, "theme": theme})

                report = self._report(request, copy)

                for value in hidden.values():
                    self.assertNotIn(value, report)
                self.assertIn(theme, report)

    def test_the_csrf_cookie_in_meta_is_hidden(self):
        """The CSRF middleware puts the cookie value in ``META``."""
        csrf = f"csrf-{uuid.uuid4().hex}"
        trace = f"trace-{uuid.uuid4().hex}"
        request = self._request(HTTP_X_TRACE_ID=trace)
        request.META["CSRF_COOKIE"] = csrf
        for shape, local in (("the META table", None), ("request.META", request.META)):
            with self.subTest(shape=shape):
                report = self._report(request, local)

                self.assertNotIn(csrf, report)
                self.assertIn(trace, report)

    def test_the_csrf_form_field_is_hidden(self):
        """``csrfmiddlewaretoken`` gives the CSRF secret, as the cookie does.
        It is hidden in the POST section and in a variable that holds the
        parameters or the body. Other fields stay."""
        token = f"csrf-{uuid.uuid4().hex}"
        request = RequestFactory().post(
            "/form",
            urlencode({"csrfmiddlewaretoken": token, "lang": self.lang}),
            content_type="application/x-www-form-urlencoded",
        )
        request.exception_reporter_filter = CallbackExceptionReporterFilter()
        body = request.body
        self.assertEqual(request.POST["csrfmiddlewaretoken"], token)
        for shape, local in (
            ("the POST table", None),
            ("request.POST", request.POST),
            ("dict", request.POST.dict()),
            ("body", body),
        ):
            with self.subTest(shape=shape):
                report = self._report(request, local)

                self.assertNotIn(token, report)
                self.assertIn(self.lang, report)

    def test_a_header_whose_name_contains_grant_is_hidden(self):
        """Such as ``X-Step-Up-Grant``, or ``X.Step.Up.Grant`` when the
        server keeps the dots. Django hides a name that contains ``TOKEN``,
        but not ``GRANT``. Other headers stay."""
        for meta_name, header in (
            ("HTTP_X_STEP_UP_GRANT", "X-Step-Up-Grant"),
            ("HTTP_X.STEP.UP.GRANT", "X.Step.Up.Grant"),
        ):
            grant = f"grant-{uuid.uuid4().hex}"
            trace = f"trace-{uuid.uuid4().hex}"
            request = self._request(**{meta_name: grant, "HTTP_X_TRACE_ID": trace})
            self.assertEqual(request.headers[header], grant)
            for shape, local in (
                ("the META table", None),
                ("request.META", request.META),
                ("request.headers", request.headers),
                ("dict", dict(request.headers)),
            ):
                with self.subTest(header=header, shape=shape):
                    report = self._report(request, local)

                    self.assertNotIn(grant, report)
                    self.assertIn(trace, report)

    def test_a_dict_values_view_is_not_shown(self):
        """The values lose their keys, so the filter cannot tell which one
        to hide."""
        values = {"code": self.code, "lang": self.lang}.values()

        report = self._report(self._request(), values)

        self.assertIn("<dict_values: not shown>", report)
        self.assertNotIn(self.code, report)

    def test_a_serializer_shows_only_its_type(self):
        """A DRF serializer's repr shows the data it was given, which can
        hold a step-up grant before the grant is spent."""
        grant = f"grant-{uuid.uuid4().hex}"
        serializer = _ProfileSerializer(data={"email": "a@b.org", "grant": grant})
        self.assertIn(grant, repr(serializer))

        report = self._report(self._request(), serializer)

        self.assertIn("the application hook failed", report)
        self.assertIn("<_ProfileSerializer: not shown>", report)
        self.assertNotIn(grant, report)

    def test_bytes_that_hold_the_query_are_redacted(self):
        """Bytes and byte pairs get the rule for text and for pairs. A URL
        as the first item of a pair gets the rule for text. Other
        parameters stay."""
        # Short, so that the report does not wrap the bytes in it.
        lang = f"lang-{uuid.uuid4().hex[:8]}"
        query = f"code={self.code}&lang={lang}".encode()
        for shape, local in (
            ("bytes", b"/cb?" + query),
            ("bytearray", bytearray(query)),
            ("byte pairs", parse_qsl(query)),
            ("URL in a pair", (b"/cb?" + query, b"x")),
        ):
            with self.subTest(shape=shape):
                self.assertIn(self.code, repr(local))

                report = self._report(self._request(), local)

                self.assertNotIn(self.code, report)
                self.assertIn(lang, report)

    def test_a_redirect_response_shows_its_url_redacted(self):
        """The repr of a redirect shows the URL."""
        response = HttpResponseRedirect(f"/cb?code={self.code}&lang={self.lang}")
        self.assertIn(self.code, repr(response))

        report = self._report(self._request(), response)

        self.assertNotIn(self.code, report)
        self.assertIn("HttpResponseRedirect", report)
        self.assertIn(f"/cb?code={SUBSTITUTE}&lang={self.lang}", report)

    def test_a_redirect_with_a_credential_in_its_fragment_shows_it_redacted(self):
        """A URL with a fragment and no query, as an implicit flow sends."""
        response = HttpResponseRedirect(f"/cb#id_token={self.code}")
        self.assertIn(self.code, repr(response))

        report = self._report(self._request(), response)

        self.assertNotIn(self.code, report)
        self.assertIn("<HttpResponseRedirect: 302 '", report)
        self.assertIn(f"id_token={SUBSTITUTE}'>", report)

    def test_other_sequence_types_show_their_redacted_items(self):
        """Such as a ``deque``, a ``UserList``, Django's ``ImmutableList`` or
        a form's ``ErrorList``. The report shows a list of the redacted items
        and the type of the sequence. Other items stay."""
        pairs = [("code", self.code), ("lang", self.lang)]
        for local in (
            deque(pairs),
            UserList(pairs),
            ImmutableList(pairs),
            ErrorList(pairs),
            _ListSubclass(pairs),
            _TupleSubclass(pairs),
        ):
            name = type(local).__name__
            with self.subTest(shape=name):
                self.assertIn(self.code, repr(local))

                report = self._report(self._request(), local)

                self.assertNotIn(self.code, report)
                self.assertIn(f"<{name}: [('code', {SUBSTITUTE!r}), ", report)
                self.assertIn(self.lang, report)

    def test_a_variable_with_a_hidden_name_is_hidden(self):
        """Such as ``code``, ``nonce`` or ``sid`` in a frame. Other
        variables, such as ``scope`` and ``auth_server``, stay."""
        values = _values("code", "nonce", "sid", "scope", "auth_server")
        frames = escaped_frames(
            lambda: _failing_exchange(dict(values)), RuntimeError, "_failing_exchange"
        )
        self.assertEqual(frames[0].f_locals["code"], values["code"])

        shown = dict(
            CallbackExceptionReporterFilter().get_traceback_frame_variables(
                self._request(), frames[0]
            )
        )

        self.assertEqual(shown["code"], SUBSTITUTE)
        self.assertEqual(shown["nonce"], SUBSTITUTE)
        self.assertEqual(shown["sid"], SUBSTITUTE)
        self.assertEqual(shown["scope"], values["scope"])
        self.assertEqual(shown["auth_server"], values["auth_server"])

    def test_a_mapping_in_the_settings_is_cleansed_as_a_dict_is(self):
        """Django looks into a dict setting for a key such as
        ``CLIENT_SECRET``, but shows the repr of another mapping, such as a
        ``MappingProxyType``. Other keys stay."""
        secret = f"secret-{uuid.uuid4().hex}"
        client = f"client-{uuid.uuid4().hex}"
        nested = f"nested-{uuid.uuid4().hex}"
        config = MappingProxyType({"CLIENT_SECRET": secret, "CLIENT_ID": client})
        listed = [MappingProxyType({"JWT_SECRET_KEY": nested})]
        with override_settings(OPENID_IMPORT_USER=config, OIDC_LISTED=listed):
            report = self._report(self._request())

        self.assertNotIn(secret, report)
        self.assertNotIn(nested, report)
        self.assertIn(client, report)

    def test_a_mapping_in_the_settings_that_cannot_be_read_shows_its_type(self):
        """The report still renders, and does not show the repr."""

        class _DownMapping(_PairsMapping):
            def items(self):
                raise ConnectionError("the store is down")

        secret = f"secret-{uuid.uuid4().hex}"
        down = _DownMapping([("CLIENT_SECRET", secret)])
        self.assertIn(secret, repr(down))
        with override_settings(OPENID_IMPORT_USER=down):
            report = self._report(self._request())

        self.assertNotIn(secret, report)
        self.assertIn("<_DownMapping: not readable>", report)

    def test_a_lazy_setting_whose_loader_raises_does_not_stop_the_report(self):
        """Django hides a value by its key without reading it. A value under
        another key that cannot be read shows only its type."""

        loaded = []

        def _load(name):
            loaded.append(name)
            raise ConnectionError("the config store is down")

        config = {"MY_AUTH_CONFIG": SimpleLazyObject(lambda: _load("auth"))}
        loader = {"LOADER": SimpleLazyObject(lambda: _load("loader"))}
        with override_settings(OIDC_NESTED=config, OIDC_LOADER=loader):
            report = self._report(self._request())

        self.assertNotIn("auth", loaded)
        self.assertIn("loader", loaded)
        self.assertIn(f"'MY_AUTH_CONFIG': '{SUBSTITUTE}'", report)
        self.assertIn("'LOADER': '<SimpleLazyObject: not readable>'", report)

    def test_values_a_reader_needs_stay(self):
        """The rules hide credentials, not the setup that a reader checks."""
        server = _values(
            "CLIENT_ID", "ISSUER", "REDIRECT_URI", "JWKS_ENDPOINT", "SCOPE"
        )
        shown = _values("auth_server", "scope")
        query = "&".join(f"{k}={v}" for k, v in shown.items())
        with_query = self._request(f"/stepup/start?{query}")
        error = f"name-{uuid.uuid4().hex}-is-taken"
        errors = _form_errors(error)
        self.assertIsInstance(errors, ErrorList)
        # Only the request of the "GET" shape holds the values, so that each
        # other shape shows them only through its variable.
        for shape, request, local, values in (
            ("server settings", self._request(), {"kc": server}, server),
            ("dict", self._request(), shown, shown),
            ("request.GET", self._request(), with_query.GET, shown),
            ("URL text", self._request(), f"https://app.example/?{query}", shown),
            ("GET", with_query, None, shown),
            ("form errors", self._request(), errors, {"error": error}),
        ):
            with self.subTest(shape=shape):
                report = self._report(request, local)

                for value in values.values():
                    self.assertIn(value, report)


@override_settings(
    DEBUG=False, OPENID_CONNECT_AUTH_SERVERS={**SERVERS, "keycloak": KEYCLOAK}
)
class TestReadmeStartReport(SimpleTestCase):
    """A step-up start view as an application writes one."""

    def setUp(self):
        self.addCleanup(cache.clear)

    def test_the_start_view_hides_the_state_and_the_url(self):
        """An error after ``build_step_up_url`` returns, such as a session
        store that is down. The action stays."""

        class _DownSession(dict):
            def __setitem__(self, key, value):
                raise ConnectionError("the session store is down")

        request = SimpleNamespace(user=SimpleNamespace(pk=1), session=_DownSession())

        frames = escaped_frames(
            lambda: start_step_up(request, "reveal-key"),
            ConnectionError,
            "start_step_up",
        )

        state = frames[0].f_locals["state"]
        self.assertIn(state, frames[0].f_locals["url"])
        shown = reported_locals(frames[0])
        for name in ("binding", "context", "url", "state"):
            self.assertEqual(shown[name], SUBSTITUTE, name)
        self.assertEqual(shown["action"], "reveal-key")


@override_settings(
    DEBUG=False,
    ADMINS=[("Admin", "admin@example.com")],
    EMAIL_BACKEND="django.core.mail.backends.locmem.EmailBackend",
    DEFAULT_EXCEPTION_REPORTER="oidc.error_reports.CallbackExceptionReporter",
    DEFAULT_EXCEPTION_REPORTER_FILTER=(
        "oidc.error_reports.CallbackExceptionReporterFilter"
    ),
)
class TestAdminEmailReport(SimpleTestCase):
    """The email that ``AdminEmailHandler`` sends with the settings that
    README.md gives."""

    def setUp(self):
        # Kept on the test case, so that no local in the traceback holds
        # them: the report shows each local.
        self.secrets = [f"{name}-{uuid.uuid4().hex}" for name in ("code", "state")]
        self.cause_code = f"code-{uuid.uuid4().hex}"
        self.note_state = f"state-{uuid.uuid4().hex}"
        # Django caches the default filter, and a settings override does not
        # clear the cache. An earlier test can leave Django's own filter in it.
        get_default_exception_reporter_filter.cache_clear()
        self.addCleanup(get_default_exception_reporter_filter.cache_clear)
        self.assertIsInstance(
            get_default_exception_reporter_filter(), CallbackExceptionReporterFilter
        )

    def _fail(self):
        try:
            raise ValueError(f"the store refused https://app/cb?code={self.cause_code}")
        except ValueError as cause:
            error = RuntimeError(
                f"the token exchange failed for https://app/cb?code={self.secrets[0]}"
            )
            error.add_note(f"retry https://app/cb?state={self.note_state}")
            raise error from cause

    def test_the_error_its_cause_and_its_notes_are_redacted(self):
        """In the text body and in the HTML body. The diagnosis stays."""
        request = RequestFactory().get(
            "/stepup/callback?code=%s&state=%s" % tuple(self.secrets)
        )
        self.assertFalse(hasattr(request, "exception_reporter_filter"))
        logger = logging.getLogger("tests.admin_email_report")
        handler = AdminEmailHandler(include_html=True)
        logger.addHandler(handler)
        self.addCleanup(logger.removeHandler, handler)
        try:
            self._fail()
        except RuntimeError:
            logger.error(
                "Internal Server Error: %s",
                request.path,
                exc_info=True,
                extra={"status_code": 500, "request": request},
            )

        self.assertEqual(len(mail.outbox), 1)
        message = mail.outbox[0]
        self.assertEqual(len(message.alternatives), 1)
        for body_type, body in (
            ("text", message.body),
            ("html", html.unescape(message.alternatives[0][0])),
        ):
            with self.subTest(body=body_type):
                for secret in (*self.secrets, self.cause_code, self.note_state):
                    self.assertNotIn(secret, body)
                self.assertIn("the token exchange failed for", body)
                self.assertIn("the store refused", body)
                self.assertIn("retry https://app/cb", body)
