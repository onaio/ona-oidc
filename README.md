# Ona OpenID Connect Client [![CI](https://github.com/onaio/ona-oidc/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/onaio/ona-oidc/actions/workflows/ci.yml)

A pluggable django application that implements OpenID Connect client functionalities.

## Installation

1. Install package using pip:

```sh
pip install -e git+https://github.com/onaio/ona-oidc.git#egg=ona-oidc
```

2. Add `oidc` to the list of `INSTALLED_APPS`

```python
...

INSTALLED_APPS = [
    ...,
    "oidc",
    ...,
]

...

```

3. Set `OPENID_CONNECT_VIEWSET_CONFIG` and `OPENID_CONNECT_AUTH_SERVERS` settings

```python
...
OPENID_CONNECT_VIEWSET_CONFIG = {
    "JWT_SECRET_KEY": JWT_SECRET_KEY,
    "JWT_ALGORITHM": JWT_ALGORITHM,
    "REQUIRED_USER_CREATION_FIELDS": ["email", "first_name", "username"],
    "USER_CREATION_FIELDS": ["email", "first_name", "last_name", "username"],
    "MAP_CLAIM_TO_MODEL": {
        "given_name": "first_name",
        "family_name": "last_name",
        "preferred_username": "username",
    },
    "SPLIT_NAME_CLAIM": False, # Whether to split the `name` claim into first_name & last_name if present
    "USER_UNIQUE_FILTER_FIELDS": ["username", "email"],
    "USE_SSO_COOKIE": True,
    "SSO_COOKIE_DATA": "email",
    "SSO_COOKIE_MAX_AGE": None,
    "SSO_COOKIE_DOMAIN": "localhost",
    "SSO_COOKIE_PATH": "/",
    "SSO_COOKIE_SECURE": None,  # None => fall back to settings.SESSION_COOKIE_SECURE
    "SSO_COOKIE_SAMESITE": "Lax",  # "Strict" | "Lax" | "None"
    "SSO_COOKIE_HTTPONLY": True,
    "USE_AUTH_BACKEND": False,
    "AUTH_BACKEND": "",  # Defaults to django.contrib.auth.backends.ModelBackend
    "REDIRECT_AFTER_AUTH": "http://localhost:3000",
    "USE_RAPIDPRO_VIEWSET": False,
    "REPLACE_USERNAME_CHARACTERS": "-.",  # A string of characters to replace if found within the captured username when using the `USE_EMAIL_USERNAME` functionality
    "USERNAME_REPLACEMENT_CHARACTER": "_", # The character used to replace the characters within the `REPLACE_USERNAME_CHARACTERS` string
    # A map containing a field as a key and a map containing the regex and optional help_text strings as it's value
    # that's used to validate all field inputs retrieved for the particular key
    "FIELD_VALIDATION_REGEX": {
        "username": {
            "regex": "^(?!\d+$)[a-zA-Z0-9]{3,}$",
            "help_text": "Username should only contain alpha numeric characters",
        }
    },
    # A map containing an optional `default` key along side other regex keys i.e ^.*@ona.io$ with the value being
    # what defaults users with emails that match the regex or don't match any regex(default) should get.
    "USER_DEFAULTS": {
        "default": {
            "is_active": False
        },
        <regex_value>: {
            "is_active": True
        }
    }
}

OPENID_CONNECT_AUTH_SERVERS = {
    "microsoft": {
        "AUTHORIZATION_ENDPOINT": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        "CLIENT_ID": "client_id",
        "JWKS_ENDPOINT": "https://login.microsoftonline.com/common/discovery/v2.0/keys",
        "SCOPE": "openid profile",
        "TOKEN_ENDPOINT": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        "END_SESSION_ENDPOINT": "http://localhost:3000",
        "REDIRECT_URI": "http://localhost:8000/oidc/msft/callback",
        "RESPONSE_TYPE": "id_token",
        "RESPONSE_MODE": "form_post",
        "REQUEST_MODE": "form_post",
        "ISSUER": "https://login.microsoftonline.com/<tenant-id>/v2.0",
        "USE_NONCES": True,
        "NONCE_CACHE_TIMEOUT": 1800,
        "CHECK_EMAIL_VERIFIED": False,
        "REQUIRE_VERIFIED_EMAIL": False,
    }
}
...

```

`REQUEST_MODE` sets how the authorization code exchange sends the client
credentials to `TOKEN_ENDPOINT`. The default, `form_post`, sends them in the
request body. `query` puts them in the URL, where proxy and provider logs keep
them. Use it only for a provider that requires it. `manage.py check` warns
(`oidc.W003`) for each auth server in query mode. To keep query mode, add
`"oidc.W003"` to `SILENCED_SYSTEM_CHECKS`. The step-up code exchange always
sends them in the request body, whatever `REQUEST_MODE` is. Thus a provider
that accepts them only in the query of the token request cannot do
step-up.

### Request timeouts

Every request to the provider gives up after `REQUESTS_TIMEOUT` seconds:
the JWKS fetch, the code exchange and the userinfo request. The default
is `(5, 30)`, which allows 5 seconds to connect and 30 to read. Set it per
auth server to a positive number or a `(connect, read)` pair. Any other
value, including `None`, raises `ImproperlyConfigured`. When a request
times out, the user gets the page that asks them to sign in again.

`OPENID_IMPORT_USER` takes the same `REQUESTS_TIMEOUT` key for the
admin's token and search requests.

### ID token validation

ID tokens must be signed with an algorithm in the per-server
`ID_TOKEN_ALLOWED_ALGORITHMS` list and carry `exp`, `iat`, `aud` and `sub`
claims; tokens that do not are rejected. The list defaults to the
RSA family (`RS256`/`RS384`/`RS512`/`PS256`/`PS384`/`PS512`) and may
only contain algorithms from that family — set it to a subset, e.g.
`["RS256"]`, to accept exactly what your provider signs with. Any
other value raises `ImproperlyConfigured`. A token with more than one
distinct audience must also carry an `azp` claim equal to `CLIENT_ID`.
The `sub` and `azp` checks are on by default, and each can be turned
off per server. Set `ID_TOKEN_REQUIRE_SUB` to `False` for a provider
that omits `sub`. Set `ID_TOKEN_VERIFY_AZP` to `False` only for a
provider that sends several audiences without `azp`. Turning it off
also accepts a token whose `azp` names another client. When
`ISSUER` is set, the token's `iss` claim must match it exactly; use the
`issuer` value from the provider's
`/.well-known/openid-configuration` document. `ISSUER` can also be a list,
and the claim must then match one entry. For Microsoft
Entra ID that value contains your tenant id — tokens never carry the
literal `common`, so a multi-tenant app on the `common` endpoint
cannot use a single exact-match `ISSUER`. Set it to the list of the
issuers of the tenants that you accept. For login only, you can leave it
unset. A server with a `STEP_UP` block must set `ISSUER`, as one issuer
URL or a list of them. Each must be an http or https URL with a valid
ASCII host, no user name or password, no query, no fragment, no brace or
angle bracket and no space or hidden character. A brace or an angle
bracket shows a placeholder, such as `{tenantid}` or `<tenant-id>`, that
no token carries. Use the `issuer` value of the
discovery document, not the URL of the document. Step-up refuses a URL
whose path ends with `/.well-known/openid-configuration`. The `oidc.E003`
system check and `build_step_up_url` refuse a server without it. Without the `iss`
check, a user of another tenant who holds the user's address could pass
step-up with their own factor. A list of issuers does not bind a user to
one tenant. Each listed tenant can issue a token for any address that its
admins set. A `sub` or `oid` value is unique only within its issuer, so
binding it alone does not bind the tenant. With a list, store the issuer
of each account, and make the step-up callback refuse a token whose
`claims["iss"]` is not that issuer. Otherwise list only tenants that you
trust. The same applies when an account can step up through separate
auth-server entries, each with one issuer. The state binds the callback to
the entry that started the flow, but the user field holds only the local
value. Compare the issuer in the callback, or start the flow on the entry
of the account's stored issuer. The `oidc.W013` system check warns when the
step-up servers accept more than one issuer in total.
When `ISSUER` is not set, the `iss` claim is not checked and every
verification logs a warning; a future release will require the
setting.

### Verified email addresses

The callback signs a user in to the existing account whose email matches
the `email` claim or, without one, any entry of the `emails` claim. A
provider that lets people register can issue a token for an address they
never proved they own. Set `CHECK_EMAIL_VERIFIED` to `True` on an auth
server to refuse such logins. The callback then refuses a login whose
claims carry an address and an `email_verified` claim that is not `true`
or the string `"true"`. The string may have any case and surrounding
spaces. A refused login neither links nor creates an account. The
setting is off by default. Every auth server signs in to the same
accounts, so turn the check on for each server whose users can register
their own addresses.

Blank addresses never match an account, whatever the settings. The
callback ignores an `email` claim or `emails` entry that is empty, only
spaces, or not a string, and an SSO cookie with a blank value signs in
to no account. Claims left with no address are handled like claims that
never had one. The callback falls back to the userinfo endpoint, which
needs an access token, so with the default `id_token` response type the
login is refused. An account created without an address gets only the
`default` entry of `USER_DEFAULTS`.

Some providers, such as Microsoft Entra ID, omit the claim. With the
check on, their addresses are trusted. Set `REQUIRE_VERIFIED_EMAIL` to
`True` to also refuse logins that carry an address but no
`email_verified` claim. `REQUIRE_VERIFIED_EMAIL` turns the check on by
itself.

Some providers send `false` for users an admin created or imported
without verifying their address, as Keycloak does. With the check on,
those users get a 401 page until the address is verified at the
provider.

The check trusts one `email_verified` claim for every address the
callback matches. Don't rely on it if your provider lists unverified
addresses in `emails`, or if `MAP_CLAIM_TO_MODEL` maps another claim
onto `email`.

By default, step-up identifies the user by the claim that
`OPENID_CONNECT_VIEWSET_CONFIG["MAP_CLAIM_TO_MODEL"]` maps onto the `email`
field, or else by `email` and `emails`. Step-up compares an address without
regard to the case of ASCII letters. Other letters must match exactly. For
example, the Kelvin sign U+212A does not match `k`, because login's
`email__iexact` on PostgreSQL does not match them. This applies to `email`
and `emails`, and to any other claim that step-up reads into the `email`
field, such as `upn`. As login does, step-up ignores the user model's
`EMAIL_FIELD`. Step-up does not trim an address. For a `UUIDField`, the
claim must be the canonical text of the UUID: lower case, with hyphens, such
as `0f8fad5b-d9cb-469f-a165-70867728950e`. Step-up refuses other forms, such
as upper case, braces, a `urn:uuid:` prefix or no hyphens. `sub` and `oid`
are opaque identifiers, so they must match exactly, also when they are read
into the email field. Other claims, read into other fields, must match
exactly too. A list value names the user only in `emails`. In any other
claim, a list names nobody. Do not map `emails` onto `email` (see below). If
both `email` and `emails` map onto the field, step-up reads `email`, which
falls back to `emails`. When another claim maps onto the field too, step-up
reads the claim of the last such entry in `MAP_CLAIM_TO_MODEL`, and leaves
out `emails` when `email` is mapped. Login
instead keeps the value of the mapped claim that comes last in the token, so
the two can differ. When more than one claim maps onto the field, set
`SUBJECT_CLAIM` to choose the claim yourself. A mapping of `emails` onto
`email` makes login put the list in the `email` field and drop it, because
it is not a string. Without a mapping, login and step-up read `email` and
fall back to `emails`.

Step-up reads only the ID token. When the ID token has no address, login
reads the address from the UserInfo endpoint, but step-up does not. Thus
step-up refuses a token with no subject claim, with
`subject_unverifiable`. Configure the provider to put the subject claim in
the ID token.

A binding by email is only as safe as the app's control over email changes.
A stolen session that can change the account's email to an address the
attacker holds at the provider then passes every step-up with the
attacker's own factor. So a change to a user's email must itself require a
step-up.

When step-up compares an address, it makes two checks, whatever the login
settings are. That is so for `email` and `emails`, and for another claim
read into the `email` field, such as `upn`. The address that matched must be
the `email` claim. And `email_verified` must be `true`, or the string
`"true"` in any case, with or without spaces around it. Otherwise step-up
refuses with `email_unverified`. `email_verified` covers only the `email`
claim, so a match in the `emails` list or in `upn` is refused unless it is
the `email` claim. Without this check, an attacker with the user's session
could pass step-up as a provider account that holds the user's address, with
their own factor. Providers that omit the claim, such as Microsoft Entra ID
with a `upn` binding, and providers that send the address only in
`emails` fail this check. Set `REQUIRE_VERIFIED_EMAIL` to `False` in the
server's `STEP_UP` block only for a provider that assigns the address and
proves that the user owns it in a different way, so that users cannot choose
or change it. Step-up then applies the server's `CHECK_EMAIL_VERIFIED` and
`REQUIRE_VERIFIED_EMAIL`. Both are off by default. With the defaults, the
opt-out turns off all checks of the address, and an unverified address at
the provider passes step-up. When the server checks, step-up refuses a token
with an `email_verified` claim if the address that matched is not the
`email` claim. The flag then covers a different address. Login does not make
this check. A token with no `email_verified` claim passes with
`CHECK_EMAIL_VERIFIED` alone, and fails with `REQUIRE_VERIFIED_EMAIL`. Thus
only `REQUIRE_VERIFIED_EMAIL` makes sure that the address that matched is
verified, for a binding that compares an address. With it, a provider that
sends the address only in `emails` fails step-up. The `oidc.W006`
system check warns when the binding compares an address, the opt-out is
set and the server does not set `REQUIRE_VERIFIED_EMAIL`. Each step-up
callback must make this check with `verify_email_verified`. That function
checks only the address. The callback must also compare the subject claim
with the user, and check the assurance claim and `auth_time`, as
[Step-up authentication](#step-up-authentication) tells.
`oidc.stepup.subject_binding` gives the claim and the user field to compare.
A callback built on `StepUpCallbackMixin` makes all these checks in
`complete_step_up`. See [Add a step-up callback](#add-a-step-up-callback).

When `sub` or `oid` is read into the `email` field, step-up always applies
the server's settings, as login does, because these claims are not
addresses.

### Step-up authentication

Step-up asks the provider for a new second factor before one action. Step-up
sends `max_age`, then checks the assurance claim and `auth_time` in the
token. No request parameter proves which factor the user used. A provider
can refresh `auth_time` and keep the assurance level of the earlier
session. So configure the provider to require the factor that the level
names on every step-up.
[Identity provider setup for step-up](docs/step-up-provider-setup.md)
tells how to do this for Keycloak, WSO2 Identity Server, Azure AD B2C and
Microsoft Entra ID.

Step-up always uses the authorization code flow with S256 PKCE, whatever the
server's `RESPONSE_TYPE`, `USE_PKCE` and `PKCE_CODE_CHALLENGE_METHOD` are.
It uses the server's `PKCE_CODE_VERIFIER_LENGTH`, which must then be an int
or text of digits, such as `"64"`, from 43 to 128. For the default, leave
the setting out. Step-up refuses `None`. The server needs an
`AUTHORIZATION_ENDPOINT`, a `TOKEN_ENDPOINT` and a `JWKS_ENDPOINT` that are
absolute https URLs, and the provider client must allow the code flow.
Step-up accepts http for these only on a loopback host (`localhost`,
`127.0.0.0/8` or `::1`), such as a local test provider. The server must also set `ISSUER` (see [ID token
validation](#id-token-validation)). The callback gets the keys that verify
the ID token from `JWKS_ENDPOINT`. Each URL must have a valid host, no user
name or password, and no space or hidden character anywhere. The `oidc.E003`
system check and `build_step_up_url` refuse a URL that does not obey these
rules. A hidden character is one that shows as nothing, such as a control
character, a zero-width space, a byte order mark, a variation selector or a
Hangul filler. A host that ends with a dot, such as `kc.example.`, is not
valid. The rules for a host apply also to `ISSUER`, to the step-up
`REDIRECT_URI` and to the popup origin.

Step-up accepts `http` for an `ISSUER` entry, the step-up `REDIRECT_URI`
and `STEP_UP_POPUP_ORIGIN`. But the `oidc.W011` system check warns when one
of these, or an endpoint, uses `http` with a host other than `localhost`,
an address in `127.0.0.0/8` or `::1`. Plain http sends the code, the PKCE
verifier and the client secret in clear text. A network attacker can also
change the keys from `JWKS_ENDPOINT`, and then sign an ID token. The
callback posts the grant to the popup origin, so an attacker can read the
grant from an http opener. The check does not read a popup origin that a
view gives in code, so use https there too. Silence
`oidc.W011` only on a network that no attacker can reach.

The code exchange sends the login settings of the server, so step-up
checks them too. `CLIENT_ID` must be text that is not empty. When
`CLIENT_SECRET` is set, the same rules apply to it. Each character must
be an ASCII character from the space to `~` (%x20 to %x7E), as RFC 6749
Appendix A.1 and A.2 say. A space inside is accepted, but not a space at
either end. A secret from a file often ends with a line break. The error
does not show the secret. When the login `RESPONSE_TYPE` is `id_token`,
login never sends `CLIENT_SECRET`. Thus a missing or wrong secret shows
first at the first step-up, as `exchange_failed`. `SCOPE` must include `openid`,
with one space between each value. `REQUESTS_TIMEOUT` must be at most 300
seconds. The name of a server with a `STEP_UP` block must be text that is
not blank, because the state stores it.

The query of `AUTHORIZATION_ENDPOINT` can keep other parameters, such as
the Azure AD B2C user flow `p`, and step-up adds its own. Login sends
this query too, as written, except for each parameter with the name of a
login parameter. Login compares these names exactly. Login also keeps a
fragment of the endpoint, after its parameters. Thus a `claims` query in
the endpoint also applies to each sign-in. To ask for the claim only at
step-up, give step-up an auth server of its own. Step-up merges a
`claims` parameter. It must occur only once, in lower case, as a JSON
object. Its `id_token` member, if any, must be an object. When it asks
for a value of `CLAIM`, with `value` or `values`, `SATISFIED_BY` must
hold each value. The provider sends the value that the query asks for,
so another value would fail each step-up with `claim_unmatched`. For
example, a request for a Microsoft Entra ID authentication context in the
ID token would be
`{"id_token":{"acrs":{"essential":true,"value":"c1"}}}`, and
`SATISFIED_BY` must then hold `"c1"`. Microsoft lists `acrs` as an
optional claim, and each token type is opted in on its own. Opt in to
`acrs` and `auth_time` for the ID token. Entra ID can ignore the request
for `auth_time`. Without the opt-in, step-up can then fail with
`auth_time_absent`. Assign a Conditional Access policy
to the authentication context. That policy must require the factor.
Without such a policy, Entra ID can send `acrs` with `c1` and no new
factor. Microsoft does not document `max_age` for Entra ID, so also set
`PROMPT` to `login`. Microsoft says that `prompt=login` makes the user
enter credentials. It does not say that the user must also prove a new
factor. A policy that requires multifactor authentication can thus accept
the factor of the current session. In that policy, also set sign-in
frequency to Every time. Microsoft says that Every time allows five
minutes of clock skew, so that it does not prompt more often than once in
five minutes. Thus a step-up within five minutes of the last sign-in can
pass with no new factor. Before a rollout, do one step-up against your
tenant and decode its ID token. It must hold `acrs` with `c1` and a new
`auth_time`. The query must not set a parameter that step-up sends. It
also must not set a parameter that makes the provider ignore the step-up
parameters. Names are compared in any
case. These parameters are `client_id`, `redirect_uri`, `scope`,
`response_type`, `response_mode`, `state`, `nonce`, `code_challenge`,
`code_challenge_method`, `prompt`, `max_age`, `acr_values`,
`id_token_hint`, `request`, `request_uri`, `registration`,
`client_metadata` and `client_metadata_uri`. The `oidc.E003` system check
and `build_step_up_url` refuse such a query.

Step-up makes its own `OpenIDClient` for the auth server. It does not call
the `_get_client` method of `BaseOpenIDConnectViewset`. Thus a client
subclass that a viewset gives through `_get_client` does not apply to
step-up.

In `oidc.stepup`, in each other `oidc.stepup_` module, in
`oidc.error_reports` and in `oidc.error_report_redaction`, only the names
that this README documents are public API. Other module-level names can
change in any release. Thus `verify_subject` in `oidc.stepup_subject` is not
public.

`oidc.stepup.subject_binding(config)` is public. It returns the
`(claim, field)` pair that step-up compares to identify the user, for the
`STEP_UP` block `config`. Use it to find the user field that a change must
gate with a step-up. When `SUBJECT_CLAIM` or `SUBJECT_FIELD` is set but is
not text, it returns `(None, None)`. No token matches that pair, so the
callback refuses with `subject_unverifiable`. It does not use the default
binding in that case.

These names are public too:

- `oidc.stepup.find_step_up_auth_server()` returns the name of the first
  auth server with a `STEP_UP` block, or `None` when there is none. It
  does not raise.
- `oidc.stepup.step_up_config(auth_server)` returns the `STEP_UP` block of
  `auth_server`, or `{}` when the server is unknown or the block is not a
  dict. It does not raise, and it does not check the block.
- `oidc.stepup.verify_email_verified(auth_server, claims, expected,
  config=None)` returns `(True, "")` when the address that matched can be
  trusted. Else it returns `(False, "email_unverified")`, or
  `(False, "client_unconfigured")` when `OpenIDClient` cannot read the
  settings. `config` is the `STEP_UP` block, and `None` is the same as
  `{}`. It does not check the subject or the assurance level. See
  [Verified email addresses](#verified-email-addresses).
- `oidc.utils.CacheWriteFailed`, which `oidc.stepup.CacheWriteFailed`
  also gives, is a `RuntimeError`. `build_step_up_url` and `issue_grant`
  raise it when the cache does not store the entry.
- `oidc.checks.check_step_up_configuration()` returns a list with one
  `oidc.E003` error for each problem in the step-up settings. The list is
  empty when no server has a `STEP_UP` block. It does not raise for a bad
  setting.

Add a `STEP_UP` block to the auth server:

```python
OPENID_CONNECT_AUTH_SERVERS = {
    "keycloak": {
        # ...the login settings...
        "ISSUER": "https://keycloak.example/realms/app",
        "STEP_UP": {
            "REDIRECT_URI": "https://app.example/stepup/callback",
            "CLAIM": "acr",
            "SATISFIED_BY": ["gold"],
        },
    },
}
STEP_UP_POPUP_ORIGIN = "https://app.example"
```

| Key | Meaning |
| --- | --- |
| `REDIRECT_URI` | Required. The step-up callback, an absolute http or https URL with a valid host, no user name or password, no fragment, no `.` or `..` path segment, no backslash and no space or hidden character. Its query must not use a name that the provider adds to the response, such as `code`, `state`, `error` or `iss`. It must not go to the login callback of any server, also after `APPEND_SLASH` adds a slash. |
| `CLAIM` | Required. The token claim that tells how the user signed in, such as `acr`, `amr`, or `tfp` for the Azure AD B2C user flow. B2C sends `acr` only for older policies. Text with no space or hidden character. Claim names are compared exactly, so step-up reads the claim with the exact spelling of the setting. Use the spelling that the provider sends, such as `acr`. With `ACR`, each step-up fails with `claim_absent`. |
| `SATISFIED_BY` | Required. A list, tuple, set or frozenset of the claim values that are enough, with at least one value. Each is an int or text with no space or hidden character. Values are compared exactly. Azure AD B2C sends the `tfp` user-flow name in lower case, such as `b2c_1_mfa` for the flow `B2C_1_mfa`. Decode one token from your tenant and copy the value from it. |
| `MAX_AGE` | `max_age` sent to the provider, in whole seconds up to 86400. Default `0`, which asks the provider to authenticate the user again. Keycloak does so. WSO2 Identity Server and Azure AD B2C ignore `max_age`. Microsoft does not document `max_age` for Microsoft Entra ID. Thus set `PROMPT` to `login` for these three providers. On Entra ID, also set sign-in frequency to Every time in the Conditional Access policy, as [Step-up authentication](#step-up-authentication) tells. On WSO2, also use an adaptive script that refuses `prompt=none` on the step-up path. Keep `0`. With a larger value, the provider can answer from a recent session with no prompt. Step-up refuses its `auth_time` with `auth_time_stale` if it is at or before the second in which the flow started, minus `AUTH_TIME_SKEW_SECONDS`. A more recent session can pass the freshness checks with no new factor. With `REQUIRE_AUTH_TIME` set to `False`, a token with no `auth_time` can also pass with no new factor. A token with an `auth_time` still gets every check. The `oidc.W001` system check warns about a value above `0`. |
| `PROMPT` | `prompt` sent to the provider, for example `login` for Azure AD B2C or Microsoft Entra ID. On Entra ID, `login` makes the user enter credentials. Microsoft does not say that it also asks for a new factor. See the `MAX_AGE` row. One or more of `login`, `consent` and `select_account`, in lower case, with one space between each. It must not include `none` in any case, or `create`, which opens self-registration. Step-up refuses another value, such as `LOGIN`. `None` or `""` sends no `prompt`. |
| `MAX_AUTH_AGE_SECONDS` | How old `auth_time` may be, in whole seconds from 1 to 86400. Default `300`. An `auth_time` up to 30 seconds after the time of this server is accepted, for a provider clock that runs ahead. This is the leeway of the ID token check. A provider clock more than 30 seconds ahead fails each step-up with `exchange_failed`, because the ID token check refuses the token first. |
| `STATE_TTL_SECONDS` | How long the user has to finish the flow at the provider, in whole seconds from 1 to 86400. Default `300`, which is five minutes. A later callback fails with `state_unknown`, and the user must start again. Set a longer time when a factor, such as a code sent by email, can take longer. |
| `AUTH_TIME_SKEW_SECONDS` | Step-up subtracts this number of seconds from the second in which the flow started. `auth_time`, rounded down to a whole second, must be after the result. Whole seconds, less than `MAX_AUTH_AGE_SECONDS`. Default `0`: `auth_time` must be after the second in which the flow started. Providers measure `max_age` in whole seconds, so in that second they can reuse the last session with no prompt. A person cannot sign in with a factor in the same second. Also set it to the most that the provider clock can run behind this server. |
| `REQUIRE_AUTH_TIME` | Set to `False` only for a provider that never sends `auth_time`. Step-up then accepts a token with a missing or null `auth_time`. A token with an `auth_time` still gets every `auth_time` check: `MAX_AUTH_AGE_SECONDS`, the 30-second limit for a time in the future, `auth_time_invalid` for a value that is not a finite number, and `auth_time_stale` for a time that is not after the second in which the flow started, less `AUTH_TIME_SKEW_SECONDS`. The browser can change `max_age` and `prompt` in the request, so freshness then depends only on the policy of the provider. That policy must force a new sign-in with the factor at each step-up. The `oidc.W009` system check warns about this opt-out. `True` or `False` only. Unlike the login settings, text such as `"False"` is refused. |
| `SUBJECT_CLAIM`, `SUBJECT_FIELD` | The claim and user field that identify the user. Each is text with no space or hidden character. `None` or `""` means unset. As for `CLAIM`, the claim name is compared exactly. With `Email`, step-up does not read the `email` claim, and each step-up fails with `subject_unverifiable`. With neither, the field is `email`. Given only the claim, the field is the one that `MAP_CLAIM_TO_MODEL` maps the claim onto. Without such an entry, the field is `email` for the claim `emails`, and has the name of the claim for any other claim. Given only the field, the claim is the last one that `MAP_CLAIM_TO_MODEL` maps onto the field. When `email` and `emails` both map onto it, `emails` is left out. Without such an entry, the claim has the name of the field. The field must be an attribute of your user model, and the `oidc.W005` system check warns when it is not. Bind a claim that the provider assigns, that is unique, and that users cannot change, such as `sub` or a verified `email`. Do not bind `preferred_username` or the user model's `USERNAME_FIELD`: login can give the user a different username, and many providers let users choose theirs. The `oidc.W007` system check warns when the claim is `preferred_username`. It also warns when the claim is not `sub`, `oid`, `email` or `emails`, and the field is `USERNAME_FIELD` or is not `email`. Step-up cannot tell if the provider assigns or verifies such a claim. The provider assigns `sub`, and Microsoft Entra ID assigns `oid`. In Azure AD B2C, set the "Subject (sub) claim" token setting of each user flow to `ObjectID`. In a custom policy, send `objectId` as `sub`, with `<OutputClaim ClaimTypeReferenceId="objectId" PartnerClaimType="sub" />`. With "Not supported", `sub` does not name the user. Before you bind `sub`, decode the tokens of two test users and check that their `sub` values differ. Login does not store `sub` or `oid`. To bind one, add a field to your user model. Set the field one time, through trusted account linking: a sign-in that proves the user owns the local account, or a backfill from data that you trust, such as the directory of the provider. At each later login, compare the `sub` or `oid` of the token with the stored value, and refuse a login that does not match. Change the stored value only through an explicit relink that proves the account again. Do not write the value at each login. Login finds the local user by email address, so another provider account with the same address would replace the binding, and its own factor would then pass step-up. Then set `SUBJECT_CLAIM` to `sub` or `oid`, and `SUBJECT_FIELD` to that field. Or set `SUBJECT_CLAIM`, and make the step-up callback compare the claim with the stored value. The field is then found as above. If it is not an attribute of your user model, `oidc.W005` warns. Silence it for this setup. Without a `MAP_CLAIM_TO_MODEL` entry that maps `sub` or `oid` onto the field, `SUBJECT_FIELD` alone is not enough: the claim then has the name of the field, no token has that claim, and each step-up fails with `subject_unverifiable`. Until you bind `sub` or `oid`, a provider that sends no `email_verified`, such as Azure AD B2C or Microsoft Entra ID, fails each step-up with the default `email` binding. WSO2 Identity Server must release `email_verified` to the client. Its `email` scope holds that claim. See [Verified email addresses](#verified-email-addresses). |
| `REQUIRE_VERIFIED_EMAIL` | See [Verified email addresses](#verified-email-addresses). Default `True`. `True` or `False` only, as for `REQUIRE_AUTH_TIME`. |

Step-up reads only these keys. The `oidc.W010` system check warns about
any other key in a `STEP_UP` block. For a misspelled key, the default of
the correct key applies with no error.

`STEP_UP_GRANT_TTL` sets how long a grant from `oidc.stepup_grants` lasts,
from 1 to 86400 seconds. The default is 300. A grant is bound to the user,
not to the session, so it stays usable after a logout until it expires.
A time setting may be an int
or text of digits, such as `"300"`. `None` or `""` means the default.
The `oidc.E003` system check refuses a bad value in any of these settings.
The cache must be shared by every process, and it must confirm each write
and delete. When the cache refuses a write, `build_step_up_url` and
`issue_grant` raise `CacheWriteFailed`. Step-up trusts a write that the
cache confirms, and does not read it back. Thus the dummy cache, the
pymemcache `default_noreply` option and the pylibmc `_noreply` behavior
are refused, because they confirm a write or a delete that they do not
make. The pylibmc `buffer_requests` behavior is refused too, because it
confirms a `delete` before it sends it, so two requests could both spend
one grant. The `oidc.E003` system check reports them,
and `build_step_up_url` raises `ValueError` for them. `issue_grant` raises
`CacheWriteFailed`, and `spend_grant` returns `False`, so a server that
runs no system checks issues and spends no grant with them. The step-up
callback refuses with `storage_failed` before the code exchange.
`oidc.E003` also refuses a `CACHES['default']['BACKEND']` that is not the
import path of a Django cache backend class. Django imports that path only
when it first uses the cache, so the error otherwise comes after the user
proves a factor. `build_step_up_url` does not check the path. Its first
write to the cache fails.

With Django's database cache, `spend_grant` refuses a grant and step-up
refuses to redeem a state in a transaction, because a rollback would bring
the deleted entry back. The `oidc.W012` system check warns when the database that the
cache writes to sets `ATOMIC_REQUESTS`, or sets `AUTOCOMMIT` to a false
value, such as `False`, `0` or `None`.

The `oidc.W002` system check warns when `CACHES['default']` is a
local-memory or file-based cache, or a subclass of one. Other processes or
hosts do not share such a cache.

The system checks of the cache, `oidc.W002`, `oidc.W012` and
`oidc.E003`, run only when a server has a `STEP_UP` block. An app that
uses `oidc.stepup_grants` with no `STEP_UP` block thus gets no check of
its cache. It must use a
cache that every process shares and that confirms each write.

Django's `RedisCache`, and `django-redis` with its default client, read
from a replica when they have more than one `LOCATION`.
A grant that the app spends at once after it issues it can then be absent
from the replica, and the spend fails. Use one `LOCATION`, or a cache
client that reads from the primary. For the same reason, do not send the
reads of a database cache to a read replica.

`build_step_up_url` refuses each setting that `oidc.E003` refuses, with
`ValueError`, before it stores a state. A server such as gunicorn does not
run system checks, so this stops a flow that would fail after the user
proves a factor. The rules include the cache, `STEP_UP_POPUP_ORIGIN` when
it is set, `STEP_UP_GRANT_TTL`, and the login settings that `OpenIDClient`
reads, such as `NONCE_CACHE_TIMEOUT` and `REQUESTS_TIMEOUT`. The callback
reads the settings again. If a time setting changes to a bad value after a
flow starts, the callback uses the default of that setting.

The cache must also keep each entry until the entry expires. A cache that
evicts entries can drop an open state or a grant under load. For example,
the local-memory and database caches cull entries when they reach
`MAX_ENTRIES`, which is 300 by default. Step-up then fails closed: the
callback answers with `state_unknown`, or the grant does not spend, and the
user must do the step-up again. Size the cache as
[Browser binding](#browser-binding-login-csrf) tells you.

### Add a step-up callback

1. Start the flow with `oidc.stepup.build_step_up_url(auth_server,
   context)`. It returns the provider URL to open in a popup, and the
   state. Put what the callback needs to check in `context`: the user's
   id, the action and a random binding that you also store in the session
   that starts the flow. The id and the action alone also match another
   session of the same user. `context` must be a dict or another mapping
   that the cache can pickle. `None` or an empty context gives `{}`. It
   raises `ValueError` for a `context` that is not such a mapping, and for
   each setting that the `oidc.E003` system check refuses. It raises
   `CacheWriteFailed` when the cache does not store the state.
2. Serve the step-up `REDIRECT_URI` with a view that uses
   `oidc.stepup_viewsets.StepUpCallbackMixin`. Override
   `verify_step_up_context` to compare the stored `context` with the
   request. The default refuses every callback with `state_unbound`.
   Override `on_step_up_verified` to return what the proven factor gives,
   for example `oidc.stepup_grants.issue_grant(user.pk, action)`. Without
   it, each callback refuses with `step_up_unavailable` before it reads
   the state.
   Override `expected_subject(request, claims, config)` when the value
   that identifies the user is not the `SUBJECT_FIELD` attribute of
   `request.user`. `config` is the `STEP_UP` block of the server. Read the
   value from the server side, such as the user record. Never read it from
   `claims`, because a value from the token always matches the token.
   If an account can step up through more than one issuer, compare the
   verified `claims["iss"]` with the issuer stored for that user. This
   applies to an `ISSUER` list and to separate auth-server entries. You can
   also select a single-issuer auth server from the account's stored issuer
   when you start the flow. Here, `oidc_issuer` stands for a field of your
   user model:

   ```python
   def expected_subject(self, request, claims, config):
       if claims.get("iss") != getattr(request.user, "oidc_issuer", None):
           return None
       return super().expected_subject(request, claims, config)
   ```
3. In the view, read `code` and `state` from the callback, and return
   `step_up_popup_callback(request, code, state)`. It calls
   `complete_step_up` and answers with the popup page. An application
   without the popup calls `complete_step_up(request, code, state)`, which
   returns `(result, reason)`. When the provider sends `error` and no
   code, or a blank code, the result is `None` and the reason is
   `code_absent`. The code and the state arrive in the query, so set the
   reporter in [Credentials in error reports](#credentials-in-error-reports).
   Decorate the view method with `sensitive_variables()`, with no names.
   An error in `verify_step_up_context` occurs before the code exchange,
   and the report would otherwise show both values from the view's
   variables. A list of names hides only those variables, in the view and
   in each function it calls that has no decorator of its own. The
   decorator with no names also hides a `result` that holds the grant.

   These methods of `StepUpCallbackMixin` are public:

   - `complete_step_up(request, code, state, auth_server=None)` returns
     `(result, reason)`. With `auth_server`, the flow completes against
     that server. When it is `None`, the server that the state names is
     used, else `step_up_auth_server(request)`. The step-up is a success when
     `reason` is `None`. Do not examine `result` for success, because
     `result` is `None` when `on_step_up_verified` returns `None`.
   - `step_up_popup_callback(request, code, state, auth_server=None)`
     calls `complete_step_up` with `auth_server`, and returns the popup
     page as an `HttpResponse`.
   - `step_up_popup_response(result, reason=None, request=None,
     origin=None)` returns the popup page for a result that you have, as
     an `HttpResponse`. Without `origin`, it reads the popup origin as the
     callback does. When the origin is not usable, it returns a response
     with status 500. `step_up_popup_callback` passes the origin that it
     checked before the state was spent, so a hook that changes the origin
     cannot make the page fail after the state is spent.
   - `step_up_auth_server(request)` returns the server to complete
     against when the caller and the state name none. The default is
     `find_step_up_auth_server()`, or `""` when it gives `None`. Override
     it to select a server from `request`. A state from
     `build_step_up_url` names its server, and that server comes first.
     To force a server, pass `auth_server` to `complete_step_up`.
4. Send the grant with the gated request in a header whose name contains
   `TOKEN`, for example `X-Step-Up-Token`. The header arrives in `META` as
   `HTTP_X_STEP_UP_TOKEN`, and Django error reports hide a `META` value
   whose name contains `TOKEN`. They show a header such as
   `X-Step-Up-Grant`. The reporter in [Credentials in error
   reports](#credentials-in-error-reports) also hides a header whose name
   contains `GRANT`. Do not send the grant in the query string. Access logs
   and error reports show the URL. Read the grant with
   `request.headers.get("X-Step-Up-Token")`, and call
   `oidc.stepup_grants.spend_grant(user.pk, action, grant)`. The action must
   be text that is not blank. `issue_grant` raises `ValueError` for another
   action, and `spend_grant` returns `False`. The subject is text, an int or
   a UUID. An int subject and its decimal text are the same subject, so `7`
   and `"7"` share their grants. A grant can be spent once. Spend it before
   other work in the gated view. An error report can show the view's
   variables, but a spent grant cannot be used again. If the view must do
   other work first, decorate it with `sensitive_variables()`. With the
   database cache, `spend_grant` returns `False` when the cache database is
   not in autocommit mode. Examples are a view under `ATOMIC_REQUESTS`, an
   `atomic()` block and a Django `TestCase`. A rollback would bring back the
   spent grant. The step-up callback also refuses with `storage_failed` in
   that case, before the code exchange, because a rollback would bring back
   the spent state. For a view that runs in a transaction, use a cache
   outside the database, such as Redis. The `oidc.W012` system check warns
   when the default cache is the database cache and its database sets
   `ATOMIC_REQUESTS`. It cannot see an `atomic()` block in your own code.
   With a cache outside the database, a rollback does not bring back a
   spent grant, so the user proves the factor again.

```python
import secrets

from django.utils.crypto import constant_time_compare
from django.views import View
from django.views.decorators.debug import sensitive_variables

from oidc.stepup import build_step_up_url
from oidc.stepup_grants import issue_grant
from oidc.stepup_viewsets import StepUpCallbackMixin


@sensitive_variables("binding", "context", "url", "state")
def start_step_up(request, action):
    binding = secrets.token_urlsafe(32)
    context = {"user": request.user.pk, "action": action, "binding": binding}
    url, state = build_step_up_url("keycloak", context)
    request.session["step_up_binding"] = binding
    return url, state


class StepUpCallback(StepUpCallbackMixin, View):
    http_method_names = ["get"]

    @sensitive_variables()
    def get(self, request):
        code = request.GET.get("code", "")
        state = request.GET.get("state", "")
        return self.step_up_popup_callback(request, code, state)

    def verify_step_up_context(self, request, context):
        expected = request.session.get("step_up_binding")
        presented = context.get("binding")
        if not isinstance(expected, str) or not isinstance(presented, str):
            return "state_unbound"
        if not constant_time_compare(expected, presented):
            return "state_unbound"
        if context.get("user") != request.user.pk:
            return "state_unbound"
        return None

    def on_step_up_verified(self, request, claims, context):
        return issue_grant(request.user.pk, context["action"])
```

`start_step_up` hides the binding, the context, the URL and the state
from error reports. The URL holds the state.

Give `start_step_up` an action that is text and not blank, such as
`"reveal-key"`. `issue_grant` raises `ValueError` for any other action, and
it runs only after the user proves a factor.

The callback accepts only GET. Django sends a HEAD request to `get` and
drops the response body. A HEAD request would thus spend the state, and
the user would never get the grant. A Django REST framework viewset also
sends HEAD to a `get` action, so leave `head` out of its
`http_method_names`.

A new flow replaces the binding, so only the latest flow in a session can
complete. `start_step_up` stores the binding only after
`build_step_up_url` returns. A start that fails thus leaves the open flow
able to complete.

Call `start_step_up` only from a POST view with CSRF protection. Do not
call it from a GET view. Another site can send a GET request in the
user's browser. That request replaces the binding, and the open flow
then fails with `state_unbound`.

The provider sends the user back to the callback with a cross-site,
top-level GET. The callback reads the binding from the session, so the
browser must send the session cookie with that request.
`SESSION_COOKIE_SAMESITE = "Lax"`, which is Django's default, sends it.
With `"Strict"`, the browser does not send it, and every callback fails
with `state_unbound`.

#### Callback refusal reasons

These reasons tell the user to start a new flow:

- `state_unknown`: the state expired (see `STATE_TTL_SECONDS`), was
  already used, or did not come from this server.
- `state_unbound`: another session started the flow, or a newer flow in
  this session replaced it.
- `code_absent`: the user cancelled at the provider, or the provider
  refused. The callback has no code, or a blank code.
- `storage_failed`: the cache could not be reached, did not store the
  result, or cannot make the delete of the state final. See the cache
  rules above.
- `exchange_failed`, `nonce_mismatch`: the provider refused the code, or
  its token is not for this flow.
- `auth_time_stale`: the authentication second is at or before the
  flow-start second minus `AUTH_TIME_SKEW_SECONDS`, the authentication is
  older than `MAX_AUTH_AGE_SECONDS`, or it is more than 30 seconds after
  the time of this server. A provider clock that runs ahead by more than
  30 seconds fails each step-up with `exchange_failed`. The ID token
  check refuses the token first, because its `iat` is in the future.
  Login fails in the same way. With `REQUIRE_AUTH_TIME` set to
  `False`, a token with no `auth_time` passes these checks; a token with
  `auth_time` gets all of them.
- `subject_mismatch`, `email_unverified`, `claim_unmatched`: the user
  signed in as another account, with an address that is not verified, or
  with a weaker factor.

These reasons show a configuration problem. A new flow fails in the same
way until you change the settings or the provider:

- `step_up_unavailable`: no auth server has a `STEP_UP` block, an
  override of `step_up_auth_server` returned a blank value, the caller
  passed a blank `auth_server`, or the view does not override
  `on_step_up_verified`.
- `claim_unconfigured`: `CLAIM` or `SATISFIED_BY` is not valid.
- `client_unconfigured`: `OpenIDClient` cannot read the login settings of
  the server, such as `NONCE_CACHE_TIMEOUT`, or `ISSUER` is not usable.
  The `oidc.E003` system check reports them.
- `claim_absent`, `auth_time_absent`: the provider does not put `CLAIM` or
  `auth_time` in the ID token. The `oidc.stepup` warning lists the names
  of the claims that the token has, but not their values. For
  `claim_absent`, use them to set `CLAIM`. For `auth_time_absent`,
  configure the provider to send `auth_time`. Set `REQUIRE_AUTH_TIME` to
  `False` only for a provider that never sends it and that asks for the
  factor at each step-up. Sentry gets a warning as an event
  only if the deployment sets the `event_level` of its
  `LoggingIntegration` to `logging.WARNING` or lower.
- `auth_time_invalid`: the provider sends an `auth_time` that is not a
  finite number. Examples are text and a JSON number too large for a
  float.
- `subject_unverifiable`: the token has no subject claim, or the user
  record has no value to compare.

A reason in the first list can also show a configuration problem when it
occurs again on each new flow. For `exchange_failed` or `auth_time_stale`,
examine the provider client, its `max_age` support and the clocks of both
servers. For
`email_unverified`, examine whether the provider sends `email_verified`
(see [Verified email addresses](#verified-email-addresses)). For
`subject_mismatch`, examine `SUBJECT_CLAIM` and `SUBJECT_FIELD`. An
email address is compared with only its ASCII letters folded to lower
case. A database lookup at login can fold other letters too, so an
address such as `JOSÉ@example.org` can sign in to `josé@example.org` and
then fail step-up. Store the address as the provider sends it.
`verify_step_up_context` can also return reasons of its own.

`on_step_up_verified` cannot refuse. Step-up counts each value that it
returns as a success. An error that `expected_subject` or
`on_step_up_verified` raises is not a refusal. These hooks run after the
state is spent. Django then answers
with a server error, the popup posts no message, and the user must start
a new flow. Only `CacheWriteFailed` from `on_step_up_verified` becomes a
reason, `storage_failed`. `verify_step_up_context` runs before the state
is spent, so after an error there, the flow stays open.

### Step-up popup

A step-up callback built on `StepUpCallbackMixin` answers with a page
that posts the result to the opener. The opener is the page that opens
the popup. Set `STEP_UP_POPUP_ORIGIN` to the origin of the opener, or set
`step_up_popup_origin` on the view to use a different origin for that view.
Each is an http or https URL with a valid host, no user name or password
and no space or hidden character, such as `https://app.example`. Use
https for a host that is not on this machine, as `oidc.W011` says. Only the
origin of the URL is used. When the view sets `step_up_popup_origin` to
a value other than `None`, the view does not read the setting. But `build_step_up_url` and the
`oidc.E003` system check still refuse a `STEP_UP_POPUP_ORIGIN` that is
set and is not such a URL. When the origin that applies is not such a URL,
`step_up_popup_callback` answers with a 500 error before it reads the
state. The state stays
unused and no hook runs. The `oidc.W004` system check warns when step-up
is configured and `STEP_UP_POPUP_ORIGIN` is not set. Only the popup
needs the origin. If no view uses the popup, or each step-up view sets
`step_up_popup_origin`, add `"oidc.W004"` to `SILENCED_SYSTEM_CHECKS`.
The callback page is sent with `Cross-Origin-Opener-Policy: unsafe-none`.

The message is `{"type": "oidc-step-up", "verified": true, "grant": "..."}`,
or `{"type": "oidc-step-up", "error": "<reason>"}`. `grant` is present only
when `on_step_up_verified` returns a string that is not empty. Any window
can post a message of that shape, so the opener must check that
`event.origin` is the callback's origin and that `event.source` is the popup
it opened. A forged grant fails on the server, but a page that only shows
"verified" could show it when it is not true.

The opener also needs a compatible `Cross-Origin-Opener-Policy`. Django
sends `same-origin` by default (see `SECURE_CROSS_ORIGIN_OPENER_POLICY`).
With that policy on the opener, the popup can lose its opener when it goes
to the identity provider. The callback page cannot restore the connection,
so the popup closes and the result does not arrive. Serve the opener with a
policy that keeps the connection, for example `same-origin-allow-popups`
when the provider uses `unsafe-none`.

The callback page runs one inline script. The script gets its
Content-Security-Policy nonce from `request.csp_nonce`, the attribute that
django-csp sets. With django-csp, put the nonce in the `script-src`
directive. If the request has no `csp_nonce`, or one that is not text, the
script has no nonce, and a policy such as `script-src 'self'` blocks it. The
popup then shows "You can close this window", and the opener gets no
message. In that case, set `request.csp_nonce` in a middleware to the nonce
that your Content-Security-Policy header uses. Or serve the callback path
with a policy that lets the script run. A hash does not work, because the
script contains the result.

This example is for the opener. Call `stepUp` in the click handler. It opens
the window before it waits for anything, because a browser can block a popup
that opens after an `await`. `startFlow` sends a POST request with the CSRF
token to your start view, and gives the provider URL. Do not give `noopener`
or `noreferrer` to `window.open`. With them, the popup has no opener. Each
call opens a new window. A fixed window name lets two step-ups share one
popup, and one message then settles both.

```js
const CALLBACK_ORIGIN = "https://app.example"; // origin of the step-up REDIRECT_URI

function stepUp(startFlow) {
  const popup = window.open("", "_blank", "popup,width=480,height=640");
  if (!popup) return Promise.reject(new Error("popup_blocked"));
  return new Promise((resolve, reject) => {
    let done = false;
    function finish(settle, value) {
      if (done) return;
      done = true;
      clearInterval(poll);
      window.removeEventListener("message", onMessage);
      settle(value);
    }
    function onMessage(event) {
      if (event.origin !== CALLBACK_ORIGIN || event.source !== popup) return;
      const data = event.data;
      if (!data || data.type !== "oidc-step-up") return;
      if (typeof data.error === "string") finish(reject, new Error(data.error));
      else if (data.verified === true) finish(resolve, data.grant ?? null);
    }
    const poll = setInterval(() => {
      if (!popup.closed) return;
      clearInterval(poll);
      setTimeout(() => finish(reject, new Error("popup_closed")), 1000);
    }, 500);
    window.addEventListener("message", onMessage);
    Promise.resolve().then(startFlow).then(
      (url) => {
        if (done || popup.closed) return;
        if (typeof url !== "string") {
          popup.close();
          finish(reject, new Error("start_failed"));
          return;
        }
        popup.location.href = url;
      },
    ).catch((error) => { popup.close(); finish(reject, error); });
  });
}
```

A resolved promise means that the step-up is verified. Its value is the
grant, or `null` when `on_step_up_verified` did not return a string. A
rejection gives the refusal reason, `popup_blocked`, `popup_closed`,
`start_failed` when `startFlow` does not give a string, the error from
`startFlow`, or the error when the popup cannot go to the provider URL.

The popup does not always post a message. A server error, an error in a
hook, a Content-Security-Policy that blocks the script, or a lost opener
can stop it. The user can also close the window. Thus the example
examines `popup.closed`, and fails when the window closes with no
message. It waits one second after the close, because a message that the
popup sent just before it closed can arrive later. A popup that stays
open, for example on a server error, does not settle the promise until
the user closes it.

### The username form

When a new user needs to choose a username, the callback renders
`oidc/oidc_user_data_entry.html`. The callback keeps the verified token,
its claims and the login's `state` in the Django cache. The form carries
only a single-use `login_continuation` key that points at them. The JSON
rendering of that response carries the same key.

- Every process that serves the callback must share one cache. Django's
  default `LocMemCache` is per process, so a re-submit that reaches
  another worker is refused. This applies even with `USE_NONCES=False`.
- The cache's `delete` must report whether it removed the key. Do not
  set `default_noreply=True` on a memcached backend.
- A template override must post `login_continuation` back, not
  `id_token`:

  ```html
  <input type="hidden" name="login_continuation" value="{{ login_continuation }}">
  ```

  A form that posts no continuation is refused, and the callback logs a
  warning.
- The form lasts `NONCE_CACHE_TIMEOUT` seconds at most, and never longer
  than the ID token would still verify. `NONCE_CACHE_TIMEOUT` must be
  positive. With `USE_PKCE`, the re-submit
  also needs the PKCE verifier, which expires `PKCE_CODE_CHALLENGE_TIMEOUT`
  seconds after the login started.

### Browser binding (login CSRF)

Every login carries a `state` value, and the login start records it
against the browser that started it. The callback only honours an
authorization response whose echoed `state` was recorded for the
browser it arrives in, so an attacker cannot replay a response
captured in one browser into another to log a victim into the
attacker's account (RFC 9700 §4.7).

The browser is identified by a random, `HttpOnly` session cookie
(`oidc_login_browser_form_post` or `oidc_login_browser_query`, one per
response mode). The first login start sets it and later starts reuse
it unchanged. The recorded logins are kept in Django's cache.

- A browser can have up to six pending logins per response mode, in
  any mix of tabs and configured providers, and each one completes
  independently. A start beyond six is refused with a "too many
  sign-ins in progress" page, and the six pending logins are kept.
  A pending login expires 30 minutes after it starts. A login that
  succeeds or fails frees its place at once. A login waiting on the
  username form keeps its place for as long as the form can be
  submitted, then frees it.
- Two logins started at the same moment from a browser that has no
  identifier cookie yet cannot be told apart from two browsers. The
  one whose response the browser stores last completes; the other
  fails once, and retrying it succeeds.
- **`ENFORCE_BROWSER_BINDING`** (`bool`, default `True`), per auth
  server. Set it to `False` only for deployments whose logins do not
  start at this application's login endpoint, such as IdP-initiated
  logins from the provider's own portal. Those logins can never carry
  the cookie, so the callback would always reject them.
- With `RESPONSE_MODE=form_post` the IdP delivers the response as a
  cross-site POST, so the cookie carries `SameSite=None; Secure` and
  the deployment must run over HTTPS. `query` mode uses
  `SameSite=Lax`, with `Secure` set when Django sees the request as
  HTTPS. A deployment that terminates TLS at a proxy needs Django's
  `SECURE_PROXY_SSL_HEADER` configured, and the proxy sending the
  matching header, for Django to see HTTPS.
- The default cache must be shared by every worker process and
  support an atomic `add`: Redis, Memcached or the database cache.
  Local-memory caching works for a single process only. With binding
  enforced, the dummy and file-based caches fail at startup with
  `ImproperlyConfigured`. Size the cache so it does not evict entries
  younger than 30 minutes, as the PKCE and `next=` handling already
  require; an evicted entry fails that login once. On the database
  cache, starts racing for a slot whose entry just expired can
  briefly let a seventh login in.
- The login endpoint is unauthenticated and writes cache entries per
  start, so rate-limit it as you would any unauthenticated endpoint.
- Logins in flight when this feature is first deployed predate the
  cookie, so the callback rejects them; retrying the login recovers.

### SSO cookie security

The `SSO` cookie emitted on successful authentication honours these keys:

- **`SSO_COOKIE_SECURE`** (`bool | None`, default `None`). When `None`, the
  Secure flag falls back to `settings.SESSION_COOKIE_SECURE`. Set this to
  `True` to force Secure on regardless of the Django session setting, or
  `False` to force it off. Production deployments should either set
  `SESSION_COOKIE_SECURE=True` (recommended — applies across session/CSRF/SSO
  cookies) or set `SSO_COOKIE_SECURE=True` explicitly.
- **`SSO_COOKIE_SAMESITE`** (`str`, default `"Lax"`). One of `"Strict"`,
  `"Lax"`, or `"None"`. `"Lax"` is the right default for the standard
  redirect-callback flow. Federated or iframe-embedded OIDC deployments must
  use `"None"` + `Secure=True` — the viewset refuses to start with
  `SameSite="None"` while Secure is falsy (Django/browsers reject such
  cookies anyway).
- **`SSO_COOKIE_HTTPONLY`** (`bool`, default `True`). Leave on unless you
  have a specific reason to expose the cookie to JavaScript.
- **`SSO_COOKIE_PATH`** (`str`, default `"/"`).
- **`SSO_COOKIE_DOMAIN`** (`str | None`, default `"localhost"`). A provider in
  `OPENID_CONNECT_AUTH_SERVERS` can set its own `SSO_COOKIE_DOMAIN`, which
  wins over this one for logins and logouts through that provider, including
  `None` for a host-only cookie. Set it when one install serves clients on
  different parent domains, so each client's browser receives the cookie its
  login set. That provider's `REDIRECT_URI` and its `logout` route in
  `oidc.urls` must be served from a host under its domain (the same host,
  for `None`), or browsers ignore the cookie change without an error. A
  viewset subclass that sets or deletes the cookie itself should take its
  domain from `sso_cookie_domain(auth_server)`, and one that calls
  `generate_successful_response` must pass `auth_server`. Logout deletes the
  cookie on that provider's domain only, so keep provider domains from
  overlapping each other or the global one. After changing a provider's
  domain, cookies set on the old one survive logout until they expire.

The cookie's JWT carries `iat` and `exp` claims: the token expires
`SSO_COOKIE_MAX_AGE` seconds after it is minted, or after 7 days when
`SSO_COOKIE_MAX_AGE` is not set. Tokens minted by older releases have
no `exp` and are rejected; their holders are sent through the OIDC
login flow once more after upgrading.

`JWT_SECRET_KEY` is required for the SSO features: minting the cookie and
verifying it with `authenticate_sso` both raise `ImproperlyConfigured`
when it is missing or empty. Invalid tokens (bad signature, malformed
value, expired) are an authentication miss — `authenticate_sso` returns
`None` rather than raising.

Future work: once `Secure=True` is enforced cohort-wide, the cookie name
can migrate to `__Secure-SSO` for browser-enforced guarantees.

### Credentials in error reports

The token exchange, `authenticate_sso`, the viewsets' token-handling methods
and the admin user search hide their local variables, and those of every
function they call, from Django error reports. The viewsets also mask every POSTed value. A subclass that
sets its own `renderer_classes` should render HTML with
`oidc.renderers.SensitiveTemplateHTMLRenderer`. Django renders the username
form after the view returns, and a plain `TemplateHTMLRenderer` lets an error
report show the sign-in data the form carries. Sentry reads frame locals
itself and ignores these markers, so hosts that use Sentry need their own
scrubbing.

Sentry also sends the request URL, the query string, most request
headers and the POST body. Both SDK lines do this by default. Thus a
Sentry event from a step-up callback holds the `code` and the `state`, a
`form_post` callback holds them in the body, and a request with a step-up
grant header, such as `X-Step-Up-Grant`, holds the grant. Remove them in a
`before_send` hook: `request.url`, `request.query_string`, `request.data`
and the grant header in `request.headers`. `oidc.error_report_redaction`
has `redact_uri` and `redact_text`, which you can use in that hook.
Sentry's Redis integration records each cache command, with its key, in
a breadcrumb and a span. The step-up cache key holds a hash of the state,
not the state. But login stores its state under `oidc:state:<state>`, and
its nonce under the nonce itself. Remove these values from the keys in
`breadcrumbs` and in spans.

On sentry-sdk 2.x, keep `send_default_pii` off. With
`send_default_pii=True`, the Redis breadcrumb also holds the cached value,
and the step-up record holds the PKCE verifier and the nonce. To stop the
POST body, you can also set `max_request_body_size="never"`. Sentry 2.x
does not pass performance traces to `before_send`. If tracing is on, also
give the hook as `before_send_transaction`, because a trace of the callback
holds the same query string.

sentry-sdk 3.x removes `send_default_pii`. The `data_collection` option
replaces it. Its defaults collect more than `send_default_pii=False` did:
they record each cached value and the HTTP request bodies, and they do not
scrub the local variables of a frame. Set these `data_collection` keys:

```python
sentry_sdk.init(
    ...,
    data_collection={
        # No HTTP request or response bodies.
        "http_bodies": [],
        # No cache values and no SQL parameters.
        "database_query_data": False,
        # No local variables in stack frames.
        "stack_frame_variables": False,
    },
)
```

Sentry 3.x removes `before_send_transaction`. If tracing is on, remove the
query string and the state from span data in a `before_send_span` hook.

A provider that returns to a callback with GET puts the authorization code
and the state in the query. When an error escapes the callback, for example
from a step-up hook, Django's report shows them in the request URL, the GET
parameters, `QUERY_STRING` and every request in the traceback. Set both of
these to hide them:

```python
DEFAULT_EXCEPTION_REPORTER = "oidc.error_reports.CallbackExceptionReporter"
DEFAULT_EXCEPTION_REPORTER_FILTER = (
    "oidc.error_reports.CallbackExceptionReporterFilter"
)
```

They replace the values of `code`, `state`, `id_token`, `oidc_id_token`,
`access_token`, `refresh_token`, `code_verifier`, `nonce`, `grant`,
`client_secret`, `session_state`, `sid`, `id_token_hint` and
`login_continuation` in those fields and in the POST parameters. They also replace the CSRF form field `csrfmiddlewaretoken`
there, because it gives the CSRF secret. They also hide a parameter whose
value holds a query with one of these names, such as
`next=%2Fcb%3Fcode%3D...`. A name after `#` or `;` also counts, such as in
a fragment or in an HTML URL, where `&` is `&amp;`. They also replace them
in each `META` value and request header that holds the URL or the query,
such as `REQUEST_URI`, `X-Original-URI` or `Referer`. They do this only
when `DEBUG` is off. They also hide each cookie
value, the `SSO` header, which holds the library's bearer token, the
`CSRF_COOKIE` value in `META` and each header whose name contains `GRANT`,
such as `X-Step-Up-Grant`. The report shows only the cookie names. A local
that holds `request.COOKIES` also shows only the names. An error message
can quote the callback URL. Thus they also apply these rules to the text of
the error, of its notes and of each cause. A local that holds an error
shows as its type and its redacted text, such as `RuntimeError('...')`.

The settings apply to every error report of the application, not only to
the callback. Each report thus hides the values of these parameters on
every page, for example `state` in `/orders?state=pending`. In the
traceback variables, they hide each variable with one of these names,
except `csrfmiddlewaretoken`, in every frame of the traceback. This
includes the frames of Django and of each library. A local
such as an HTTP status `code` or an order `state` is thus hidden too.
They also hide the value of each key with one
of these names, and of the session cookie, the CSRF cookie and `SSO`. They
do this in a dict, in another mapping such as `request.headers`, in a
`QueryDict`, or in a `(name, value)` pair. A key or a first item that is
text or bytes gets the rule for text, so a URL there shows without its
credentials. They do this also in sets, in dict views such as
`request.META.items()`, in named tuples such as a `urlsplit` result, in a
redirect response, and in text or bytes that hold a URL or a query. A
sequence of another type, such as a `deque` or a form's `ErrorList`, shows
as a list of its redacted items with the type, such as
`<ErrorList: [...]>`. These show only their type: a DRF serializer, whose
repr shows the request data, a dict values view, a mapping that cannot be
read, and a value that the filter cannot read.

When the first item of a pair, or a key, holds a secret, the filter also
hides the value. Thus the result of `build_step_up_url` shows neither the
state in the URL nor the state that follows it. The filter cannot identify a
bare token held under an unrecognized name. If your view assigns the state
with `url, flow = build_step_up_url(...)`, use `@sensitive_variables("flow")`
on that view. Apply the same approach to a grant held under a name such as
`step_up_grant`. The start view in
[Add a step-up callback](#add-a-step-up-callback) does so.

In the settings section, the filter looks into each mapping as Django
looks into a dict. Thus a key such as `CLIENT_SECRET` is hidden also in a
`MappingProxyType`.

The filter looks three levels deep into dicts, other mappings, lists,
tuples, pairs and other sequences. A deeper container shows only its type.
The filter does not look into other objects, such as a template `Context`
or an instance of an application class. The report shows their repr as
Django shows it.

The filter also does not find a credential in these shapes:

- a name in another case, such as `CODE` or `Code`. Names are compared
  exactly.

- the text of a cookie header in a variable, such as
  `"sessionid=...; csrftoken=..."`
- JSON text, such as `{"code": "..."}` or the text of a token response
- the text of a header in a variable, such as
  `"Authorization: Bearer ..."`
- a header name spelled with `_` in a dict key, such as `x_step_up_grant`.
  The filter hides `X-Step-Up-Grant` and `HTTP_X_STEP_UP_GRANT`.
- a pair in a subclass of `tuple` that is not a namedtuple
- a key that is a tuple, such as `("code",)`
- text that is percent-encoded more than three times
- a dataclass or another object, as the paragraph above says

Decorate each function that keeps such a value with
`sensitive_variables`.

They also hide the value of a request header there, if Django hides its
`META` name. The key can be the `META` name, such as
`HTTP_X_STEP_UP_TOKEN`, or the `request.headers` name, such as
`X-Step-Up-Token`, `Authorization` or `Cookie`. A `request.headers` name
has this case: each part starts with a capital letter or a digit, and parts
are joined with `-`. Thus a key such as `Author` or `Keys` is also a header
name, and Django's rule hides its value. The filter hides these headers in
any case, also when a project changes Django's rule: `Authorization`,
`Proxy-Authorization`, `Cookie`, `SSO`, `X-Step-Up-Token` and each header
whose name contains `GRANT`. Thus `authorization` and `cookie` are hidden,
but `author` and `keycloak` are not. They also hide the value of an
upper-case key that Django hides in its settings table, such as
`CLIENT_SECRET` in a server's settings. Other keys show their values, such
as `auth_server`, `author`, `keycloak`, `page`, `scope`, `CLIENT_ID` or
`ISSUER`.

The `oidc.W008` system check warns when step-up is configured and a
setting does not name one of these classes or a subclass of it.
A `reporter_class` that you set on `AdminEmailHandler` in `LOGGING`
replaces `DEFAULT_EXCEPTION_REPORTER` for that handler.

### Forwarding query parameters to the authorization endpoint

The login viewset forwards browser query parameters to the configured
authorization endpoint only if they appear in a deployment-defined
allowlist on the relevant auth server. The default is an empty list,
so no browser query parameters reach the IdP unless explicitly
opted in.

```python
OPENID_CONNECT_AUTH_SERVERS = {
    "microsoft": {
        ...,
        "LOGIN_QUERY_PARAM_ALLOWLIST": [
            "prompt",
            "ui_locales",
            "acr_values",
            "login_hint",
        ],
    }
}
```

`next` is consumed by ona-oidc for redirect-after-auth caching and is
never forwarded, regardless of allowlist. The client-side
`RESERVED_AUTHORIZE_PARAMS` filter (covering OIDC params ona-oidc
generates plus JAR / SIOP request-object hooks) applies as a second
boundary for any programmatic caller of `OpenIDClient.login()`.

Two encoding details worth knowing:

- If a caller repeats a key (e.g. `?prompt=login&prompt=consent`),
  only the last value is forwarded. Most IdPs would resolve the
  duplicate the same way, but if you need to send multiple values for
  one key, encode them into a single value at the caller.
- Whitespace and other reserved characters in forwarded values are
  percent-encoded (e.g. spaces → `%20`, not `+`). Both forms are
  spec-equivalent in URL query strings; ona-oidc picks `%20` for
  log readability.

### Validating the post-authentication redirect target (`next`)

The viewset only accepts a `next` query parameter that points at a
relative path or a host explicitly trusted in
`OPENID_CONNECT_AUTH_SERVERS[<server>]["LOGIN_REDIRECT_ALLOWED_HOSTS"]`.
The current request's own host is always trusted, so same-origin
deployments need no extra config. Unsafe values are dropped (logged at
WARNING) and the post-auth redirect falls back to the configured
`OPENID_CONNECT_VIEWSET_CONFIG["REDIRECT_AFTER_AUTH"]`.

```python
OPENID_CONNECT_AUTH_SERVERS = {
    "microsoft": {
        ...,
        "LOGIN_REDIRECT_ALLOWED_HOSTS": ["spa.example.com"],
    }
}
```

Validation runs Django's `url_has_allowed_host_and_scheme`, so
`javascript:` / `data:` schemes and protocol-relative `//evil` URLs
are rejected. Under HTTPS, `http://` redirects are also rejected.

`next` is honored regardless of `USE_NONCES`. When the caller supplies
`next`, ona-oidc allocates a nonce and caches the validated redirect
target under it for the duration of the auth round-trip; the callback
restores the value from cache and uses it as the post-auth redirect.
With `USE_NONCES=False` the nonce is still emitted purely as the cache
key — no IdP-side nonce verification is performed.

4. (Optional) If you'd like to use the default OpenID Connect Viewset register the urls located in `oidc.urls`.

```python
# urls.py file

...
from django.conf.urls import include, url

urlpatterns = [
    ...,
    url(r"^", include("oidc.urls")),
    ...,
]
...

```

## Import User (Optional)

The `ona-oidc` package includes an optional import user feature that allows administrators to search and import users from an external OIDC provider through the Django admin interface. This feature is useful for organizations that want to create users based on data from their identity provider.

### Configuration

To enable the import user feature, add the `OPENID_IMPORT_USER` setting to your Django settings:

```python
OPENID_IMPORT_USER = {
    "ENABLED": True,  # Set to False to disable the feature
    "TOKEN_ENDPOINT": "https://idp.example.com/oauth/token",  # OAuth2 token endpoint
    "SEARCH_ENDPOINT": "https://idp.example.com/users",  # User search API endpoint
    "CLIENT_ID": "your_client_id",  # OAuth2 client ID
    "CLIENT_SECRET": "your_client_secret",  # OAuth2 client secret
    "SCOPE": "users.read",  # OAuth2 scope for user search
    "QUERY_PARAM": "q",  # Query parameter name for search
    "MAP_CLAIM_TO_MODEL": {  # Maps identity provider claims to user model fields
        "email": "email",
        "given_name": "first_name",
        "family_name": "last_name",
        "preferred_username": "username",
    },
    "SEARCH_RESULTS_PATH": "data.results",  # Optional: JSON path to user list in response
    "REQUESTS_TIMEOUT": (5, 30),  # Optional: (connect, read) seconds for each request
}
```

### Usage

1. **Access the Feature**: Navigate to Django Admin → Authentication and Authorization → Users → Add user
2. **Search Users**: In the import form, start typing in the search box to find users from your identity provider
3. **Select User**: Click on a suggestion to populate the form fields with data from the identity provider
4. **Complete Import**: Fill in any additional required fields and save the user

## Upgrading

### Login nonces and states have one shape

`login()` now makes its nonce with `oidc.utils.new_token()`, and the ID token
check looks up only a nonce of that shape. A subclass that overrides
`login()` and makes a nonce of another shape, such as a UUID, fails every
login while `USE_NONCES` is on. While it is off, such a subclass loses the
`next` redirect that it stores under the nonce. Make the nonce with
`new_token()`.

The callback also looks up the PKCE verifier only for a `state` of that
shape. With `USE_PKCE` on, a login whose `state` has another shape fails.

### The token, JWKS and userinfo requests follow no redirect

A 3xx answer from the token endpoint now fails the login, as an error
status does. Before, `requests` followed it, and a 307 or 308 sent the
code, the PKCE verifier and the client secret again to the new location.
The JWKS and userinfo requests also follow no redirect now. Set each
endpoint to its final URL.

### New system check warnings

The step-up system checks `oidc.E003`, `oidc.W001`, `oidc.W002` and
`oidc.W004` to `oidc.W013` are new. They run only when a server has a
`STEP_UP` block, so a deployment with no such block gets no new warning.
A deployment that adds a block and runs
`manage.py check --fail-level WARNING` fails on these warnings. Fix the
setting, or silence the warning after you read its hint.

### A `STEP_UP` block checks some login settings

When a server gets a `STEP_UP` block, `oidc.E003` also checks the login
settings that step-up reads. Django runs this check at `manage.py check`,
`runserver` and `migrate`, but not when a server such as gunicorn starts.
`build_step_up_url` also refuses each bad value, with `ValueError`:
- `ISSUER` must be set. Login without step-up only warns when it is not.
- `CLIENT_ID`, `CLIENT_SECRET` and `SCOPE` must be valid text.
- Each time in `REQUESTS_TIMEOUT` must be at most 300 seconds.
- `TOKEN_ENDPOINT` and `JWKS_ENDPOINT` must be absolute https URLs. http is
  accepted only on a loopback host.
- `PKCE_CODE_VERIFIER_LENGTH` must be from 43 to 128.
- The `AUTHORIZATION_ENDPOINT` query must not hold a reserved name.

Fix these settings before you add the block.

### `login()` drops reserved names from the endpoint query

`login()` keeps a query in `AUTHORIZATION_ENDPOINT`, but drops a parameter
with the name of a login parameter, or of a reserved one such as
`code_challenge` that login does not send. A login parameter is one that
`login()` sends. These are the parameters it makes, such as `state`, and
the `extra_params` it gets. The login view passes the browser parameters
that `LOGIN_QUERY_PARAM_ALLOWLIST` allows as `extra_params`. So when the
allowlist has `prompt`, a `prompt` from the browser replaces a `prompt` in
the endpoint. To send a reserved parameter, use the setting that controls
it, such as `USE_PKCE`.

### The login binding is in `oidc.login_binding`

The login binding code moved from `oidc.client` to `oidc.login_binding`.
Imports of its public names from `oidc.client` still work. The private
names, such as `_state_digest` and `_login_binding_key`, are only in
`oidc.login_binding` now. The binding code reads the cache of
`oidc.login_binding`, so a test that patches `oidc.client.cache` no longer
changes it. Patch `oidc.login_binding.cache` instead.

### The PKCE helpers are public

`OpenIDClient._generate_pkce_code_verifier` and
`_generate_pkce_code_challenge` are now `generate_pkce_code_verifier` and
`generate_pkce_code_challenge`. The old names still work, and a later
release removes them. Each call to an old name gives a
`DeprecationWarning`. ona-oidc calls only the new names, so an override of
an old name is no longer called. Rename such overrides.

### Users created by 2.10.0 and earlier have a usable empty password

ona-oidc 2.10.0 and earlier created SSO users with an empty password. Django treats an empty password as usable, so those users can set a local password through the password reset flow. Later releases give new SSO users an unusable password. Existing users keep the empty one.

To remove it, run this once in your project, for example in a data migration:

```python
from django.contrib.auth import get_user_model

for user in get_user_model().objects.filter(password="").iterator():
    user.set_unusable_password()
    user.save(update_fields=["password"])
```

ona-oidc does not record which users it created, so this changes every user with an empty password. Check first that your project doesn't create users without a password and then rely on the reset email to let them set one, as an invitation flow might. Those users would stop receiving reset emails.
