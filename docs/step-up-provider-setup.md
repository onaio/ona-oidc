# Identity provider setup for step-up

This guide is for administrators of an OpenID Connect provider. It tells how
to make a step-up request ask for a second factor, such as a one-time code. It
also tells which claims the ID token must carry.

It covers Keycloak, WSO2 Identity Server, Azure AD B2C and Microsoft Entra ID.
The relying-party values go in the `STEP_UP` block of the auth server in
`OPENID_CONNECT_AUTH_SERVERS`. The README's
[Step-up authentication](../README.md#step-up-authentication) section lists
them.

## The request

A step-up is an authorization code request with S256 PKCE, `state` and
`nonce`. It uses the auth server's `SCOPE` and the step-up `REDIRECT_URI`. It
also sends these parameters:

- `response_mode=query`, because the callback takes a GET request.
- `max_age`, from `STEP_UP["MAX_AGE"]`. The default `0` asks the provider to
  authenticate the user again.
- `claims`, which asks for `auth_time` as an essential ID token claim. Some
  providers omit `auth_time` when `max_age` is `0`. The query of the
  configured `AUTHORIZATION_ENDPOINT` can have a `claims` parameter that
  holds a JSON object. Step-up then keeps the claims in it, and adds
  `auth_time` to its `id_token` member. The `claims` parameter must occur
  only once, in lower case. Its `id_token` member, if any, must be an object.
  When it asks for a value of `CLAIM`, with `value` or `values`,
  `SATISFIED_BY` must hold each value. The `oidc.E003` system check refuses
  other forms.
- `acr_values`, only when `CLAIM` is `acr`. It holds the `SATISFIED_BY`
  values, separated by spaces.
- `prompt`, only when `PROMPT` is set.

The query of the configured `AUTHORIZATION_ENDPOINT` can keep other
parameters, such as the B2C user flow `p`. It must not set `client_id`,
`redirect_uri`, `scope`, `response_type`, `response_mode`, `state`, `nonce`,
`code_challenge`, `code_challenge_method`, `prompt`, `max_age`, `acr_values`,
`id_token_hint`, `request`, `request_uri`, `registration`, `client_metadata`
or `client_metadata_uri`. The `oidc.E003` system check and
`build_step_up_url` refuse such a query. Step-up merges a `claims` parameter,
as this section tells.

## The token

The library reads only the ID token. It does not call the userinfo endpoint.
The callback accepts the token only when all of these conditions are true:

- The `CLAIM` claim holds one of the `SATISFIED_BY` values. For a list claim,
  one member is enough. The comparison is case-sensitive.
- The callback arrives within `STATE_TTL_SECONDS` of the start of the
  step-up request. The default is 300 seconds. A later callback fails with
  `state_unknown`. Set a longer time when a factor, such as a code sent by
  email, can take longer.
- `auth_time` is not older than `MAX_AUTH_AGE_SECONDS`. The default is 300
  seconds.
- `auth_time` is not more than 30 seconds after the time of this server. A
  later `auth_time` fails with `auth_time_stale`. A provider clock that runs
  ahead by more than 30 seconds fails each step-up with `exchange_failed`,
  because the ID token check refuses the token first. Keep the clocks of
  the server and the provider correct.
- `auth_time` is after the second in which the step-up request started.
  A sign-in in that same second is a reused session. `AUTH_TIME_SKEW_SECONDS`
  allows for a slow provider clock. The default is 0.
- The subject claim matches the signed-in user. By default, it is the claim
  that `MAP_CLAIM_TO_MODEL` maps onto the `email` field, for example `upn`, or
  else `email` and `emails`. `SUBJECT_CLAIM` and `SUBJECT_FIELD` set a
  different claim and user field. With only one of them, step-up finds the
  other through `MAP_CLAIM_TO_MODEL`, or else uses the same name. The README
  row for these settings gives the rules.
- When the user field is a UUID, the claim holds the canonical text of the
  UUID: lower case, with hyphens. Step-up refuses other forms, such as upper
  case.
- For a subject that compares an address, the `email` claim is the matched
  address, and `email_verified` is `true` or the string `"true"`. The string
  can be in any case, and can have spaces at the start or the end. A subject
  compares an address when its claim is `email` or `emails`, or when another
  claim, such as `upn`, is read into the `email` field. `email_verified`
  covers only the `email` claim. Thus a match in `upn` passes only when the
  `email` claim holds the same address.
- When `sub` or `oid` is read into the `email` field, the server's
  `CHECK_EMAIL_VERIFIED` and `REQUIRE_VERIFIED_EMAIL` apply, as they do for
  login.

Most wrong configurations block the user. Two opt-outs remove a condition:

- `REQUIRE_VERIFIED_EMAIL: False` removes the email condition. Step-up then
  applies the server's `CHECK_EMAIL_VERIFIED` and `REQUIRE_VERIFIED_EMAIL`,
  which are off by default. With the defaults, no check covers the address.
  A provider account that holds the user's address without proof then passes
  step-up with its own factor. When the server checks, step-up refuses a
  token with `email_verified` if the matched address is not the `email`
  claim. `CHECK_EMAIL_VERIFIED` alone passes a token with no
  `email_verified` claim. The `oidc.W006` system check warns unless the
  server sets `REQUIRE_VERIFIED_EMAIL`.
- `REQUIRE_AUTH_TIME: False` accepts a token with no `auth_time`, or with a
  null `auth_time`. A token with an `auth_time` still gets every `auth_time`
  check. For a
  token with no `auth_time`, step-up cannot tell when the user signed in. The
  browser can change `max_age` and `prompt` in the request. Thus freshness
  depends only on the policy of the provider. That policy must force a new
  sign-in with the factor at each step-up. If the provider uses the earlier
  session and does not ask for a factor, the user passes with no new factor.
  The `oidc.W009` system check warns about this opt-out.

## Provider tasks

Do these tasks for each provider:

1. Let the client use the authorization code flow with S256 PKCE.
2. Add the step-up `REDIRECT_URI` to the allowed redirect URIs of the client.
3. Make each step-up request ask for the second factor. The sections below
   tell how.
4. Put the assurance claim, `auth_time` and the subject claim in the ID token.
5. Set the auth server's `SCOPE` to get the subject claim, for example
   `openid email`. The default scope is `openid` only. For B2C, keep
   `openid`, as its section tells.
6. Put `email_verified` in the ID token. If the provider cannot, bind `sub`
   or `oid`, or read about `REQUIRE_VERIFIED_EMAIL` in the README.
7. Set the auth server's `ISSUER` to the `issuer` value of the discovery
   document. Step-up refuses a server with no `ISSUER`. `ISSUER` can also be
   a list. Each issuer sets its own `sub`, `oid` and address. Thus with more
   than one issuer, another issuer can give the user's value to an account
   that it controls. A `sub` or `oid` binding alone does not stop this. This
   also applies to separate step-up auth servers that each have one issuer.
   List only issuers that you trust as much as your own. Or store the issuer
   of each account, and override `expected_subject` to compare the token's
   `iss` with it, as the README tells. The `oidc.W013` system check warns
   when step-up accepts more than one issuer. Silence it when you have done
   one of these.
8. If the client is confidential, set `CLIENT_SECRET`. Step-up always
   exchanges the code at `TOKEN_ENDPOINT`. A login with `RESPONSE_TYPE`
   `id_token` never sends the secret. So a missing or wrong secret first
   shows at the first step-up, as `exchange_failed`.

Do not let a user enrol a new factor during a step-up. An attacker with a
stolen session and the password can enrol their own factor. The step-up then
passes. Each section below tells how to stop this.

---

## Keycloak

Keycloak uses its Level of Authentication (LoA) feature for step-up. Each
factor is in a conditional subflow with a level. The `acr_values` of the
request selects the level. This section needs Keycloak 26.1 or later, because
the flow uses **Condition - sub-flow executed**.

1. On the client's **Advanced** tab, or on the realm's **General** tab, set
   **ACR to LoA Mapping**. For example, map `silver` to `1` and `gold` to
   `2`.
2. Copy the built-in `browser` flow. In the copy, do these steps in the
   `forms` subflow:
   - Put the **Username Password Form** in a conditional subflow. Guard the
     subflow with **Condition - Level of Authentication** at level 1.
   - Add a conditional subflow for level 2. Guard it with **Condition - Level
     of Authentication** at level 2. Set its **Max Age** to `0`.
   - In the level 2 subflow, add a conditional subflow, for example
     `Level 2 OTP`. In it, add **Condition - user configured** and
     **OTP Form**. Set both to Required.
   - In the level 2 subflow, after `Level 2 OTP`, add a conditional subflow,
     for example `Deny without OTP`. In it, add **Condition - sub-flow
     executed** and **Deny access**. Set both to Required.
   - Configure the condition. Set **Flow name** to `Level 2 OTP` and
     **Check result** to `not-executed`.
   - Disable the copied **Conditional 2FA** subflow. Keycloak 26.1 and 26.2
     call it **Conditional OTP**. Otherwise each user with an OTP credential
     gets the OTP step at each login.
3. Bind the copy as the browser flow of the realm, or of the client.

Keep the password in level 1. If no level holds the password, level 1 does
not exist. A request with no `acr_values` then goes to the highest level and
asks for a code each time.

A plain login then asks only for the password. A request with
`acr_values=gold` goes to level 2 and runs the OTP form. The token carries
`acr=gold`.

Relying-party values: `CLAIM: "acr"` and `SATISFIED_BY: ["gold"]`.

Keycloak 26 keeps `acr` as session state. Without `max_age=0`, a later request
for `gold` gets `acr=gold` and no prompt. Keep `MAX_AGE` at `0`. The browser
can remove `max_age` from the request. **Max Age** `0` on the level 2
condition makes Keycloak ask for the code at each request for level 2.

**Make `email_verified` true:** by default, step-up refuses a token whose
`email_verified` is not true. Keycloak sends `false` for these users:

- A user that an administrator created with **Email verified** off.
- A brokered user, when the identity provider has **Trust Email** off.
- A self-registered user, when the realm does not verify email.

Make the claim true for each user who can do a step-up. Use one or more of
these methods:

- In **Users**, open the user. Turn on **Email verified**, then click
  **Save**. Do this only when you know that the user owns the address.
- Make the user verify the address. On the **Details** tab of the user, add
  the **Verify Email** required action. Or, in **Realm settings** >
  **Login**, turn on **Verify email**. Keycloak then asks each user with an
  unverified address to verify it at the next sign-in. Both methods need
  email configured for the realm.
- On each identity provider that verifies addresses, turn on **Trust Email**.
  Keycloak then marks the address of a brokered user as verified. It does
  this for a new user, and at each later login when the sync mode is
  `FORCE`. With another sync mode, an existing user keeps the old value. An
  OIDC identity provider that sends `email_verified` sets the value
  that it sends, which can be `false`.

Then try a step-up as a user whose address is not verified. The step-up must
fail with `email_unverified`.

**Stop enrolment during step-up:** a required OTP form gives a user with no
OTP credential the OTP setup. That user then enrols a new factor and passes
step-up. In the flow above, **Condition - user configured** runs the OTP form
only for a user with an OTP credential. For another user, `Level 2 OTP` does
not run, and **Deny access** stops the step-up. Make users configure OTP
outside this flow, for example in the account console. Then try a step-up as
a user with no OTP credential. Keycloak must deny access.

---

## WSO2 Identity Server

WSO2 puts the names of the authenticators that ran in the `amr` claim. On
WSO2 Identity Server 7.3.0, a sign-in with TOTP gives
`["BasicAuthenticator", "totp"]`. Other versions and authenticators can give
other names. Complete a sign-in with the second factor and read the names
from the decoded ID token. WSO2
sets `acr` only when an adaptive script sets it. Use option A or option B.

**Why WSO2 needs a script:** when WSO2 reuses an SSO session, it sets
`auth_time` to the time of the reuse, not to the time of the sign-in. Thus
the `auth_time` checks of step-up give no protection on WSO2. A browser can
remove `max_age` and `prompt` from the request, or add `prompt=none`. It then
gets a fresh `auth_time` and no new factor. The scripts below close this gap:
`forceAuth` makes WSO2 ask for the factor again, and the script refuses
`prompt=none`. `forceAuth` alone is not enough, because a request with
`prompt=none` still gets a token. We tested both scripts on WSO2 Identity
Server 7.3.0. Keycloak 26.8.2 keeps the real `auth_time`, and does not need
this.

**Option A: ask for the factor at each login.** Make the login flow of the
application two steps:

1. Username and password.
2. One or more second-factor authenticators, for example TOTP, Email OTP or
   SMS OTP.

Add this conditional authentication script:

```js
var onLoginRequest = function (context) {
    executeStep(1, {
        onSuccess: function (context) {
            var prompt = context.request.params.prompt;
            if (prompt && String(prompt[0]) === 'none') {
                fail({'errorCode': 'login_required', 'errorMessage': 'step-up needs user interaction'});
                return;
            }
            executeStep(2, {stepOptions: {forceAuth: 'true'}}, {});
        }
    });
};
```

This script refuses `prompt=none` for every request to this application.
Relying-party values: `CLAIM: "amr"`, and in `SATISFIED_BY` the name of each
second-factor authenticator, as the decoded token gives it. Never list the
password authenticator.

**Option B: ask for the factor only on a step-up.** Keep the two steps. Add
this conditional authentication script. It runs step 2 only for the higher
ACR:

```js
var supportedAcrValues = ['silver', 'gold'];

var onLoginRequest = function (context) {
    var selectedAcr = selectAcrFrom(context, supportedAcrValues) || 'silver';
    context.selectedAcr = selectedAcr;
    executeStep(1, {
        onSuccess: function (context) {
            if (selectAcrFrom(context, ['silver', 'gold']) !== 'gold') {
                return;
            }
            var prompt = context.request.params.prompt;
            if (prompt && String(prompt[0]) === 'none') {
                fail({'errorCode': 'login_required', 'errorMessage': 'step-up needs user interaction'});
                return;
            }
            executeStep(2, {stepOptions: {forceAuth: 'true'}, authenticatorParams: {common: {'enrolUserInAuthenticationFlow': 'false'}}}, {});
        }
    });
};
```

The script must run step 2 each time it selects `gold`. It must not select
`gold` in other cases. A normal sign-in gets `silver` and a password prompt
only. Relying-party values: `CLAIM: "acr"` and `SATISFIED_BY: ["gold"]`.

For both options, also set `PROMPT: "login"`. WSO2 ignores `max_age`, as the
README tells. The browser can remove `prompt` from the request, so the
script is still necessary.

Script notes:

- A callback cannot read the variables of the outer function. Thus the
  callback calls `selectAcrFrom` again.
- Call `fail()` only in a callback. At the top level of the script, `fail()`
  is not defined.
- WSO2 makes a silent request only for the exact value `none`. It refuses
  `none` together with other values, and values that it does not know, such
  as `NONE`. Thus the script checks only the exact value.

**TOTP code reuse:** in our test, WSO2 Identity Server 7.3.0 accepted the
same TOTP code twice in one 30-second window. Keycloak refused the reuse.
Step-up cannot detect a reused code, because the token does not show it.
Users must keep their codes secret.

WSO2 omits `auth_time` for `max_age=0` unless the request asks for it as an
essential claim. The library always asks for it. Make sure that an issued
token has `auth_time`.

**Release `email_verified`:** by default, step-up refuses a token with no
true `email_verified`. WSO2 maps this claim to the local attribute
`http://wso2.org/claims/identity/emailVerified`. Release it to the
application:

1. In the Console, go to **Applications**. Select the application, then open
   its **User Attributes** tab.
2. Under the `email` scope, select **Email** and **Email Verified**. Click
   **Update**.
3. Set the auth server's `SCOPE` to `openid email`. WSO2 releases only the
   attributes of the requested scopes.

Each user also needs the value `true` in this attribute. Email verification
sets it. An example is the account confirmation of self-registration. An
administrator can also set it, for example through the SCIM 2.0 API. If
your users do not have the value, read about `REQUIRE_VERIFIED_EMAIL` in the
README. Decode an ID token, and make sure that it has `email_verified`.

**Stop enrolment during step-up:** by default, WSO2 lets a user with no TOTP
authenticator scan a new QR code during login. The token then names the TOTP
authenticator.
Turn off progressive enrolment:

- On Identity Server 7.3, in the Console, go to **Connections** > **TOTP** >
  **Settings**. Turn off **Enable TOTP progressive enrollment**, then click
  **Update**. This setting applies to all applications of the organization.
- On Identity Server 7.2, the Console has no such setting. Give the
  parameter `enrolUserInAuthenticationFlow: 'false'` to the step that holds
  TOTP, in the conditional authentication script. The option B script above
  does this. For option A, change its `executeStep(2, ...)` call to:

  ```js
  executeStep(2, {stepOptions: {forceAuth: 'true'}, authenticatorParams: {common: {'enrolUserInAuthenticationFlow': 'false'}}}, {});
  ```

- On 5.9 to 7.1, set `enrolUserInAuthenticationFlow = false`
  under `[authentication.authenticator.totp.parameters]` in
  `deployment.toml`. The default is `true`.
- Make sure no adaptive script gives `enrolUserInAuthenticationFlow: true` to
  the authenticator. A script value overrides the settings above.

Do the same for each other step 2 authenticator that lets a user enrol during
login.

---

## Azure AD B2C

The library has no tests with Azure AD B2C. Step-up always sends the
`claims` and `max_age` parameters, and B2C does not document them. Before
you use step-up with B2C, complete a step-up. Make sure that B2C accepts the
request, and that the ID token has the flow name and `auth_time`.

B2C puts the user-flow name in the token, in `tfp` or in `acr`. The name does
not show that MFA ran. A flow with conditional MFA gives the same name with or
without the second factor. Use a flow that gives its name only after MFA.

1. Make a sign-in user flow only for step-up. Set its multifactor
   authentication to **Always on**.
2. Give the flow the same identity providers and application claims as the
   normal sign-in flow. In **Application claims**, select **Email
   Addresses**.
3. Use the same issuer format as the normal sign-in flow. Find which claim
   holds the flow name: `tfp` or `acr`.
4. B2C names the user flow in its endpoint URLs. Add an auth server for the
   step-up flow, with its own endpoints and `STEP_UP` block.

Relying-party values: `CLAIM: "tfp"` or `CLAIM: "acr"`. Set `SATISFIED_BY` to
the flow name. Copy the name from a decoded token, because the case must be
the same.

B2C has no documented `max_age`. Set `PROMPT: "login"` to make the user sign in
again. The browser can remove `prompt=login` from the request. Also, a recent
`auth_time` from B2C does not prove a new sign-in. B2C sets `auth_time` to its
latest authentication attempt, also for a single sign-on (SSO) session. Thus
a token with the flow name and a recent `auth_time` can come from SSO with no
MFA. Turn off SSO for the step-up flow, also when the token has `auth_time`:

- For a user flow, go to **Azure AD B2C** > **User flows**. Open the step-up
  flow, then select **Properties**. Set **Single sign-on configuration** to
  **Suppressed**, then select **Save**. B2C then runs the full user flow each
  time.
- For a custom policy, set `<SingleSignOn Scope="Suppressed" />` in the
  `UserJourneyBehaviors` element of the relying party. Or make the MFA
  technical profile use the `SM-Noop` session technical profile, which has
  the `NoopSSOSessionProvider` handler. B2C then runs the MFA step even when
  an SSO session exists.

Then complete a step-up. Complete a second step-up in the same browser. B2C
must ask for MFA both times. If it does not, do not use the flow for step-up.

Make sure the flow puts `auth_time` in the token. If it does not, set
`REQUIRE_AUTH_TIME: False`. Step-up then cannot check the age of the sign-in.
Only the SSO setting above then makes the sign-in fresh. Do the second
step-up test before you set this opt-out.

B2C sends the address only in the `emails` list, from the **Email
Addresses** application claim of the user flow. The user flow, not the
scope, selects this claim. Thus keep the auth server's `SCOPE` at `openid`.
B2C sends no `email_verified` claim. Thus the default email check refuses
this token with `email_unverified`. Use one of these options:

- Bind `sub`. This is the better option. Set the "Subject (sub) claim"
  token setting of each user flow, the login flow and the step-up flow, to
  `ObjectID`. Go to **User flows** > the flow > **Properties** > **Token
  compatibility settings**. In a custom policy, send `objectId` as `sub`,
  with `<OutputClaim ClaimTypeReferenceId="objectId" PartnerClaimType="sub" />`.
  B2C then sets `sub` to the object ID of the user, which does not change.
  With "Not supported", `sub` does not name the user. Set
  `SUBJECT_CLAIM: "sub"`, and set `SUBJECT_FIELD` to the user field that
  stores it. Login does not store `sub`. Set the field one time, through
  trusted account linking: a sign-in that proves the user owns the local
  account, or a backfill from data that you trust, such as the B2C
  directory. At each later login, compare the `sub` of the token with the
  stored value, and refuse a login that does not match. Change the stored
  value only through an explicit relink that proves the account again. Do
  not write `sub` at each login. Login finds the local user by email
  address, so another B2C account with the same address would replace the
  binding, and its own factor would then pass step-up. The README row for
  these settings gives the rules. Before you bind `sub`, decode the tokens
  of two test users and check that their `sub` values differ.
- Set `REQUIRE_VERIFIED_EMAIL: False`. Do this only when you cannot bind
  `sub`, and only when each B2C flow proves that the user owns the address.
  The server's `CHECK_EMAIL_VERIFIED` does not check the address of a token
  with no `email_verified`, and `REQUIRE_VERIFIED_EMAIL` on the server
  refuses every B2C token. Thus with this opt-out, step-up does not check the
  address. If a flow lets a person add an address without proof, that person
  can pass step-up as the user who owns the address. The `oidc.W006` system
  check warns about this opt-out.

**Stop enrolment during step-up:** with phone or authenticator-app MFA, B2C
lets a user with no method register one during the flow. A user flow cannot
stop this. Use one of these methods:

- Make sure that each active user has a registered method.
- Use email as the method. Make sure that the code goes to an address that
  the account had and that B2C verified before the step-up. A social or phone
  account can have no such address. B2C can then ask the user to
  give and verify an address during the flow. That is also enrolment during
  step-up. Check this for each identity provider of the flow.
- Use a custom policy that refuses users with no registered method.

---

## Microsoft Entra ID

The library has no tests with Entra ID. Before you use step-up with Entra ID,
complete two step-ups and decode each ID token. Make sure that each token has
a new `auth_time`, and that its `acrs` claim holds the configured context, for
example `c1`.

Entra ID does not use `acr_values` for step-up. It uses Conditional Access
authentication contexts:

1. Define an authentication context, for example `c1`.
2. Attach a Conditional Access policy that requires MFA to that context. In
   the policy, go to **Access controls** > **Session** > **Sign-in
   frequency**, and select **Every time**. Before you use sign-in frequency,
   turn off "Remember MFA on trusted devices" in the tenant.
   - Assign the policy to all users who can do a step-up, with no
     exclusions. Set the policy to **On**, not **Report-only**.
   - Entra ID adds `c1` to the token for a user that no policy covers, with
     no MFA. An excluded user, such as an emergency access account, thus
     passes step-up with no factor.
3. The client asks for `c1` in the `acrs` claim, through the `claims` request
   parameter.
4. Microsoft lists `acrs` as an optional claim, and you opt in each token
   type on its own. Step-up reads only the ID token. Thus, in the app
   registration, add `acrs` as an optional claim of the ID token. Decode an
   ID token, and make sure that it has `acrs` as an array.

To ask for `c1`, add an auth server only for step-up. Put a `claims`
parameter in the query of its `AUTHORIZATION_ENDPOINT`, URL-encoded, with this
value:

```json
{"id_token":{"acrs":{"essential":true,"value":"c1"}}}
```

Do not add the query to the endpoint of the login auth server, because login
does not merge a query in the endpoint.

Step-up adds `auth_time` to this `claims` request. Entra ID can ignore
the request for `auth_time`. Thus, in the app registration, add
`auth_time` as an optional claim of the ID token, and decode a token to make
sure that it has `auth_time`. Without `auth_time` in the token, each
step-up fails with `auth_time_absent`.

Set `PROMPT: "login"`. Without a new sign-in, the token has the `auth_time`
of the earlier sign-in, and step-up fails with `auth_time_stale`. Do not set
`REQUIRE_AUTH_TIME: False`. With it, a token with no `auth_time` passes, so
the MFA of the earlier session can satisfy `c1` with no new prompt.

**Every time** has a prompt tolerance of five minutes. If the user completed
MFA in the last five minutes, Entra ID does not ask for MFA again. The new
token can still have a new `auth_time` and `acrs` with `c1`. Thus step-up
cannot see that the user did not give the factor again. Complete a step-up,
then complete a second step-up within five minutes. If Entra ID does not ask
for MFA the second time, this setup does not give a new factor at each
step-up.

Relying-party values: `CLAIM: "acrs"` and `SATISFIED_BY: ["c1"]`. One member
of `acrs` that matches is enough. Step-up sends no `acr_values`, because
`CLAIM` is not `acr`.

Set `ISSUER` to the `issuer` value of the discovery document of your tenant,
`https://login.microsoftonline.com/<tenant ID>/v2.0/.well-known/openid-configuration`.
The value is `https://login.microsoftonline.com/<tenant ID>/v2.0`. Do not use
the URL of the document itself. Do not use the `common` or `organizations`
document. Its `issuer` holds a
`{tenantid}` template. Single-tenant Entra ID, the setup in this section,
needs one issuer. With more than one tenant in `ISSUER`, another tenant can
give the user's `oid`, `sub` or address to an account that it controls. A
binding to `oid` or `sub` does not stop this. Task 7 tells what to do.

Choose the claim that identifies the user. By default, step-up reads
`email`. Do not use it with Entra ID. Microsoft says that the `email` claim
can change, and that an app must not use it for authorization. Entra ID can
also leave it out, or send it for a guest account.

- Bind `oid` with `SUBJECT_CLAIM`, and set `SUBJECT_FIELD` to the user
  field that stores it. `oid` is the same for all apps of the tenant. Entra
  ID sends `oid` only with the `profile` scope. Thus set the auth server's
  `SCOPE` to include `profile`, for example `openid profile`. Without it,
  each step-up fails with `subject_unverifiable`.
- Bind `sub` only when the step-up auth server uses the app registration of
  login. Entra ID gives each app registration a different `sub` for the same
  user. With another app registration, each step-up fails with
  `subject_mismatch`.

Login does not store `oid` or `sub`. Set the user field one time, through
trusted account linking: a sign-in that proves the user owns the local
account, or a backfill from data that you trust, such as the Entra ID
directory. At each later login, compare the value in the token with the
stored value, and refuse a login that does not match. Change the stored
value only through an explicit relink that proves the account again. Do not
write the value at each login. Login finds the local user by email address,
so another account with the same address would replace the binding, and its
own factor would then pass step-up. A user with no value fails each step-up
with `subject_unverifiable`.

Do not bind `preferred_username`. A user or an administrator can change it,
and the `oidc.W007` system check warns about it.

**Stop enrolment during step-up:** when a policy requires MFA, Entra ID asks
a user with no MFA method to register one during that sign-in. An attacker
with a stolen session and the password can thus register their own method,
and the step-up passes. Use one or more of these methods:

- Make sure that each user who can do a step-up has a registered method.
- Add a Conditional Access policy for the user action **Register security
  information**. For example, let users register only from trusted
  locations, or with a Temporary Access Pass.

Then try a step-up as a user with no registered method. Entra ID must not
let that user register a method and pass.

References:

- [Developer guide to Conditional Access authentication context](https://learn.microsoft.com/en-us/entra/identity-platform/developer-guide-conditional-access-authentication-context)
- [Optional claims reference](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference)
- [Sign-in frequency and prompt tolerance](https://learn.microsoft.com/en-us/entra/identity/conditional-access/howto-conditional-access-session-lifetime#prompt-tolerance)

---

## Check the setup

Get the discovery document of the provider. Make sure that `issuer`, the
endpoints and `jwks_uri` are the values in your settings. The command needs
`jq`:

```sh
# Replace this URL with the discovery URL of your provider.
curl -s 'https://provider.example/.well-known/openid-configuration' \
  | jq '{issuer, authorization_endpoint, token_endpoint, jwks_uri, claims_supported}'
```

Do not rely on `claims_supported`. A provider can leave the assurance claim
out of it, and a listed claim does not prove that the token carries it.
Complete one step-up and decode the ID token. Make sure that the token has
these items:

- The expected `CLAIM` value.
- A recent `auth_time`.
- The subject claim, and `email_verified` for a subject that compares an
  address.

Then try a step-up as a test user with no second factor. The step-up must
fail.

Decode only the token of a test user. To get the token, use a development
setup that logs the ID token, or the test tools of the provider. Do not
paste a token of a real user into a website, and do not log tokens in
production.
