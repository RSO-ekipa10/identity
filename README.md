# identity

The identity provider of **Chance**: Keycloak 26 with the realm `chance`. Users log in here, and every service
checks the tokens it issues. A user may be a member of several organizations (tenants), and a token carries exactly
one of them: the web app signs in with the scope `chance-organization:<alias>`, and the token's `organization` claim
holds that organization (its alias is the tenant id) with the user's group there, `/tenant-admin` or `/trader`
(`organization.<alias>.groups`), next to the audience `chance`. `platform-admin` stays a realm role
(`realm_access.roles`); no tenant role is a realm role any more (token contract v2). The tenants service keeps the
organizations, members and groups in step through Keycloak's Admin REST API; payments, markets and the market maker
get service tokens of their own without admin rights, which the other services accept like any token of the realm.

## What this repository holds

| Path | What |
|---|---|
| [`realm/chance-realm.json`](realm/chance-realm.json) | The realm, imported on the first start; secrets are `${...}` placeholders filled from the environment |
| [`Dockerfile`](Dockerfile) | Optimized Keycloak image (build options baked in at build time) with the realm file and the login theme |
| [`themes/chance/`](themes/chance/) | Login theme of the realm: Keycloak's `keycloak.v2` with an organization picker of its own, which shows each organization by its readable name and marks a suspended one, and with *Sign out from other devices* ticked |
| [`docker-entrypoint.sh`](docker-entrypoint.sh) | Refuses to start while a setting is missing, so no placeholder can stay in the realm |
| [`src/realm-check.ts`](src/realm-check.ts) | Static checks of the realm file, run by the unit tests |
| [`helm/`](helm/) | Chart with dev and prod values and a `helm test` smoke test |
| [`compose.yaml`](compose.yaml) | Keycloak with its PostgreSQL and a mail catcher (Mailpit), for a development machine and the integration tests |

## The realm

| Item | Setting |
|---|---|
| Organizations | On: one organization per tenant, its alias is the tenant id; a user may be a member of several |
| Organization groups | `tenant-admin` (runs the tenant, does not trade) and `trader` in every organization; the tenants service creates them and moves members between them. The groups hold **no role mappings**: Keycloak would copy them into `realm_access` for every organization of the user, so a role of one organization would show up in a token for another |
| Realm roles | `platform-admin` (creates tenants). `tenant-admin` and `trader` are retired: no service reads them, and the realm check refuses them as default roles, inside a composite and on any user. Nobody has `offline_access`: a password reset does not end offline tokens, so one made with the old password would keep the account's profile open for a month. The file has the role and the client scope of that name only because an import would otherwise give the role to everybody |
| Client scope `chance-organization` | The only scope of our own (`offline_access` is in the file so that nobody gets it, the other built-in ones come from `CreateDefaultClientScopes`): the organization membership mapper (claim `organization`, access and ID token, neither the id nor the attributes) and the organization group membership mapper (access and ID token, group role mappings off). It stands in for the built-in `organization` scope, which an import cannot give the group mapper |
| Client `web` | Public client of the web app: authorization code flow with PKCE (S256) only, redirects and origin only at `CHANCE_WEB_URL`; default scope `chance-organization`, never the built-in `organization`, asked for as `chance-organization:<alias>` so that exactly one organization is in the token; the audience `chance` in the access token; no offline tokens (they would outlive the logout) and no `kc-admin-api` scope |
| Client `tenants` | Confidential service account of the tenants service, client credentials only; admin roles `manage-organizations` and `manage-users` (what the second opens: "Known limitations"); scopes `basic`, `roles` and `kc-admin-api` (since Keycloak 26.8 the Admin REST API answers 401 to a token without it) |
| Client `payments` | Confidential service account of the payments service, client credentials only, for its calls to trading. **No** admin role of any kind and no `kc-admin-api` scope, so the Admin REST API refuses its token; scopes `basic` and `roles` only; an audience mapper puts `chance` into its access token, which is why the other services accept it |
| Client `market-maker`, client `markets` | Confidential service accounts like `payments`: client credentials only, no admin role, no `kc-admin-api`, scopes `basic` and `roles`, an audience mapper for `chance`. Their tokens call trading's internal API (the bot's book and offers; funding a market) |
| Client `tenants-markets` | Confidential service account like `payments`, used by the tenants service only for its calls to the admission endpoint of markets: audience `chance`, no Admin REST API access. The client `tenants` holds the admin roles and carries no audience mapper, so no service accepts its token |
| Token mappers | `web`, `payments`, `market-maker`, `markets` and `tenants-markets` hold exactly one protocol mapper, the audience mapper for `chance` (access token, no client audience); `tenants` holds none; the scope `chance-organization` holds exactly the two organization mappers. A hardcoded role or claim mapper could write `platform-admin` or an organization into a token, so the realm check refuses every other mapper, and any audience mapper on a client whose service account holds admin roles |
| Roles in tokens | *Full scope allowed* is off on every client (Keycloak's default is on, and 26.8 warns that the switch will go). A token carries only the roles mapped for its client, as far as the user has them: `platform-admin` for `web` (`scopeMappings`), the five admin roles above for `tenants` (`clientScopeMappings`), none for the others. With full scope every token would carry the roles of Keycloak's account API and its audience `account`, and each service that is sent a user's token could change that person's profile there. The realm check refuses full scope and any other mapping |
| First platform admin | The user `PLATFORM_ADMIN_USERNAME` with the address `PLATFORM_ADMIN_EMAIL`, imported as verified, the name `Platform Admin` and a temporary password. Its first login asks for a new password and nothing else: no address, no name, no mail, so it works before any mail relay does. The realm check refuses a missing or literal address, an unverified one, an empty name and any further required action |
| Sign-up | Anyone may register (`registrationAllowed`); a client opens the form directly with `prompt=create`. The form belongs to the realm's own flow `chance registration` (`registrationFlow`) and asks for the profile and **no password**: with `verifyEmail` on, the flow's password step only gives the new account the required action `UPDATE_PASSWORD`, which runs after `VERIFY_EMAIL`. Whoever follows the mailed link chooses the password, in any browser, and the session that signed up ends without one. The realm check refuses Keycloak's built-in flow (the file cannot state its steps), a step beside the form, a missing or disabled password step and its option `always_set_password_on_register_form`: a password typed into the form by whoever signed up would still open the account after the owner of the address followed the link |
| E-mail verification | `verifyEmail` is on: Keycloak mails a new address a link, and the token's `email_verified` is `true` only once the link was followed. The tenants service lets only a verified address create an organization. The mail server is the realm's `smtpServer`; its host, port, sender, encryption and login are `${SMTP_...}` placeholders, and the realm check refuses a literal one and any further key. Keycloak sends a mail inside the request, so it waits 3 s for each answer of the relay, not its usual 10 s: ten sign-ups at a relay that hangs would otherwise take all its threads for that long, and nobody could sign in. A relay that is slow with every answer still holds a sign-up for longer. The mail's text is the realm's own (`localizationTexts.en`): it says that the link also sets the password and tells a person who never signed up to leave it alone; the realm check wants the link and that sentence in the plain and in the HTML part |
| Required actions | Listed in full, because a file that lists any replaces Keycloak's defaults. `VERIFY_EMAIL` (priority 50) runs before `UPDATE_PASSWORD` (57), as in Keycloak 26.8.2's defaults, and the realm check holds that order. `UPDATE_EMAIL` is **on**, where Keycloak adds it switched off: the profile forms and the account console then show a user's address read-only, and a change would go through a link mailed to the new address. The image names the feature behind it (`KC_FEATURES=update-email`). `TERMS_AND_CONDITIONS` and `delete_account` stay off |
| A user's own address | Users do not change it; an admin does on request. The link of Keycloak's e-mail change works for whoever follows it, in any browser, and moves the asking account to that address as verified. So the link expires after one second (realm attribute `actionTokenGeneratedByUserLifespan.update-email` = `1`) and the mail to the new address does not carry it: the realm's text says that nothing was changed. The realm check allows only this attribute and `CreateDefaultClientScopes` (a lifetime per kind of link would override the 5 minutes above) and wants `internationalizationEnabled` off, because the realm's mail texts exist in English only |
| Lifetimes | A login page works for 15 minutes (`accessCodeLifespanLogin` 900, Keycloak's default is 30), the page of a required action for 5 (`accessCodeLifespanUserAction` 300) and a link mailed at a user's request for 5 (`actionTokenGeneratedByUserLifespan` 300). The realm check refuses longer ones |
| Password reset | `resetPasswordAllowed` is on: *Forgot Password?* on the login page starts the realm's own flow `chance reset credentials` (`resetCredentialsFlow`), which mails the account's address a link through the same `smtpServer`; the password chosen there replaces the old one. The steps are those of Keycloak's `reset credentials` and one more: once the link was followed, `user-session-limits` with room for one session (`userRealmLimit` 1, *Terminate oldest session*) ends every session the account has. The realm check requires the reset while sign-up is open, these steps in this order and that limit, and refuses any other step or flow |
| Google login | The identity provider `google` (Keycloak's own Google provider) puts a *Google* link on the login page next to the password form. Its client is `${GOOGLE_CLIENT_ID}` with `${GOOGLE_CLIENT_SECRET}`, its scopes are `openid email profile`, and `trustEmail` is on, so an address Google has verified counts as verified here. A login with an address Google has not verified is refused (`filteredByClaim`, `claimFilterName` `email_verified`, `claimFilterValue` `true`). The profile is taken from Google at the first login only (`syncMode` `IMPORT`), and Google's tokens are not kept. A Google user's first login runs the realm's own flow `chance first broker login`, which is also the realm's `firstBrokerLoginFlow` for a provider added later: it links Google to an account that exists only after that account's password and, if it has one, its one-time code ("Google login" below). The realm check allows no second provider, no further config key, no flow of the file under the name of Keycloak's `first broker login`, no `idp-auto-link` step in any flow and no provider mapper but the one of the next row |
| User names | A Google user is named `google.<Google's id of the account>` by the provider's only mapper (`oidc-username-idp-mapper`, template `google.${CLAIM.sub}`, target `LOCAL`), never by what Google calls the person. The user profile is Keycloak's default with one more rule, a pattern that refuses `@` in a user name; the address signs a user in as well (`loginWithEmailAllowed`). So nobody's user name is the name or the address a later Google login of somebody else would look for. The realm check wants the mapper, the pattern, Keycloak's own validations of the user name, and the address and the names required and editable on the sign-up form |
| Security | TLS required for external requests, brute-force protection, passwords of at least 12 characters, access tokens valid for 5 minutes, refresh tokens used once and repeated once at most (`revokeRefreshToken`, `refreshTokenMaxReuse` 1). The repeat is for a renewal whose answer was lost: without it the second try would end what every tab of the browser got from the session. Any further use still does, and the realm check refuses another number |
| Browser login | The realm's own flow `chance browser` (`browserFlow`): the session cookie, a provider, or the user name and the password on one page, then the one-time code of a user who has one. The organization picker runs only in a session that is signed in; its condition is the role `default-roles-chance`, which Keycloak gives every user it creates and the realm file gives the platform admin it imports. The realm check wants this order, one page for the user name and the password, the condition on the organization step, the one-time code after the password and no step it has no rule for |
| Login theme | `chance` (`loginTheme`), in [`themes/chance/`](themes/chance/): every page is Keycloak's `keycloak.v2` but the organization picker, and the box *Sign out from other devices* is ticked where a new password or second factor is set (Keycloak leaves it unticked). The picker lists an organization by the attribute `displayName` that the tenants service writes (the organization's name and alias stay the tenant id, which lookups and tokens use) and by its tenant id where the attribute is missing, and it marks one whose attribute `status` is `suspended` with *(suspended)* in red. A suspended organization stays selectable (ADR-066): its members still read and withdraw, and the services refuse its changes |

The realm check accepts no client beyond the ones in this table: one nobody reviewed could hold any flow, scope or
mapper.

The organization comes after the password. While organizations are on, Keycloak's own browser flow asks for the user
name alone, and the page after it lists that user's organizations and, by showing the register link only for an
unknown name, tells whether an account exists. In `chance browser` every user name gets the same page until the
password is right. Keycloak 26.8.2 cannot ask for the organization in the same login as the password (its
organization step does nothing for a user who is not signed in yet), so the first token of a member of several
organizations names none; a member of one gets it in the first token. A client that needs the organization asks once
more in the signed-in session, which takes no password: the scope `chance-organization` is answered with the picker,
`chance-organization:<alias>` with a code and no page.

## Configuration

The image does not start without these settings (`docker-entrypoint.sh`). In Kubernetes the non-secret ones come from
the chart's ConfigMap and the secret ones from the Secret `identity-env` (organization secret `IDENTITY_ENV`).

| Variable | Secret | Meaning |
|---|---|---|
| `KC_DB_URL` | no | JDBC URL of Keycloak's own database, e.g. `jdbc:postgresql://postgres:5432/keycloak` |
| `KC_DB_USERNAME`, `KC_DB_PASSWORD` | **yes** | Its login |
| `KC_DB_POOL_MAX_SIZE`, `KC_HTTP_POOL_MAX_THREADS` | no | Optional; the chart sets `15` and `10`. Connections to the database, below the 20 of the role `keycloak` in the chart of `database` (Keycloak's own maximum is 100, and the ones over the limit are refused), and requests at a time, fewer than the connections, because each holds one while it hashes a password. A wave of sign-ins then waits instead of failing, and the readiness probe, which needs a thread too, waits with it for up to 10 s |
| `KC_HOSTNAME` | no | Public address as the browser sees it; also the issuer of every token |
| `KC_BOOTSTRAP_ADMIN_USERNAME`, `KC_BOOTSTRAP_ADMIN_PASSWORD` | **yes** | Temporary admin of the master realm, used only when the master realm is created |
| `CHANCE_WEB_URL` | no | Where the web app runs (redirect URIs and web origin of the client `web`) |
| `TENANTS_CLIENT_SECRET` | **yes** | Secret of the client `tenants` (the same value as the tenants service's `KEYCLOAK_CLIENT_SECRET`) |
| `PAYMENTS_CLIENT_SECRET` | **yes** | Secret of the client `payments` (the same value as the payments service's `KEYCLOAK_CLIENT_SECRET`) |
| `MARKET_MAKER_CLIENT_SECRET` | **yes** | Secret of the client `market-maker` (the same value as the market maker's client secret) |
| `MARKETS_CLIENT_SECRET` | **yes** | Secret of the client `markets` (the same value as the markets service's client secret) |
| `TENANTS_MARKETS_CLIENT_SECRET` | **yes** | Secret of the client `tenants-markets` (the same value as the tenants service's `MARKETS_ADMISSION_CLIENT_SECRET`) |
| `PLATFORM_ADMIN_USERNAME` | no | User name of the first platform admin, without `@` (`platform-admin`). The user profile refuses `@` in every user name, but the import does not apply the profile, so the entrypoint and the chart's schema refuse it here with the profile's pattern `^[^@]+$`. Addresses sign in too: an address as this name would count as taken, and its owner's sign-up would be refused as an existing account |
| `PLATFORM_ADMIN_PASSWORD` | **yes** | Its temporary password; the first login asks for a new one |
| `PLATFORM_ADMIN_EMAIL` | **yes** (a person's address, kept out of the tracked files) | Its e-mail address, the address alone (`platform-admin@example.com`). Imported as verified, so Keycloak never mails it to check it. The real address is a line `PLATFORM_ADMIN_EMAIL=<address>` of the organization secret `IDENTITY_ENV`, never a value in `helm/values-prod.yaml`: the chart keeps the key empty because its schema requires it, and the Deployment lists the Secret after the ConfigMap in `envFrom`, so the Secret's value wins. Without that line Keycloak does not start |
| `SMTP_HOST` | no | Host of the mail relay that sends the verification mails (`mailpit` locally, `smtp.gmail.com` in prod, ADR-068) |
| `SMTP_PORT` | no | Its port: `587` with STARTTLS, `465` with TLS, `1025` for the local Mailpit |
| `SMTP_FROM` | no | Sender of the mails: the address alone, such as `no-reply@example.com`, on a domain the relay may send for (the display name `Chance` is fixed in the realm). In prod the address of the Gmail account: a line `SMTP_FROM=<address>` of `IDENTITY_ENV`, which wins over the empty value of the chart like the admin's address. Without it Keycloak does not start |
| `SMTP_SSL`, `SMTP_STARTTLS` | no | `true` or `false`: TLS from the first byte, or STARTTLS after connecting; never both |
| `SMTP_AUTH` | no | `true` or `false`: log in at the relay. `true` needs one of the two above, so the password never travels in plain text |
| `SMTP_USER`, `SMTP_PASSWORD` | **yes** | The relay's login. Required everywhere, also where `SMTP_AUTH` is `false` and Keycloak sends none (any value then) |
| `GOOGLE_CLIENT_ID` | no | Client id of the Google OAuth client behind the login with Google (type *Web application*, ends in `.apps.googleusercontent.com`; "Setting up the Google client" below). In prod a line of `IDENTITY_ENV` next to the secret; without it Keycloak does not start. `compose.yaml` holds a stand-in |
| `GOOGLE_CLIENT_SECRET` | **yes** | That client's secret; the chart's schema refuses it among the ConfigMap's settings |

The entrypoint also refuses mail settings that Keycloak would accept at start and fail on at the first mail: a switch
that is not exactly `true` or `false`, a port outside 1-65535, a sender that is not a bare address, a login without
TLS or STARTTLS, and both of them at once. It checks the platform admin's address the same way, because an address
that is imported as verified is never tested by a mail, and refuses an `@` in the admin's user name, which the
import would take past the user profile.

Fixed in the image, not settings: PostgreSQL as the database, health and metrics on the management port 9000
(`/health/started`, `/health/ready`, `/health/live`, `/metrics`), plain HTTP behind the gateway (`KC_HTTP_ENABLED`,
`KC_PROXY_HEADERS=xforwarded`) and the local cache of a single replica.

## Google login

The login page shows a **Google** link below the user name and password form, on the one page that also holds
*Forgot Password?* and the link to the sign-up. The link leads to `/realms/chance/broker/google/login`, Keycloak sends
the browser on to Google with the client id and the scopes, and Google sends it back to
`/realms/chance/broker/google/endpoint`.

- **A new address.** The first Google login creates the account with Google's address, first name and last name,
  under the user name `google.<Google's id of the account>`. Google has verified the address, and `trustEmail` takes
  its word, so the account's `email_verified` is `true` and Keycloak sends no verification mail. The user then joins a
  tenant like anybody else.
- **An address Google has not verified.** The login ends on an error page that says so. No account is made, no mail is
  sent, and an account that has the address is not mentioned.
- **The address of an account that exists** (a sign-up with a password, or the platform admin). The realm's
  first-login flow `chance first broker login` makes no second account and never links by itself:
  `idp-create-user-if-unique` finds the account by its address, `idp-confirm-link` shows *Account already exists*
  with *Add to existing account*, and the link is made only after the person signs in with **that account's
  password** (`idp-username-password-form`) and, when the account has a one-time code, with the code
  (`auth-otp-form`). Whoever does not know the password uses *Forgot Password?* on that page: the reset link goes to
  the account's address, and the password chosen there replaces the old one. The flow has no profile review, so the
  address Google sent cannot be edited on the way, no mailed link (`idp-email-verification` would leave the account
  the password of whoever created it) and no `idp-auto-link`; the realm check refuses each of them and any step it
  has no rule for.
- **The platform admin** keeps its user name and password. Its owner may link Google to it, through the same
  confirmation and the admin's own password; from then on that Google account opens the platform admin too.

### Setting up the Google client (at deploy)

Whoever owns the Google Cloud project creates the client; Keycloak does not start until both of its values are set.

1. [Google Cloud Console](https://console.cloud.google.com/), the project of Chance, *Google Auth Platform*.
2. *Branding* (the consent screen): app name `Chance`, a support address and a developer contact address; the domain
   of the public host under *Authorized domains* when the console asks for it.
3. *Audience*: user type **External**. While the app is in *Testing*, add the Google accounts that should log in as
   test users; *Publish app* opens it to every Google account.
4. *Data Access*: the scopes `openid`, `.../auth/userinfo.email` and `.../auth/userinfo.profile`, nothing else.
5. *Clients* → *Create client*, application type **Web application**. *Authorized redirect URIs*:
   - `https://<public host>/realms/chance/broker/google/endpoint` for the cluster, with the host of `KC_HOSTNAME`
     (Keycloak builds the redirect URI from it);
   - `http://localhost:8081/realms/chance/broker/google/endpoint` for a local test with a real Google account.

   *Authorized JavaScript origins* stay empty: Keycloak exchanges the code itself, not the browser. Copy the client id
   and the client secret when Google shows them.
6. Where the two values go:
   - Both into the organization secret `IDENTITY_ENV`, as the lines `GOOGLE_CLIENT_ID=<id>` and
     `GOOGLE_CLIENT_SECRET=<secret>`. The id is no secret, but together they change without a release.
   - Locally, both into a second compose file kept outside the repository
     (`docker compose -f compose.yaml -f <that file> up -d --build`), never into `compose.yaml`.
7. A new database imports the provider with the realm. A realm that exists already gets it by hand, see "A realm that
   exists already".
8. Check: the login page shows *Google*, a login with a Google account ends in the web app, and the admin console
   shows the account's address as verified.

## Account takeover protections

The ways an account could end up in the wrong hands, what Keycloak 26.8.2 does about each by itself, and what closes
it here. Every closing setting is a rule of the realm check with test cases that fail without it (`tests/realm.test.ts`,
"account takeover protections", "sign-up sets the password only after the mail link", "password reset" and "Google
login"). The integration tests play T1, T2, T3, T5 and T9 to T11 on a real Keycloak, with a second realm standing in
for Google.

| | Way in | Keycloak by itself | Here |
|---|---|---|---|
| T1 | Somebody signs up with another person's address; that person later logs in with Google | Keycloak's `first broker login` finds the account by its address and links Google to it after a mailed link. The link proves the address and changes no credential, so whoever signed up keeps a way in | The realm's flow links only after the account's password and, when it has one, its one-time code. The owner gets a password through *Forgot Password?* on that page, and a reset replaces the old one. Sign-up stores no password before the mailed link, so whoever signed up never had one |
| T2 | The browser that signed up waits on *verify your email* while the owner follows the link elsewhere | A waiting session whose address was verified in another browser is ended, not continued | The waiting browser gets an error page, and without a password from the form it cannot log in afresh |
| T3 | The owner follows the verification mail of an account somebody else created | The link verifies the account's address for whoever follows it. With the password on the sign-up form (`always_set_password_on_register_form`), whoever signed up then holds the password of a verified account | No password on the form: `UPDATE_PASSWORD` runs after `VERIFY_EMAIL`, so whoever follows the link chooses it. The mail says to leave the link alone for an account one did not create |
| T4 | A person's own Google login becomes an account with another person's address | `first broker login` starts with a review page whose address field can be edited; a changed address gives a new account with that address, linked to the person's Google | No review step in the realm's flow, and with `UPDATE_EMAIL` on the later profile forms show the address read-only |
| T5 | A signed-in user changes their address to another person's | Without the required action `UPDATE_EMAIL`, which Keycloak adds switched off, the account console and the profile forms change the address in place, without any mail. With it, the change mails the new address a link, and a click in any browser moves the asking account there as verified | Users do not change their own address. `UPDATE_EMAIL` stays on, so the forms show the address read-only; its mail carries no link and says that nothing was changed, and the link would expire after one second |
| T6 | A provider linked from a signed-in session (account console, *Linked accounts*) | Needs a session of that account with its role `manage-account` or `manage-account-links` | Left as it is in the account console: a way to stay for whoever is in already, not a way in. Without `manage-account` no user would have an account console. The web app's tokens carry neither role, so nobody who gets hold of one can do it |
| T7 | Google with the platform admin's address | The first-login flow finds the admin by its address | The admin's password, as for every account. *Forgot Password?* on that page mails the admin's address, so whoever reads that mailbox and holds a Google account with the address can link it |
| T8 | A service that trusts `email_verified` | The claim is `true` once the address was verified, by the mailed link or by Google (`trustEmail`) | Unchanged: the other rows keep a verified address with its owner. The tenants service lets only a verified address create an organization |
| T9 | Somebody signs up under the user name a person's first Google login would get, or with that person's address as the user name | `idp-create-user-if-unique` looks for an account by the address and then by the user name the new account would take from the provider; a match sends the login to *Account already exists* for an account that is not the person's | Google users are named `google.<Google's id of the account>`, and the user profile refuses `@` in a user name, so a sign-up can take neither the address nor a name somebody could guess. The one user the import brings in, the platform admin, gets its name from `PLATFORM_ADMIN_USERNAME`, which the entrypoint and the chart refuse with `@` |
| T10 | Somebody who knew the password is signed in when the owner resets it | The sessions from before stay, for up to 10 hours while they are used, unless the owner ticks *Sign out from other devices* on the page of the new password, which does not say so | The reset flow ends every session of the account once the mailed link was followed, whatever that page sends, and nobody can have an offline token, which would survive it. The box is ticked as well, for somebody who signs in with the old password before the new one is chosen |
| T11 | Somebody's provider login names another person's address, which the provider has not verified | A new account with that address waits for the mailed link. When the owner of the address follows it, the account is verified without asking for a password, because an account from a provider needs none, and it opens for the provider login of whoever made it | The login is refused before the first-login flow starts: the ID token has to say `email_verified` `true` |

What stays open:

- A reset ends sessions, not the access tokens they got before: one of those works until it expires, 5 minutes at
  most. Whoever signs in with the old password between the mailed link and the new one stays when the person takes
  the tick off *Sign out from other devices*.
- Whoever knows an account's password, or reads its mailbox (the reset mail), owns the account. For the platform
  admin that includes linking Google through a reset (T7).
- The platform admin's temporary password is a deployment secret until the first login.
- Users cannot change their own address; an admin does it in the admin console or through the Admin REST API. A
  change asked for in the account console still mails the new address, and Keycloak remembers the request: at the
  next login it holds that user on *Update email* until they enter their current address again, which drops the
  request. The page itself does not say so; the mail does.
- A sign-up under the exact user name `google.<id>` of a Google account, whose id whoever signs up would have to
  know, stops that account's first Google login at *Account already exists*. It opens nothing.
- The page that asks for the password of the account that exists lets the person type another user name: Google is
  then linked to that other account, whose password the person has just given. The account that was found stays
  without a link.
- The account console lets a signed-in user link and remove providers (T6).
- A realm imported before these settings keeps the ones it had until they are made by hand ("A realm that exists
  already"); the realm check reads only the file.

## Run locally

```bash
docker compose up -d --build     # Keycloak at http://localhost:8081 (admin console /admin), health and metrics at :9001
docker compose down -v           # stop it and delete its data
```

Mails go to Mailpit instead of a real mailbox: after a sign-up at
`http://localhost:8081/realms/chance/account`, the verification mail is at http://localhost:8025, and so is the link
of *Forgot Password?*. Nothing leaves the machine, and the mails are gone with the container.

The values in `compose.yaml` are for this machine only. The tenants service's local defaults
(`AUTH_ISSUER=http://localhost:8081/realms/chance`, audience `chance`) match this setup, so it verifies the tokens of
this Keycloak without further settings. The *Google* link fails here: Google does not know the stand-in client of
`compose.yaml`. Every other login works; a real client goes in as "Setting up the Google client" says.

## Tests

```bash
npm run lint
npm run typecheck
npm test                         # static checks of the realm, the entrypoint and the Dockerfile
npm run test:integration         # builds the image and checks the realm on a real Keycloak (needs Docker)
```

The pipeline runs the integration tests on every pull request too.

The unit tests change the realm file one setting at a time and expect the realm check to name the problem (a
weakened client, one with full scope, a secret written into the file, a password on the sign-up form, `UPDATE_EMAIL`
off, a longer lifetime, a verification mail without its warning, a link in the mail of an e-mail change, a realm
attribute nobody listed, a second language, the password reset off or one that leaves the other sessions, a second
identity provider, addresses the provider has not verified, a first-login flow with a review page, a mailed link, no
password or no one-time code, a provider mapper that hands out a role, a user profile that takes `@` in a user name, a
description longer than Keycloak's column, a browser login that asks for the user name alone or for the organization
of a user it does not know yet, ...), and they run `docker-entrypoint.sh` with the settings it must refuse: a missing
one, mail settings that would fail at the first mail, a platform admin's address that is none, a platform admin's user
name with `@`, a missing Google client. A further test keeps the pattern of the entrypoint and of the chart's schema
for that name equal to the user profile's.

The integration tests start `compose.yaml` and check what the services rely on: the issuer and its signing keys,
health and metrics on the management port only, the filled-in placeholders, what the `tenants` service account may
and may not do (organizations, members and their role groups; not the realm, its clients or `master`) and that its token lacks the audience
`chance`, that the tokens of `payments`, `markets`, `market-maker` and `tenants-markets` carry the audience but no
role, and that a member's access token holds the requested organization with the member's group there, while the
role in another organization stays out of it. The web app's own client is signed in to with PKCE: its token carries
`platform-admin` for a platform admin and no role for anybody else, and the account API refuses it, while the account
console still works. They also sign a person up through Keycloak's form: a user name with
`@` is refused, the account has neither a verified address nor a password, the verification mail (read back from
Mailpit) carries the realm's text, and its link, opened in a second browser, has that browser choose the password
while the one that signed up is left with an error page. A password reset is played with other browsers signed in:
following the link ends their sessions and refresh tokens whatever the page sends, and the ticked box ends the one of
somebody who came in with the old password after that.

Google cannot be driven from a test. The tests read the provider as it was imported (the client of `compose.yaml`,
the masked secret, the mapper), and a second realm of the same Keycloak stands in for Google as an OpenID Connect
provider that they add to the realm, with a user name mapper like Google's. A login through it with a new address
creates a verified account named by the provider's id, also when somebody already holds the name the provider knows
the person by. A login with an address the provider has not verified makes no account, sends no mail and leaves the
address free for its owner's sign-up. A login with the address of an existing account stops at *Account already
exists*, refuses a wrong password, asks an account that has a one-time code for the code, and links only then. A
signed-in user who asks for another address changes nothing: the new address gets the realm's text without a link,
and the next login lets the user through once they enter their current address.

The browser login is played with clients of the tests' own that carry the web client's scopes: the login page holds
the user name, the password, Google, the sign-up and the password reset; a member of two organizations and a name
nobody has get the same pages until the password is right; the first token names the organization of a member of
one and none for a member of several, whose signed-in session then gets the picker without a password, a token for
the organization picked, the same one after a refresh, and another organization by name without a page; a user with
a one-time code is asked for it after the password. The picker of the login theme is read as served: a readable
name with `&` and `<` in it comes out escaped, a suspended organization is marked and still signs the member in, and
an organization without the attributes shows its tenant id. The login page's style sheets are fetched compressed;
Keycloak keeps those copies in its tmp folder.

## Metrics

Keycloak serves Prometheus metrics itself, with its own (Micrometer) names such as `http_server_requests_seconds`.

- **Where.** `GET /metrics` on the management port 9000 of the Pod, next to the health endpoints. The HTTP port 8080
  answers `/metrics` with 404.
- **Options.** `KC_METRICS_ENABLED` is a build option, baked into the image; `KC_HTTP_METRICS_HISTOGRAMS_ENABLED` adds
  the `_bucket` series of the request durations, which percentiles need. The `Dockerfile` sets both in both stages.
- **Discovery.** The Pod carries `prometheus.io/scrape: "true"`, `prometheus.io/port: "9000"` and
  `prometheus.io/path: /metrics`. The chart sets them, and `podAnnotations` refuses keys that start with
  `prometheus.io/`.
- **Not exposed.** The Service lists the HTTP port only, and the gateway routes nothing to port 9000, so neither
  `/metrics` nor `/health` is reachable from outside the cluster.
- **NetworkPolicy** (on in the prod values). The management port admits only the namespace
  `networkPolicy.metrics.namespace` (default `monitoring`); the HTTP port's rule stays as it was. Keycloak itself may open
  connections only to what `networkPolicy.egress` lists: its database, public addresses on 443 (Google) and 587 (the mail
  relay, so another `SMTP_PORT` needs its number there), and DNS. Private addresses and the machine's metadata address
  stay closed. It sends no traces, so no way to their store is open either.

## A realm that exists already

The realm file is imported only into an empty database. A Keycloak whose realm is older keeps it as it was, and the
settings that came later are never read. Locally, `docker compose down -v` and a new start import the current file.
Where the data must stay, make the change once by hand: in the admin console, or with `kcadm.sh` in a shell inside
the container, which has every setting in its environment already. In the cluster only the second works: the gateway answers
`/admin` and `/realms/master` with 403, and through a port-forward the console still sends the browser to the public host to
sign in. The flows and the user profile have no commands here, only clicks; a realm that lacks them there is better imported
again, or gets them with `$kcadm create authentication/flows` and `.../executions`. Log in first, and remove the file at the end:

```bash
kcadm=/opt/keycloak/bin/kcadm.sh
cfg=(--config /tmp/kcadm.config)        # the home folder is read-only
$kcadm config credentials "${cfg[@]}" --server http://localhost:8080 --realm master --user <admin>   # asks for the password
# ... the commands below ...
rm /tmp/kcadm.config                    # it holds the admin's token
```

**E-mail verification.** Console: *Realm settings → Email*, then *Login → Verify email*. Accounts from before stay
unverified; Keycloak asks each for the mail link at its next login.

```bash
$kcadm update realms/chance "${cfg[@]}" -s verifyEmail=true \
  -s "smtpServer.host=$SMTP_HOST" -s "smtpServer.port=$SMTP_PORT" -s "smtpServer.from=$SMTP_FROM" \
  -s smtpServer.fromDisplayName=Chance -s "smtpServer.ssl=$SMTP_SSL" -s "smtpServer.starttls=$SMTP_STARTTLS" \
  -s "smtpServer.auth=$SMTP_AUTH" -s "smtpServer.user=$SMTP_USER" -s "smtpServer.password=$SMTP_PASSWORD" \
  -s smtpServer.connectionTimeout=3000 -s smtpServer.timeout=3000 -s smtpServer.writeTimeout=3000
$kcadm get realms/chance "${cfg[@]}" --fields 'verifyEmail,smtpServer(*)'   # plain smtpServer prints an empty object
```

**A short wait for the mail relay**, where verification was on before. The login of the relay stays as it is; only one that
is not used (`auth` off, as locally) is dropped by Keycloak at any such change.

```bash
$kcadm update realms/chance "${cfg[@]}" \
  -s smtpServer.connectionTimeout=3000 -s smtpServer.timeout=3000 -s smtpServer.writeTimeout=3000
$kcadm get realms/chance "${cfg[@]}" --fields 'smtpServer(*)'
```

**The platform admin's address.** Console: *Users*, the platform admin: its address, *Email verified* on, a first and
a last name.

**Sign-up, required actions and lifetimes.** Console: *Authentication → Flows → registration → Duplicate* as
`chance registration`, then *Bind flow → Registration flow* (the copy keeps Keycloak's steps, the password step
without its option); *Authentication → Required actions*: *Update Email* on, and *Verify Email* above *Update
Password* (the table lists the actions in the order they run; a row is moved by dragging it); *Realm settings →
Localization → Realm overrides*: the four texts of the realm file for `en` (`emailVerification...` and
`emailUpdateConfirmation...`), and *Internationalization* off.

A user's pending actions run by priority, lowest first. The realm file gives `VERIFY_EMAIL` 50 and `UPDATE_PASSWORD`
57; a realm that Keycloak 26.8.2 creates without a list has the same priorities and differs only in `UPDATE_EMAIL`,
which is off. A realm whose actions were moved in the console, or one created by another Keycloak version, may run
the password first: the browser that signed up would then choose the password before anybody followed the mailed
link (T2, T3). The last line lists the actions in the order they run:

```bash
$kcadm update authentication/required-actions/UPDATE_EMAIL -r chance "${cfg[@]}" -s enabled=true
$kcadm update authentication/required-actions/VERIFY_EMAIL -r chance "${cfg[@]}" -s priority=50
$kcadm update authentication/required-actions/UPDATE_PASSWORD -r chance "${cfg[@]}" -s priority=57
$kcadm get authentication/required-actions -r chance "${cfg[@]}" --fields alias,enabled,priority --format csv --noquotes
```

The lifetimes, then the one second of the e-mail change link (T5), which is the realm attribute
`actionTokenGeneratedByUserLifespan.update-email`. `kcadm.sh update` reads the realm and sends it back whole, so the
other attributes stay; a `PUT` of the realm with nothing but `attributes` drops the ones it does not list.

```bash
$kcadm update realms/chance "${cfg[@]}" -s accessCodeLifespanLogin=900 -s accessCodeLifespanUserAction=300 \
  -s actionTokenGeneratedByUserLifespan=300
$kcadm get realms/chance "${cfg[@]}" --fields accessCodeLifespanLogin,accessCodeLifespanUserAction,actionTokenGeneratedByUserLifespan
$kcadm update realms/chance "${cfg[@]}" -s 'attributes."actionTokenGeneratedByUserLifespan.update-email"=1'
$kcadm get realms/chance "${cfg[@]}" --fields 'attributes(actionTokenGeneratedByUserLifespan.update-email)'   # plain attributes prints {}
```

**Browser login.** A realm from before keeps Keycloak's `browser` flow until `chance browser` exists there.
Console: *Authentication → Flows → Create flow* `chance browser` with its four subflows and their steps as the realm
file lists them; on the step *Condition - user role*, the settings *User role* `default-roles-chance` and *Negate
output* off; then *Bind flow → Browser flow*. A platform admin that was imported before also needs the realm role
`default-roles-chance` (*Users*, the admin, *Role mapping*).

**Login theme.** The theme comes with the image; a realm from before only has to name it. Console: *Realm settings →
Themes → Login theme* `chance`.

```bash
$kcadm update realms/chance "${cfg[@]}" -s loginTheme=chance
```

**One repeat of a refresh token.** Console: *Realm settings → Tokens → Refresh tokens*, *Revoke Refresh Token* on and
*Refresh Token Max Reuse* 1.

```bash
$kcadm update realms/chance "${cfg[@]}" -s revokeRefreshToken=true -s refreshTokenMaxReuse=1
$kcadm get realms/chance "${cfg[@]}" --fields revokeRefreshToken,refreshTokenMaxReuse
```

**No offline tokens.** Console: *Realm settings → User registration → Default roles*, *Unassign* `offline_access`. Offline
sessions from before are under *Sessions*.

```bash
$kcadm remove-roles -r chance "${cfg[@]}" --rname default-roles-chance --rolename offline_access
$kcadm get-roles -r chance "${cfg[@]}" --rname default-roles-chance --fields name --format csv --noquotes
```

**A reset that ends the other sessions.** Console: *Authentication → Flows → reset credentials → Duplicate* as
`chance reset credentials`; in the copy *Add step → User session count limiter*, moved to right below *Send Reset
Email* and *Required*, with the settings *Maximum concurrent sessions for each user within this realm* 1, the one per
client 0 and *Terminate oldest session*; then *Bind flow → Reset credentials flow*. The ticked box comes with the image.

```bash
flow='authentication/flows/chance%20reset%20credentials'
$kcadm create authentication/flows/reset%20credentials/copy -r chance "${cfg[@]}" -s 'newName=chance reset credentials'
$kcadm create "$flow/executions/execution" -r chance "${cfg[@]}" -s provider=user-session-limits
step=$($kcadm get "$flow/executions" -r chance "${cfg[@]}" --fields id,providerId --format csv --noquotes \
  | sed -n 's/,user-session-limits$//p')
# In one go: without its settings the step would let every session live, and the flow must not be used like that.
$kcadm create "authentication/executions/$step/config" -r chance "${cfg[@]}" \
  -s 'alias=chance reset credentials no other sessions' -s config.userRealmLimit=1 -s config.userClientLimit=0 \
  -s 'config.behavior=Terminate oldest session' \
  && $kcadm update "$flow/executions" -r chance "${cfg[@]}" -n -b "{\"id\": \"$step\", \"requirement\": \"REQUIRED\", \"priority\": 25}" \
  && $kcadm update realms/chance "${cfg[@]}" -s 'resetCredentialsFlow=chance reset credentials' \
  || echo "Nothing was bound. Delete what this has made (console, Authentication) and begin again"
$kcadm get "$flow/executions" -r chance "${cfg[@]}" --fields priority,providerId,requirement --format csv --noquotes
```

**Password reset and Google login.** Console: *Realm settings → Login → Forgot password*. The first-login flow comes
before the provider: *Authentication → Flows → Create flow* `chance first broker login` with its three subflows and
their steps as the realm file lists them, then *Bind flow → First broker login flow*. Then *Identity providers →
Google* with the client id and secret, the scopes `openid email profile`, *Trust Email* on, *Store tokens* off, the
sync mode *Import* and that flow as its *First login flow override*; under its *Mappers*, one of the type *Username
Template Importer* with the template `google.${CLAIM.sub}` and the target *Local*. The provider needs the Google
client first ("Setting up the Google client"). The user name rule: *Realm settings → User profile → username*, a
validator *pattern* with `^[^@]+$`.

```bash
$kcadm update realms/chance "${cfg[@]}" -s resetPasswordAllowed=true
$kcadm create identity-provider/instances -r chance "${cfg[@]}" -s alias=google -s displayName=Google \
  -s providerId=google -s enabled=true -s trustEmail=true -s storeToken=false -s hideOnLogin=false \
  -s 'firstBrokerLoginFlowAlias=chance first broker login' \
  -s "config.clientId=$GOOGLE_CLIENT_ID" -s "config.clientSecret=$GOOGLE_CLIENT_SECRET" \
  -s 'config.defaultScope=openid email profile' -s config.syncMode=IMPORT \
  -s config.filteredByClaim=true -s config.claimFilterName=email_verified -s config.claimFilterValue=true
$kcadm get identity-provider/instances/google -r chance "${cfg[@]}"   # the secret shows as **********
```

**Only addresses the provider has verified**, for a provider made before the block above set it. Console: *Identity
providers → google*, *Verify essential claim* on, *Essential claim* `email_verified`, *Essential claim value* `true`.
Accounts that came from Google before stay as they are; one that is not verified yet still waits for its mailed link and is better deleted (*Users*, its *Identity
provider links* name Google). Sign in with a Google account once afterwards.

```bash
$kcadm update identity-provider/instances/google -r chance "${cfg[@]}" -s config.filteredByClaim=true \
  -s config.claimFilterName=email_verified -s config.claimFilterValue=true
$kcadm get users -r chance "${cfg[@]}" -q emailVerified=false -q idpAlias=google --fields id,username,email
```

**Roles in tokens.** Console, for the client `web`: *Clients → web → Client scopes → web-dedicated → Scope*, *Assign
role* `platform-admin`, then *Full scope allowed* off. The same for `tenants` with its two `realm-management` roles,
and the switch alone for `payments`, `markets`, `market-maker` and `tenants-markets`. The mappings come first: without
them the platform admin would lose the admin pages, and the tenants service the Admin REST API, until they are made.
Tokens from before live 5 minutes at most. The commands map for `tenants` the admin roles its account holds already:

```bash
id() { $kcadm get clients -r chance "${cfg[@]}" -q "clientId=$1" --fields id --format csv --noquotes; }
web=$(id web) tenants=$(id tenants) admin=$(id realm-management)
account=$($kcadm get "clients/$tenants/service-account-user" -r chance "${cfg[@]}" --fields id --format csv --noquotes)
echo "[$($kcadm get roles/platform-admin -r chance "${cfg[@]}")]" \
  | $kcadm create "clients/$web/scope-mappings/realm" -r chance "${cfg[@]}" -f -
$kcadm get "users/$account/role-mappings/clients/$admin" -r chance "${cfg[@]}" \
  | $kcadm create "clients/$tenants/scope-mappings/clients/$admin" -r chance "${cfg[@]}" -f -
for client in web tenants payments markets market-maker tenants-markets; do
  $kcadm update "clients/$(id "$client")" -r chance "${cfg[@]}" -s fullScopeAllowed=false
done
$kcadm get clients -r chance "${cfg[@]}" --fields clientId,fullScopeAllowed --format csv --noquotes
```

**Fewer rights for `tenants`.** Console: *Clients → tenants → Service accounts roles*, *Unassign* everything of
`realm-management` but `manage-organizations` and `manage-users`; the same under *Client scopes → tenants-dedicated → Scope*.

```bash
$kcadm remove-roles -r chance "${cfg[@]}" --uusername service-account-tenants --cclientid realm-management \
  --rolename view-users --rolename query-users --rolename view-realm
$kcadm get "clients/$tenants/scope-mappings/clients/$admin" -r chance "${cfg[@]}" --fields id,name --format csv --noquotes \
  | sed -n 's/^\(.*\),\(view-users\|query-users\|view-realm\)$/{"id": "\1", "name": "\2"}/p' | paste -sd, | sed 's/.*/[&]/' \
  | $kcadm delete "clients/$tenants/scope-mappings/clients/$admin" -r chance "${cfg[@]}" -f -
$kcadm get-roles -r chance "${cfg[@]}" --uusername service-account-tenants --cclientid realm-management --fields name --format csv --noquotes
$kcadm get "clients/$tenants/scope-mappings/clients/$admin" -r chance "${cfg[@]}" --fields name --format csv --noquotes
```

(`tenants` and `admin` are the ids of the block before.)

## Known limitations

- The secret of `tenants` opens every account, the platform admin's included. Its role `manage-users`, without which
  Keycloak lets it add no member to an organization, also lets it set anybody's password, delete a user, link a Google account
  to a user, sign everybody out and give any realm role, `platform-admin` included (Keycloak's own admin roles
  excepted). It cannot change the realm or read clients and their secrets. The tenants service does none of this: it
  moves members between the groups of an organization, and it is the only holder of the secret; fine-grained admin
  permissions (version 2) could narrow it.
- One replica only (local cache). A second one needs the distributed cache and a load-balancer-friendly setup.
- The Google client is made at deploy, and both of its settings are required: until `GOOGLE_CLIENT_ID` and
  `GOOGLE_CLIENT_SECRET` are in `IDENTITY_ENV`, Keycloak does not start (exit 64).
- `KC_HOSTNAME` and `CHANCE_WEB_URL` are empty in `values-prod.yaml` on purpose. Both are `https://<public host>`
  (`KC_HOSTNAME` is the issuer without `/realms/chance`), and the pipeline fills them from the organization variable
  `PUBLIC_HOST` (`host-values` in `ci-cd.yml`). A release without them does not start (`identity: missing settings:
  KC_HOSTNAME CHANCE_WEB_URL`, exit 64) instead of issuing tokens and redirects for localhost.
- "Account takeover protections" lists what stays open around sign-up and Google login.

## Delivery

The organization's shared workflow runs the checks on every pull request and, on `main`, builds the image once and
pushes it to Docker Hub; see [`.github/workflows/ci-cd.yml`](.github/workflows/ci-cd.yml). The caller passes the
organization variable `PUBLIC_HOST` and the two chart values built from it (`host-values`); the prod chart checks of
a pull request use them too, with the stand-in host `public-host.invalid` where the variable is not visible. A push to `main` also releases the version: the pipeline writes the commit and the image digest into the repository
[`deployments`](https://github.com/RSO-ekipa10/deployments), from where Argo CD brings them into the namespace `prod`, runs
the smoke test (Keycloak ready, the realm imported) and has a failed version taken back.

## Implementation notes

- Keycloak creates the user of a service account when it imports a client with `serviceAccountsEnabled`. Only a
  client whose account needs admin roles (`tenants`) has an entry in `users`; the realm check makes sure no other
  account is given a role that way.
- Without full scope a token of `web`, `payments`, `markets`, `market-maker` or `tenants-markets` has the one audience
  `chance`, as a string and no longer in a list next to `account`, and `realm_access` is there only for a platform
  admin. Everything else in the tokens is as it was, as is every claim of the ID token and of the user info. The
  built-in clients that Keycloak adds to the realm keep their own setting.
- `oidc-audience-mapper` can add an audience in two ways (`included.custom.audience` and `included.client.audience`):
  the realm check requires the first and rejects the second.
- `smtpServer` is a map of strings in Keycloak, so the port and the three switches are placeholders like the rest; a
  key the realm check does not list (`debug`, `authTokenClientSecret`, `replyTo`, ...) fails the check.
- The sign-up flow: Keycloak's password step (`registration-password-action`, *Password Validation* in the console)
  leaves the password off the form when the realm has `verifyEmail` on and the step's option
  `always_set_password_on_register_form` is not `true`; it then stores no credential and adds `UPDATE_PASSWORD`.
  Keycloak's built-in `registration` flow has the same steps, but the realm check can only read a flow the file
  defines. An import creates the file's flows, then every built-in flow the file lacks, and binds `registrationFlow`
  by its alias, so the file defines its own flows and leaves Keycloak's others (the direct grant, the client
  authentication) as they are.
- The reset flow: Keycloak 26.8.4 has no setting that ends the other sessions, neither on the steps of `reset
  credentials` nor on the action `UPDATE_PASSWORD`; it reads the box `logout-sessions` of the page and nothing else.
  `user-session-limits` counts the account's sessions before the login that follows is one of them, so a limit of 1
  leaves none, and it runs only in the browser that followed the mailed link. The page comes after it, which is why
  the box matters for somebody who signs in between the two.
- `localizationTexts` are message patterns: in the verification mail `{0}` is the link, `{2}` the realm's name and
  `{3}` the link's lifetime in words, and an apostrophe would start a quotation, so the texts hold none. They apply
  while `internationalizationEnabled` is off.
- The e-mail change: the link is an action token of the type `update-email`, whose lifetime Keycloak reads from the
  realm attribute `actionTokenGeneratedByUserLifespan.update-email` before the realm's general one; after its second
  the link answers *Action expired*. In the mail's text `{1}` is the new address. Keycloak keeps the address asked for
  in the user attribute `kc.email.pending` and adds the required action `UPDATE_EMAIL` at the next login; the current
  address entered on that page removes both.
- Every secret is a required setting: a new one stops Keycloak at start (exit 64) until the Secret `identity-env`
  holds it, so it goes into the organization secret `IDENTITY_ENV` before the deploy that brings it. That is every
  client secret, `SMTP_USER` and `SMTP_PASSWORD`, `GOOGLE_CLIENT_SECRET` and the platform admin's address
  (`PLATFORM_ADMIN_EMAIL=<address>`). `SMTP_FROM` and `GOOGLE_CLIENT_ID` stop it the same way, and are in that secret too.
- The other services of Chance read their secrets from the files of a mounted Secret (ADR-064); Keycloak keeps them
  in environment variables (`envFrom`). Its options (`KC_DB_PASSWORD`, `KC_BOOTSTRAP_ADMIN_PASSWORD`) have no `*_FILE`
  form, and the realm import fills its `${...}` placeholders (the client secrets, `PLATFORM_ADMIN_*`, `SMTP_*`,
  `GOOGLE_*`) from the environment only. An entrypoint that read mounted files and exported them would put the values
  back into the server's environment and gain nothing. Keycloak's file vault could hold the mail password and Google's
  client secret, but neither the options nor the import's placeholders: it would split the secrets over two
  mechanisms and needs an image built for it, so it is not used.
- The Google provider in the realm file: its switches (`enabled`, `trustEmail`, `storeToken`,
  `addReadTokenRoleOnCreate`, `authenticateByDefault`, `linkOnly`, `hideOnLogin`) are booleans, and `config` is a map
  of strings with `clientId`, `clientSecret`, `defaultScope`, `syncMode` (`LEGACY`, `IMPORT` or `FORCE`) and the three
  keys of the essential claim. Keycloak adds Google's `issuer` to the config itself and fails the import on another
  one, so the realm check allows no further key. The Admin REST API shows the client secret as `**********`.
- The essential claim (`filteredByClaim`) is checked at every login through the provider, against the ID token and
  before the first-login flow; `claimFilterValue` is a regular expression for the claim as text. Google puts
  `email_verified` into the ID token whenever the scope `email` is asked for. The tests see the refusal at the
  stand-in, which is a provider of the type `oidc`; Keycloak's Google provider is built on that type and takes the
  check from it unchanged (26.8.4). The page's text is a message of the login theme.
- An import creates the flows before the identity providers, so a provider can name a flow of the file, and a
  provider that names none runs the realm's `firstBrokerLoginFlow` (the integration tests add such a provider).
  Keycloak's `first broker login`, which no provider here runs: a profile review, then `idp-create-user-if-unique`,
  or for an existing account `idp-confirm-link` followed by `idp-email-verification` or the account's password
  (`idp-username-password-form`) with its second factor.
- On *Account already exists* the realm's flow shows one button, *Add to existing account*; Keycloak's own flow has
  a second one that reopens the profile review. The password page after it fills in the user name of the account
  that was found and leaves the field open: the provider is linked to the account the person signs in to there.
- The user name mapper (`oidc-username-idp-mapper`) fills its template from the provider's token (`${CLAIM.sub}`) and
  the provider's alias (`${ALIAS}`). Its target `LOCAL` names the account here; `BROKER_ID` and `BROKER_USERNAME`
  change only what the link to the provider records, which is why the realm check takes no other target.
- The user profile in a realm file is a component of the type `org.keycloak.userprofile.UserProfileProvider`
  (`declarative-user-profile`) whose config `kc.user.profile.config` holds the whole profile as one JSON string. It
  replaces Keycloak's default, so the file repeats the default (`GET /admin/realms/chance/users/profile` on a realm
  without one prints it) and adds the pattern.
- Keycloak keeps the description of a flow, a client, a realm role and a client scope in a column of 255 characters.
  A longer one fails in the database (`value too long for type character varying(255)`): the Admin REST API answers
  500, and an import does not get through. The realm check counts them.
- `trustEmail`: a new Google user's `emailVerified` is Google's `email_verified` claim, which the essential claim lets
  through only as `true`. With `syncMode` `IMPORT` it is taken over once, when the account is created; `FORCE` would
  repeat it, and take the address from Google, at every login.
- The login page lists the providers as links `social-<alias>` ("Google login"). The broker paths are
  `/realms/{realm}/broker/{alias}/login` and `/realms/{realm}/broker/{alias}/endpoint`.
- The browser flow: for a request with an organization scope, Keycloak's cookie step names the session's user and
  leaves the rest to the organization step, which shows the picker to a member of several organizations. The
  condition `conditional-user-role` with `default-roles-chance` is true only once a user is named, so a browser
  without a session goes straight on to the password form. An import gives a user only the roles the file lists,
  which is why the platform admin's entry names the default role; without it the admin's signed-in session would get
  the password form again.
- The login theme is a folder in the image (`/opt/keycloak/themes/chance`), which Keycloak reads when it runs. It
  holds two templates, three messages and one class name (`kcOrganizationSuspendedClass`, a PatternFly utility of
  `keycloak.v2`). `select-organization.ftl`, after the one of Keycloak's base theme, prints the attributes escaped.
  `password-commons.ftl` holds nothing but the box *Sign out from other devices*, which Keycloak's pages for a new
  password, a one-time code, recovery codes and a security key take from there. Keycloak writes the gzip copies of a
  theme's style sheets and scripts into `/opt/keycloak/data/tmp`, so the read-only container gets that folder as a
  tmpfs under compose and as an `emptyDir` in the chart.
- Why a scope of our own instead of the built-in `organization` (Keycloak 26.8.2, from its source and documentation):
  an import creates the built-in scopes only when the file defines none, unless the realm attribute
  `CreateDefaultClientScopes` is `true`, and a file scope named like a built-in one would then exist twice. A request
  for `chance-organization:<alias>` finds the scope among the client's scopes by its mapper type, not by the name
  `organization`, is refused for a user who is not a member, and replaces the default scope of the same name, so the
  token holds that one organization. Keycloak refuses `scope:<alias>` together with a plain `scope` or `scope:*`.
- The tenants service manages the role groups through the Admin REST API: `POST /organizations/{id}/groups`,
  `PUT /organizations/{id}/groups/{groupId}/members/{userId}` and `GET /organizations/{id}/members/{memberId}/groups`.
  The reference documentation does not say which admin role each needs; the integration test shows that the roles of
  the `tenants` account are enough.
