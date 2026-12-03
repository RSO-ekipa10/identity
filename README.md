# identity

The identity provider of **Chance**: Keycloak 26 with the realm `chance`. Users log in here, and every service
checks the tokens it issues.

## What this repository holds

| Path | What |
|---|---|
| [`realm/chance-realm.json`](realm/chance-realm.json) | The realm, imported on the first start; secrets are `${...}` placeholders filled from the environment |
| [`Dockerfile`](Dockerfile) | Optimized Keycloak image (build options baked in at build time) with the realm file |
| [`docker-entrypoint.sh`](docker-entrypoint.sh) | Refuses to start while a setting is missing, so no placeholder can stay in the realm |
| [`src/realm-check.ts`](src/realm-check.ts) | Static checks of the realm file, run by the unit tests |
| [`helm/`](helm/) | Chart with dev and prod values and a `helm test` smoke test |

## The realm

| Item | Setting |
|---|---|
| Organizations | On: one organization per tenant, its alias is the tenant id; a user may be a member of several |
| Client `web` | Public client of the web app: authorization code flow with PKCE (S256) only, redirects and origin only at `CHANCE_WEB_URL`, the audience `chance` in the access token, no offline tokens (they would outlive the logout) and no `kc-admin-api` scope |
| Client `tenants` | Confidential service account of the tenants service, client credentials only; admin roles `manage-organizations`, `manage-users`, `view-users`, `query-users`, `view-realm`; scopes `basic`, `roles` and `kc-admin-api` (since Keycloak 26.8 the Admin REST API answers 401 to a token without it) |
| Client `payments` | Confidential service account of the payments service, client credentials only, for its calls to trading. **No** admin role of any kind and no `kc-admin-api` scope, so the Admin REST API refuses its token; scopes `basic` and `roles` only; an audience mapper puts `chance` into its access token, which is why the other services accept it |
| Security | TLS required for external requests, brute-force protection, passwords of at least 12 characters, access tokens valid for 5 minutes, refresh tokens used once |

The realm check accepts no client beyond these three: one nobody reviewed could hold any flow, scope or mapper.

## Configuration

The image does not start without these settings (`docker-entrypoint.sh`). In Kubernetes the non-secret ones come from
the chart's ConfigMap and the secret ones from the Secret `identity-env` (organization secret `IDENTITY_ENV`).

| Variable | Secret | Meaning |
|---|---|---|
| `KC_DB_URL` | no | JDBC URL of Keycloak's own database, e.g. `jdbc:postgresql://postgres:5432/keycloak` |
| `KC_DB_USERNAME`, `KC_DB_PASSWORD` | **yes** | Its login |
| `KC_HOSTNAME` | no | Public address as the browser sees it; also the issuer of every token |
| `KC_BOOTSTRAP_ADMIN_USERNAME`, `KC_BOOTSTRAP_ADMIN_PASSWORD` | **yes** | Temporary admin of the master realm, used only when the master realm is created |
| `CHANCE_WEB_URL` | no | Where the web app runs (redirect URIs and web origin of the client `web`) |
| `TENANTS_CLIENT_SECRET` | **yes** | Secret of the client `tenants` (the same value as the tenants service's `KEYCLOAK_CLIENT_SECRET`) |
| `PAYMENTS_CLIENT_SECRET` | **yes** | Secret of the client `payments` (the same value as the payments service's `KEYCLOAK_CLIENT_SECRET`) |
| `PLATFORM_ADMIN_USERNAME` | no | User name of the first platform admin |
| `PLATFORM_ADMIN_PASSWORD` | **yes** | Its temporary password; the first login asks for a new one |

## Run locally

```bash
docker compose up -d --build     # Keycloak at http://localhost:8081 (admin console /admin), health at :9001
docker compose down -v           # stop it and delete its data
```

The values in `compose.yaml` are for this machine only. The tenants service's local defaults
(`AUTH_ISSUER=http://localhost:8081/realms/chance`, audience `chance`) match this setup, so it verifies the tokens of
this Keycloak without further settings.

## Tests

```bash
npm run lint
npm run typecheck
npm test                         # static checks of the realm, the entrypoint and the Dockerfile
npm run test:integration         # builds the image and checks the realm on a real Keycloak (needs Docker)
```

The integration tests start `compose.yaml` and check what the services rely on: the issuer and its signing keys,
health on the management port only, the filled-in placeholders, what the `tenants` service account may and may not
do, that the `payments` token carries the audience but no right, and the organization in a member's access token.

## Known limitations

- `manage-users` lets the `tenants` account give any user any realm role, `platform-admin` included (Keycloak's own
  admin roles excepted). Fine-grained admin permissions (version 2) could narrow it to `trader` and `tenant-admin`;
  until then the tenants service is the only holder of that secret, and it only ever sets those two.
- One replica only (local cache). A second one needs the distributed cache and a load-balancer-friendly setup.

## Delivery

The organization's shared workflow runs the checks on every pull request and, on `main`, builds the image once and
pushes it to Docker Hub; see [`.github/workflows/ci-cd.yml`](.github/workflows/ci-cd.yml). The Helm deploy with its
smoke test (Keycloak ready, the realm imported) and the rollback on failure is switched off for now (`deploy: false`).

## Implementation notes

- Keycloak creates the user of a service account when it imports a client with `serviceAccountsEnabled`. Only a
  client whose account needs admin roles (`tenants`) has an entry in `users`; the realm check makes sure no other
  account is given a role that way.
- `oidc-audience-mapper` can add an audience in two ways (`included.custom.audience` and `included.client.audience`):
  the realm check requires the first and rejects the second.
