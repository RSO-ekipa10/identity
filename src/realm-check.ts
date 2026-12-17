// Static checks of the realm file, run by the unit tests on every pull request. The security settings and the token
// contract the services rely on (the organization claim with the member's role group, platform-admin, audience
// "chance") must not change by accident, and no secret may be written into the file.

export type Realm = Record<string, unknown>;

/** The realm role the services check (plan section 3). The tenant role is a group of the organization (token contract v2). */
export const REALM_ROLES = ["platform-admin"] as const;

/**
 * The tenant roles of token contract v1. The services read the tenant role from the member's group in the organization
 * and ignore "realm_access" for it, so a user holding one of these would only mislead whoever reads the token.
 */
export const RETIRED_ROLES: readonly string[] = ["tenant-admin", "trader"];

/** Audience of every token for our API; the services refuse other tokens. */
export const API_AUDIENCE = "chance";

/**
 * The client scope that puts the organization and the member's groups into a token, requested as
 * "chance-organization:<alias>". The built-in "organization" scope cannot get the group mapper through the realm file
 * (an import creates a scope by name, and the built-in one exists already), so this scope holds both mappers and the
 * web client uses it instead.
 */
export const ORGANIZATION_SCOPE = "chance-organization";
const MEMBERSHIP_MAPPER = "oidc-organization-membership-mapper";
const GROUP_MAPPER = "oidc-organization-group-membership-mapper";

/** The only admin roles of the tenants service account (least privilege). */
export const TENANTS_ADMIN_ROLES = ["manage-organizations", "manage-users", "view-users", "query-users", "view-realm"];

/** Service accounts that only get tokens to call another service, each with the setting that holds its secret. */
export const TOKEN_CLIENTS: Readonly<Record<string, string>> = {
  payments: "PAYMENTS_CLIENT_SECRET",
  "market-maker": "MARKET_MAKER_CLIENT_SECRET",
  markets: "MARKETS_CLIENT_SECRET",
  "tenants-markets": "TENANTS_MARKETS_CLIENT_SECRET",
};

/** Every client the realm file may define: the web app, the tenants account and the token clients. */
export const REALM_CLIENTS: readonly string[] = ["web", "tenants", ...Object.keys(TOKEN_CLIENTS)];

/**
 * The mail server of the verification mails: the keys of the realm's "smtpServer" that differ between a local mail
 * catcher (plain SMTP, no login) and a real relay, each with the setting it reads. Keycloak takes only the string
 * "true" as on for ssl, starttls and auth.
 */
export const SMTP_SETTINGS: Readonly<Record<string, string>> = {
  host: "SMTP_HOST",
  port: "SMTP_PORT",
  from: "SMTP_FROM",
  ssl: "SMTP_SSL",
  starttls: "SMTP_STARTTLS",
  auth: "SMTP_AUTH",
  user: "SMTP_USER",
  password: "SMTP_PASSWORD",
};
/** The same for every mail server, so written into the file. */
const SMTP_FIXED_KEYS = ["fromDisplayName"];
/** A literal here would be a relay's address or login in a tracked file. */
const SMTP_PRIVATE_KEYS = ["host", "user", "password"];

/** Keycloak's built-in flow behind "Forgot Password?": it mails the account's address a link that sets a new password. */
export const RESET_CREDENTIALS_FLOW = "reset credentials";

/**
 * Google as a second way to log in, next to the password (identity brokering). The OAuth client is made in the Google
 * Cloud Console at deploy, so its id and secret come from the environment. Keycloak's provider "google" knows Google's
 * endpoints and issuer itself and fails the import on another issuer, so the config holds the client, the scopes and
 * the sync mode and nothing else.
 */
export const GOOGLE_PROVIDER = "google";
export const GOOGLE_SETTINGS: Readonly<Record<string, string>> = {
  clientId: "GOOGLE_CLIENT_ID",
  clientSecret: "GOOGLE_CLIENT_SECRET",
};
export const GOOGLE_SCOPES: readonly string[] = ["openid", "email", "profile"];
/** The profile comes from Google at the first login only; FORCE would overwrite the account's address at every login. */
const GOOGLE_SYNC_MODE = "IMPORT";
const GOOGLE_CONFIG_KEYS = [...Object.keys(GOOGLE_SETTINGS), "defaultScope", "syncMode"];

/**
 * Keycloak's built-in flow for the first login through a provider. For an address or user name that an account holds
 * already it asks that account's owner before it links the two. A flow of this name in the file would replace it.
 */
export const FIRST_BROKER_LOGIN_FLOW = "first broker login";
/** The step that links a provider's login to an existing account without asking anybody. */
const AUTO_LINK_STEP = "idp-auto-link";

/** Settings the realm file reads from the environment; docker-entrypoint.sh refuses to start without them. */
export const REALM_PLACEHOLDERS = [
  "CHANCE_WEB_URL",
  "TENANTS_CLIENT_SECRET",
  "PAYMENTS_CLIENT_SECRET",
  "MARKET_MAKER_CLIENT_SECRET",
  "MARKETS_CLIENT_SECRET",
  "TENANTS_MARKETS_CLIENT_SECRET",
  "PLATFORM_ADMIN_USERNAME",
  "PLATFORM_ADMIN_PASSWORD",
  "PLATFORM_ADMIN_EMAIL",
  ...Object.values(SMTP_SETTINGS),
  ...Object.values(GOOGLE_SETTINGS),
];

/** The first platform admin as the realm file names it; both values come from the environment. */
export const PLATFORM_ADMIN = { username: "${PLATFORM_ADMIN_USERNAME}", email: "${PLATFORM_ADMIN_EMAIL}" } as const;

const PLACEHOLDER = /\$\{([A-Z][A-Z0-9_]*)\}/g;

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);

const strings = (value: unknown): string[] => list(value).filter((item): item is string => typeof item === "string");

/** Every environment variable named by a ${NAME} placeholder anywhere in the file, sorted. */
export function placeholdersIn(realm: Realm): string[] {
  const names = [...JSON.stringify(realm).matchAll(PLACEHOLDER)].map((match) => match[1] ?? "");
  return [...new Set(names)].sort();
}

const isPlaceholder = (value: unknown): boolean => typeof value === "string" && /^\$\{[A-Z][A-Z0-9_]*\}$/.test(value);

/** A value as a problem message prints it: a string bare, a missing one as "none", anything else as JSON. */
const shown = (value: unknown): string => (typeof value === "string" ? value : value === undefined ? "none" : JSON.stringify(value));

/** The authentication flows the file defines; Keycloak adds its built-in ones at import. */
const flowsIn = (realm: Realm): Record<string, unknown>[] => list(realm["authenticationFlows"]).filter(isRecord);

function client(realm: Realm, clientId: string): Record<string, unknown> | undefined {
  return list(realm["clients"]).filter(isRecord).find((candidate) => candidate["clientId"] === clientId);
}

/** The user of a client's service account, if the file lists it (Keycloak creates it at import either way). */
function serviceAccountUser(realm: Realm, clientId: string): Record<string, unknown> | undefined {
  return list(realm["users"]).filter(isRecord).find((user) => user["serviceAccountClientId"] === clientId);
}

function checkWebClient(web: Record<string, unknown>, problems: string[]): void {
  if (web["publicClient"] !== true) problems.push("web: must be a public client (a browser cannot keep a secret)");
  if (web["standardFlowEnabled"] !== true) problems.push("web: the authorization code flow must be on");
  if (web["implicitFlowEnabled"] !== false) problems.push("web: the implicit flow must be off");
  if (web["directAccessGrantsEnabled"] !== false) problems.push("web: password grants must be off");
  const attributes = isRecord(web["attributes"]) ? web["attributes"] : {};
  if (attributes["pkce.code.challenge.method"] !== "S256") problems.push("web: PKCE with S256 is required");
  const redirects = strings(web["redirectUris"]);
  if (redirects.length === 0 || redirects.some((uri) => !uri.startsWith("${CHANCE_WEB_URL}/"))) {
    problems.push("web: every redirect URI must start with ${CHANCE_WEB_URL}/ (no wildcards for other hosts)");
  }
  const origins = strings(web["webOrigins"]);
  if (origins.length === 0 || origins.some((origin) => origin !== "${CHANCE_WEB_URL}")) {
    problems.push("web: the only web origin is ${CHANCE_WEB_URL}");
  }
  const scopes = strings(web["defaultClientScopes"]);
  for (const scope of ["roles", ORGANIZATION_SCOPE, "basic"]) {
    if (!scopes.includes(scope)) problems.push(`web: default client scope "${scope}" is missing (the services read its claims)`);
  }
  const requestable = [...scopes, ...strings(web["optionalClientScopes"])];
  // The built-in scope has no group mapper, and Keycloak refuses "organization" next to "chance-organization:<alias>"
  // in one request or asks the user to pick an organization.
  if (requestable.includes("organization")) {
    problems.push(`web: the built-in scope "organization" is not allowed (no group mapper; the web app asks for "${ORGANIZATION_SCOPE}:<alias>")`);
  }
  // Any script on the web app's origin could ask for an offline token, and one outlives the logout and the session.
  if (requestable.includes("offline_access")) {
    problems.push('web: the scope "offline_access" is not allowed (an offline token outlives the logout and the SSO session)');
  }
  if (requestable.includes("kc-admin-api")) {
    problems.push('web: the scope "kc-admin-api" is not allowed (a user\'s token must never be one for the Admin REST API)');
  }
  checkProtocolMappers("web", web, problems, true);
}

const AUDIENCE_MAPPER = "oidc-audience-mapper";

/** A protocol mapper as a problem message names it: its name and type, never its settings. */
function describeMapper(mapper: unknown): string {
  return isRecord(mapper) ? `"${String(mapper["name"])}" (${String(mapper["protocolMapper"])})` : "that is not an object";
}

/**
 * A token mapper can write any claim into a token, a role or an organization included, so a client holds only the
 * mappers the services rely on. The web client and the token clients have exactly one: the audience mapper that puts
 * "chance" into the access token (the services refuse every other token), and only that audience. The tenants client
 * has none.
 */
function checkProtocolMappers(name: string, owner: Record<string, unknown>, problems: string[], audienceRequired: boolean): void {
  const mappers = list(owner["protocolMappers"]);
  if (!audienceRequired) {
    if (mappers.length > 0) {
      problems.push(`${name}: no protocol mappers are allowed (has: ${mappers.map(describeMapper).join(", ")}); its token claims come from its scopes`);
    }
    return;
  }
  const isAudience = (mapper: unknown): mapper is Record<string, unknown> => isRecord(mapper) && mapper["protocolMapper"] === AUDIENCE_MAPPER;
  for (const other of mappers.filter((mapper) => !isAudience(mapper))) {
    problems.push(`${name}: the protocol mapper ${describeMapper(other)} is not allowed (the only one is the audience mapper for "${API_AUDIENCE}")`);
  }
  const audiences = mappers.filter(isAudience);
  if (audiences.length > 1) problems.push(`${name}: exactly one audience mapper is allowed (has: ${audiences.length})`);
  const first = audiences[0];
  const config = first && isRecord(first["config"]) ? first["config"] : {};
  if (config["included.custom.audience"] !== API_AUDIENCE || config["access.token.claim"] !== "true") {
    problems.push(`${name}: an audience mapper must put "${API_AUDIENCE}" into the access token`);
  }
  if (config["included.client.audience"] !== undefined && config["included.client.audience"] !== "") {
    problems.push(`${name}: the audience mapper names only the custom audience "${API_AUDIENCE}", no client audience`);
  }
}

/**
 * The realm's own client scopes: exactly one, the organization scope, with the membership mapper (claim
 * "organization", access and ID token) and the group mapper next to it (access and ID token, group role mappings off).
 * Roles on an organization group are copied into "realm_access" for every organization of the user, which would leak a
 * role of one organization into another, so the group mapper never adds them.
 */
function checkOrganizationScope(realm: Realm, problems: string[]): void {
  const attributes = isRecord(realm["attributes"]) ? realm["attributes"] : {};
  if (attributes["CreateDefaultClientScopes"] !== "true") {
    problems.push('the realm attribute CreateDefaultClientScopes must be "true" (an import with its own client scopes creates none of the built-in ones otherwise)');
  }
  const scopes = list(realm["clientScopes"]).filter(isRecord);
  for (const other of scopes.filter((scope) => scope["name"] !== ORGANIZATION_SCOPE)) {
    problems.push(`client scope ${String(other["name"])}: not allowed (the realm file defines only "${ORGANIZATION_SCOPE}"; the built-in ones come from CreateDefaultClientScopes)`);
  }
  const scope = scopes.find((candidate) => candidate["name"] === ORGANIZATION_SCOPE);
  if (!scope) {
    problems.push(`client scope "${ORGANIZATION_SCOPE}" is missing (it puts the organization and the member's group into the token)`);
    return;
  }
  const where = `client scope ${ORGANIZATION_SCOPE}`;
  const mappers = list(scope["protocolMappers"]).filter(isRecord);
  const ofType = (type: string) => mappers.filter((mapper) => mapper["protocolMapper"] === type);
  const configOf = (type: string): Record<string, unknown> => {
    const config = ofType(type)[0]?.["config"];
    return isRecord(config) ? config : {};
  };
  for (const other of mappers.filter((mapper) => ![MEMBERSHIP_MAPPER, GROUP_MAPPER].includes(String(mapper["protocolMapper"])))) {
    problems.push(`${where}: the protocol mapper ${describeMapper(other)} is not allowed (only the organization membership and group membership mappers)`);
  }
  const labels: [string, string][] = [
    [MEMBERSHIP_MAPPER, "organization membership"],
    [GROUP_MAPPER, "organization group membership"],
  ];
  for (const [type, label] of labels) {
    if (ofType(type).length !== 1) problems.push(`${where}: exactly one ${label} mapper is required (has: ${ofType(type).length})`);
    const config = configOf(type);
    if (config["access.token.claim"] !== "true" || config["id.token.claim"] !== "true") {
      problems.push(`${where}: the ${label} mapper must write into the access token and the ID token`);
    }
  }
  const membership = configOf(MEMBERSHIP_MAPPER);
  if (membership["claim.name"] !== "organization") problems.push(`${where}: the membership mapper must write the claim "organization"`);
  if (membership["addOrganizationId"] === "true" || membership["addOrganizationAttributes"] === "true") {
    problems.push(`${where}: the membership mapper adds neither the organization id nor its attributes (the services read the alias and the groups)`);
  }
  if (configOf(GROUP_MAPPER)["addGroupRoleMappings"] === "true") {
    problems.push(`${where}: group role mappings must be off (Keycloak copies them into "realm_access" for every organization of the user)`);
  }
  if (!strings(client(realm, "web")?.["defaultClientScopes"]).includes(ORGANIZATION_SCOPE)) {
    problems.push(`web: "${ORGANIZATION_SCOPE}" must be one of its default client scopes (a request for ${ORGANIZATION_SCOPE}:<alias> finds it there)`);
  }
}

/** What every service account shares: a confidential client with its own secret, client credentials and nothing else. */
function checkServiceAccount(name: string, secretSetting: string, account: Record<string, unknown>, problems: string[]): void {
  if (account["publicClient"] !== false) problems.push(`${name}: must be a confidential client`);
  if (account["clientAuthenticatorType"] !== "client-secret") problems.push(`${name}: the client must log in with its secret`);
  if (account["serviceAccountsEnabled"] !== true) problems.push(`${name}: the service account must be on`);
  for (const flow of ["standardFlowEnabled", "implicitFlowEnabled", "directAccessGrantsEnabled"]) {
    if (account[flow] !== false) problems.push(`${name}: ${flow} must be off (a service account logs in with client credentials only)`);
  }
  // Its own placeholder: two clients with one secret could not be told apart, nor one of them be rotated.
  if (account["secret"] !== `\${${secretSetting}}`) problems.push(`${name}: the client secret must be the placeholder \${${secretSetting}}`);
}

function checkTenantsClient(tenants: Record<string, unknown>, realm: Realm, problems: string[]): void {
  checkServiceAccount("tenants", "TENANTS_CLIENT_SECRET", tenants, problems);
  // Since Keycloak 26.8 the Admin REST API accepts only tokens with this scope (and its audience): 401 otherwise.
  const scopes = strings(tenants["defaultClientScopes"]);
  if (!scopes.includes("kc-admin-api")) problems.push('tenants: default client scope "kc-admin-api" is missing (the Admin REST API answers 401 without it)');
  if (scopes.some((scope) => !["basic", "roles", "kc-admin-api"].includes(scope))) {
    problems.push("tenants: default client scopes are only basic, roles and kc-admin-api (no profile data in a service token)");
  }
  checkProtocolMappers("tenants", tenants, problems, false);
  const account = serviceAccountUser(realm, "tenants");
  const clientRoles = account && isRecord(account["clientRoles"]) ? account["clientRoles"] : {};
  const adminRoles = strings(clientRoles["realm-management"]).sort();
  if (adminRoles.join(",") !== [...TENANTS_ADMIN_ROLES].sort().join(",")) {
    problems.push(`tenants: the service account must hold exactly ${TENANTS_ADMIN_ROLES.join(", ")} (has: ${adminRoles.join(", ") || "none"})`);
  }
  if (account && (strings(account["realmRoles"]).length > 0 || Object.keys(clientRoles).some((key) => key !== "realm-management"))) {
    problems.push("tenants: the service account may hold no other roles");
  }
}

/**
 * A service account that only gets tokens and sends them to another service (payments, markets and the market maker
 * call trading, tenants calls markets). It holds no role of any kind and no admin scope, so the Admin REST API refuses
 * its token, and carries no profile data.
 */
function checkTokenClient(name: string, secretSetting: string, account: Record<string, unknown>, realm: Realm, problems: string[]): void {
  checkServiceAccount(name, secretSetting, account, problems);
  const defaults = strings(account["defaultClientScopes"]).sort();
  const optional = list(account["optionalClientScopes"]);
  if (defaults.join(",") !== "basic,roles") problems.push(`${name}: default client scopes are exactly basic and roles (has: ${defaults.join(", ") || "none"})`);
  if (optional.length > 0) problems.push(`${name}: no optional client scopes (a service token carries no profile data)`);
  if ([...defaults, ...optional].includes("kc-admin-api")) {
    problems.push(`${name}: "kc-admin-api" is not allowed (its token must never be one for the Admin REST API)`);
  }
  checkProtocolMappers(name, account, problems, true);
  const user = serviceAccountUser(realm, name);
  const clientRoles = user && isRecord(user["clientRoles"]) ? Object.values(user["clientRoles"]) : [];
  if (user && (list(user["realmRoles"]).length > 0 || clientRoles.some((roles) => list(roles).length > 0))) {
    problems.push(`${name}: the service account holds no realm role and no admin role`);
  }
}

function checkUsers(realm: Realm, problems: string[]): void {
  for (const user of list(realm["users"]).filter(isRecord)) {
    const name = String(user["username"]);
    for (const credential of list(user["credentials"]).filter(isRecord)) {
      if (!isPlaceholder(credential["value"])) problems.push(`user ${name}: a credential value must be a placeholder`);
      if (credential["temporary"] !== true) problems.push(`user ${name}: an imported password must be temporary`);
    }
    // An import does not turn "temporary" into the required action (seen with Keycloak 26.8): it has to be explicit.
    if (list(user["credentials"]).length > 0 && !strings(user["requiredActions"]).includes("UPDATE_PASSWORD")) {
      problems.push(`user ${name}: an imported password needs the required action UPDATE_PASSWORD`);
    }
    const retired = strings(user["realmRoles"]).filter((role) => RETIRED_ROLES.includes(role));
    if (retired.length > 0) {
      problems.push(`user ${name}: holds the retired realm role ${retired.join(", ")} (the tenant role is a group of the organization)`);
    }
  }
  const platformAdmins = list(realm["users"])
    .filter(isRecord)
    .filter((user) => strings(user["realmRoles"]).includes("platform-admin"));
  if (platformAdmins.length !== 1) problems.push("exactly one platform admin is created with the realm");
}

/**
 * The first platform admin is imported complete, so its first login changes the password and nothing else. Without an
 * address, a verified one or a name, Keycloak asks for them at that login and mails a verification link: the first
 * login in production would then hang on a working mail relay.
 */
function checkPlatformAdmin(realm: Realm, problems: string[]): void {
  const admin = list(realm["users"])
    .filter(isRecord)
    .find((user) => user["username"] === PLATFORM_ADMIN.username);
  if (!admin) {
    problems.push(`platform admin: no user is named ${PLATFORM_ADMIN.username}`);
    return;
  }
  if (admin["email"] !== PLATFORM_ADMIN.email) {
    problems.push(`platform admin: email must be the placeholder ${PLATFORM_ADMIN.email} (its first login would otherwise ask for an address and mail a link)`);
  }
  if (admin["emailVerified"] !== true) {
    problems.push("platform admin: emailVerified must be true (with verifyEmail on, its first login would otherwise wait for a mailed link)");
  }
  for (const key of ["firstName", "lastName"]) {
    const name = admin[key];
    if (typeof name !== "string" || name.trim() === "" || isPlaceholder(name)) {
      problems.push(`platform admin: ${key} must be a name written in the file (the user profile requires one, so the first login would ask for it)`);
    }
  }
  const actions = strings(admin["requiredActions"]);
  if (actions.join(",") !== "UPDATE_PASSWORD") {
    problems.push(`platform admin: UPDATE_PASSWORD is its only required action (has: ${actions.join(", ") || "none"})`);
  }
}

/** Nobody gets a retired role by default, and no realm role brings one along as a composite. */
function checkRetiredRoles(realm: Realm, problems: string[]): void {
  const defaultRole = isRecord(realm["defaultRole"]) ? realm["defaultRole"] : {};
  const defaultComposites = isRecord(defaultRole["composites"]) ? defaultRole["composites"] : {};
  // "defaultRoles" is the form older exports use; an import still honours it.
  const defaults = [...strings(defaultComposites["realm"]), ...strings(realm["defaultRoles"])];
  for (const role of RETIRED_ROLES.filter((retired) => defaults.includes(retired))) {
    problems.push(`realm role "${role}" is a default role (retired: nobody gets it by default)`);
  }
  const roles = isRecord(realm["roles"]) ? list(realm["roles"]["realm"]).filter(isRecord) : [];
  for (const role of roles) {
    const composites = isRecord(role["composites"]) ? strings(role["composites"]["realm"]) : [];
    for (const retired of RETIRED_ROLES.filter((name) => composites.includes(name))) {
      problems.push(`realm role ${String(role["name"])}: a composite that contains the retired role "${retired}"`);
    }
  }
}

/**
 * A client whose service account holds Admin REST API roles carries no audience mapper. With "chance" in its token
 * every service would accept it, and each of them would then hold a bearer token the Admin REST API accepts too. Such
 * a client calls other services through a second client without those roles (tenants-markets for tenants).
 */
function checkAdminClientsCarryNoAudience(realm: Realm, problems: string[]): void {
  for (const user of list(realm["users"]).filter(isRecord)) {
    const clientId = user["serviceAccountClientId"];
    const clientRoles = isRecord(user["clientRoles"]) ? user["clientRoles"] : {};
    if (typeof clientId !== "string" || strings(clientRoles["realm-management"]).length === 0) continue;
    const mappers = list(client(realm, clientId)?.["protocolMappers"]).filter(isRecord);
    if (mappers.some((mapper) => mapper["protocolMapper"] === AUDIENCE_MAPPER)) {
      problems.push(`${clientId}: a client whose service account holds admin roles must not carry an audience mapper (every service would accept its token)`);
    }
  }
}

/**
 * Anyone may register with any address, so an address counts only after its owner followed the mailed link: verifyEmail
 * on, and a mail server whose host, port, sender, encryption and login all come from the environment.
 */
function checkEmailVerification(realm: Realm, problems: string[]): void {
  if (realm["verifyEmail"] !== true) {
    problems.push("verifyEmail must be true (a self-registered address counts only after its owner followed the mailed link)");
  }
  const smtp = realm["smtpServer"];
  if (!isRecord(smtp)) {
    problems.push("smtpServer is missing (verifyEmail has no server to send its mail through)");
    return;
  }
  for (const [key, setting] of Object.entries(SMTP_SETTINGS)) {
    const expected = `\${${setting}}`;
    if (smtp[key] === expected) continue;
    const literal = SMTP_PRIVATE_KEYS.includes(key) && smtp[key] !== undefined && !isPlaceholder(smtp[key]);
    problems.push(`smtpServer.${key} must be the placeholder ${expected}${literal ? " (a literal puts the relay's address or login into a tracked file)" : ""}`);
  }
  // Keycloak reads more keys than these: authTokenClientSecret would be a secret in the file, and debug writes every
  // mail, its link included, into the server log.
  const known = [...Object.keys(SMTP_SETTINGS), ...SMTP_FIXED_KEYS];
  for (const key of Object.keys(smtp).filter((name) => !known.includes(name))) {
    problems.push(`smtpServer.${key} is not allowed (only ${known.join(", ")})`);
  }
}

/**
 * Whoever signs up chooses a password and may forget it: "Forgot Password?" mails the account's address a link that
 * sets a new one, which replaces the old. The flow behind it stays Keycloak's own, whose only proof is that link.
 */
function checkPasswordReset(realm: Realm, problems: string[]): void {
  // Without sign-up an admin creates every account and resets its password too.
  if (realm["registrationAllowed"] !== true) return;
  if (realm["resetPasswordAllowed"] !== true) {
    problems.push("resetPasswordAllowed must be true while people sign up themselves (a forgotten password would otherwise need an admin)");
  }
  const bound = realm["resetCredentialsFlow"];
  if (bound !== undefined && bound !== RESET_CREDENTIALS_FLOW) {
    problems.push(`resetCredentialsFlow must be Keycloak's "${RESET_CREDENTIALS_FLOW}" or left out (has: ${shown(bound)})`);
  }
  if (flowsIn(realm).some((flow) => flow["alias"] === RESET_CREDENTIALS_FLOW)) {
    problems.push(`authentication flow "${RESET_CREDENTIALS_FLOW}": must not be defined in the file (an import would replace Keycloak's flow, which resets a password only through the mailed link)`);
  }
}

/** Switches of the Google provider that stay off, each with what it would do when on. */
const GOOGLE_OFF: Readonly<Record<string, string>> = {
  hideOnLogin: "the login page offers Google next to the password form",
  linkOnly: "Google could then only be linked to an account, never log anybody in",
  authenticateByDefault: "every login would go to Google, past the password form",
  storeToken: "Google's tokens are not kept",
  addReadTokenRoleOnCreate: "Google's tokens are not kept, so nobody needs a role to read them",
};

/**
 * Google login: one provider, Google, on the login page next to the password form, with its client from the
 * environment. trustEmail makes an address that Google has verified count as verified here, so a Google user needs no
 * verification mail. The first login of a Google user runs Keycloak's first-login flow, which the file neither replaces
 * nor copies with a step that links silently.
 */
function checkGoogleLogin(realm: Realm, problems: string[]): void {
  const providers = list(realm["identityProviders"]);
  const isGoogle = (provider: unknown): provider is Record<string, unknown> => isRecord(provider) && provider["alias"] === GOOGLE_PROVIDER;
  for (const other of providers.filter((provider) => !isGoogle(provider))) {
    const name = isRecord(other) ? shown(other["alias"]) : "that is not an object";
    problems.push(`identity provider ${name}: not allowed (the only one is "${GOOGLE_PROVIDER}"; another provider needs rules of its own first)`);
  }
  const where = `identity provider ${GOOGLE_PROVIDER}`;
  const googles = providers.filter(isGoogle);
  const google = googles[0];
  if (!google || googles.length > 1) {
    problems.push(`${where}: exactly one is required (has: ${googles.length})`);
    return;
  }
  if (google["providerId"] !== "google") {
    problems.push(`${where}: providerId must be "google" (Keycloak's own Google provider, which sets Google's endpoints and issuer; has: ${shown(google["providerId"])})`);
  }
  if (google["enabled"] !== true) problems.push(`${where}: must be enabled`);
  if (google["trustEmail"] !== true) {
    problems.push(`${where}: trustEmail must be true (an address Google has verified counts as verified, without a second mail from us)`);
  }
  for (const [key, why] of Object.entries(GOOGLE_OFF)) {
    if (google[key] === true) problems.push(`${where}: ${key} must be off (${why})`);
  }
  const after = google["postBrokerLoginFlowAlias"];
  if (after !== undefined && after !== "") problems.push(`${where}: postBrokerLoginFlowAlias must be left out (has: ${shown(after)})`);

  const config = isRecord(google["config"]) ? google["config"] : {};
  for (const [key, setting] of Object.entries(GOOGLE_SETTINGS)) {
    const expected = `\${${setting}}`;
    if (config[key] === expected) continue;
    const literal = config[key] !== undefined && !isPlaceholder(config[key]);
    problems.push(`${where}: config.${key} must be the placeholder ${expected}${literal ? " (a literal puts the Google client into a tracked file)" : ""}`);
  }
  const scopes = typeof config["defaultScope"] === "string" ? config["defaultScope"].split(/\s+/).filter(Boolean) : [];
  if ([...scopes].sort().join(" ") !== [...GOOGLE_SCOPES].sort().join(" ")) {
    problems.push(`${where}: config.defaultScope must be "${GOOGLE_SCOPES.join(" ")}", in any order (has: ${shown(config["defaultScope"])})`);
  }
  if (config["syncMode"] !== GOOGLE_SYNC_MODE) {
    problems.push(`${where}: config.syncMode must be "${GOOGLE_SYNC_MODE}" (FORCE would overwrite the account's address from Google at every login; has: ${shown(config["syncMode"])})`);
  }
  for (const key of Object.keys(config).filter((name) => !GOOGLE_CONFIG_KEYS.includes(name))) {
    problems.push(`${where}: config.${key} is not allowed (only ${GOOGLE_CONFIG_KEYS.join(", ")})`);
  }

  for (const flow of flowsIn(realm)) {
    const alias = shown(flow["alias"]);
    if (alias === FIRST_BROKER_LOGIN_FLOW) {
      problems.push(`authentication flow "${alias}": must not be defined in the file (an import would replace Keycloak's flow, which asks the owner of an existing account before it links a provider to it)`);
    }
    if (list(flow["authenticationExecutions"]).filter(isRecord).some((step) => step["authenticator"] === AUTO_LINK_STEP)) {
      problems.push(`authentication flow "${alias}": the step ${AUTO_LINK_STEP} is not allowed (it links a provider's login to an existing account without asking its owner)`);
    }
  }
}

/** Returns every problem of the realm file; an empty list means it passes. */
export function checkRealm(realm: Realm): string[] {
  const problems: string[] = [];
  if (realm["realm"] !== "chance") problems.push('the realm must be called "chance"');
  if (realm["enabled"] !== true) problems.push("the realm must be enabled");
  if (realm["organizationsEnabled"] !== true) problems.push("organizations must be on (the tenant is an organization, ADR-033)");
  if (realm["sslRequired"] !== "external" && realm["sslRequired"] !== "all") problems.push("sslRequired must be external or all");
  if (realm["bruteForceProtected"] !== true) problems.push("brute-force protection must be on");
  const policy = realm["passwordPolicy"];
  if (typeof policy !== "string" || !/length\((1[2-9]|[2-9]\d)\)/.test(policy)) {
    problems.push("the password policy must require at least 12 characters");
  }
  const lifespan = realm["accessTokenLifespan"];
  if (typeof lifespan !== "number" || lifespan > 900) problems.push("access tokens must live at most 15 minutes");

  const roles = isRecord(realm["roles"]) ? list(realm["roles"]["realm"]).filter(isRecord).map((role) => role["name"]) : [];
  for (const role of REALM_ROLES) if (!roles.includes(role)) problems.push(`realm role "${role}" is missing`);
  checkRetiredRoles(realm, problems);
  checkOrganizationScope(realm, problems);

  const web = client(realm, "web");
  if (web) checkWebClient(web, problems);
  else problems.push('client "web" is missing');
  const tenants = client(realm, "tenants");
  if (tenants) checkTenantsClient(tenants, realm, problems);
  else problems.push('client "tenants" is missing');
  for (const [name, secretSetting] of Object.entries(TOKEN_CLIENTS)) {
    const account = client(realm, name);
    if (account) checkTokenClient(name, secretSetting, account, realm, problems);
    else problems.push(`client "${name}" is missing`);
  }
  for (const other of list(realm["clients"]).filter(isRecord)) {
    // A client nobody checks here could hold any flow, scope or mapper.
    if (!REALM_CLIENTS.includes(String(other["clientId"]))) {
      problems.push(`client ${String(other["clientId"])}: not an allowed client (allowed: ${REALM_CLIENTS.join(", ")})`);
    }
    if (typeof other["secret"] === "string" && !isPlaceholder(other["secret"])) {
      problems.push(`client ${String(other["clientId"])}: the secret must be a placeholder`);
    }
  }
  checkUsers(realm, problems);
  checkPlatformAdmin(realm, problems);
  checkAdminClientsCarryNoAudience(realm, problems);
  checkEmailVerification(realm, problems);
  checkPasswordReset(realm, problems);
  checkGoogleLogin(realm, problems);

  const used = placeholdersIn(realm);
  for (const name of used) if (!REALM_PLACEHOLDERS.includes(name)) problems.push(`placeholder ${name} is not in REALM_PLACEHOLDERS`);
  for (const name of REALM_PLACEHOLDERS) if (!used.includes(name)) problems.push(`REALM_PLACEHOLDERS lists ${name}, which the realm does not use`);
  return problems;
}
