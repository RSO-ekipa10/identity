// Static checks of the realm file, run by the unit tests on every pull request. The security settings and the token
// contract the services rely on (the organization claim with the member's role group, platform-admin, audience
// "chance") must not change by accident, and no secret may be written into the file.

export type Realm = Record<string, unknown>;

/** The realm role the services check. The tenant role is a group of the organization (token contract v2). */
export const REALM_ROLES = ["platform-admin"] as const;

/**
 * The tenant roles of token contract v1. The services read the tenant role from the member's group in the organization
 * and ignore "realm_access" for it, so a user holding one of these would only mislead whoever reads the token.
 */
export const RETIRED_ROLES: readonly string[] = ["tenant-admin", "trader"];

/**
 * Keycloak's right to an offline token, which lives for 30 days and renews itself. A password reset ends the sessions of
 * an account and not these, so whoever knew the old password could keep one. Unless the file has both the role and the
 * client scope of this name, an import sets them up and puts the role into the default role (tried with Keycloak 26.8.4).
 */
const OFFLINE_ROLE = "offline_access";

/** Audience of every token for our API; the services refuse other tokens. */
export const API_AUDIENCE = "chance";

/**
 * The login theme in themes/. It changes two things of Keycloak's: the organization picker shows each organization's
 * readable name and marks a suspended one, where Keycloak's own shows the tenant id and nothing else, and the box
 * "Sign out from other devices" is ticked where a new password or second factor is set.
 */
export const LOGIN_THEME = "chance";

/**
 * The client scope that puts the organization and the member's groups into a token, requested as
 * "chance-organization:<alias>". The built-in "organization" scope cannot get the group mapper through the realm file
 * (an import creates a scope by name, and the built-in one exists already), so this scope holds both mappers and the
 * web client uses it instead.
 */
export const ORGANIZATION_SCOPE = "chance-organization";
const MEMBERSHIP_MAPPER = "oidc-organization-membership-mapper";
const GROUP_MAPPER = "oidc-organization-group-membership-mapper";

/**
 * The realm's browser login. While organizations are on, Keycloak's own flow asks for the user name alone, and the
 * page after it tells too much: the organizations of a member of several, and, by the register link it shows only for
 * an unknown name, whether an account exists. Here the user name and the password share one page, and the
 * organization is picked only in a session that is signed in. Keycloak 26.8.2 cannot pick it right after the password:
 * its organization step does nothing for a user who is not signed in yet, and the login would fail.
 */
export const BROWSER_FLOW = "chance browser";
/**
 * The condition of the organization step: a user the session cookie has named. Keycloak gives every user it creates
 * the realm's default role; an import does not, so the file lists the role on the users it creates.
 */
export const KNOWN_USER_ROLE = "default-roles-chance";
/** The only steps of the browser login; another one needs a rule of its own here first. */
const BROWSER_STEPS = ["auth-cookie", "identity-provider-redirector", "conditional-user-role", "organization", "auth-username-password-form", "conditional-user-configured", "auth-otp-form"];

/**
 * The only admin roles of the tenants service account. The second is needed to add a member to an organization, and opens
 * far more (README.md, "Known limitations").
 */
export const TENANTS_ADMIN_ROLES = ["manage-organizations", "manage-users"];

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
 * The roles a client's tokens may carry, as far as the user has them ("scopeMappings" for realm roles,
 * "clientScopeMappings" for the roles of a client). A client that is not named here has none. Its tokens still name the
 * user, the audience and the organization; those do not come from roles.
 */
export const ROLES_IN_TOKENS: Readonly<Record<string, readonly string[]>> = {
  web: REALM_ROLES,
  tenants: TENANTS_ADMIN_ROLES.map((role) => `realm-management/${role}`),
};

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
/**
 * How long Keycloak waits for the relay, in milliseconds. It sends a mail inside the request, and by default for 10 s:
 * a few sign-ups at a relay that hangs would take all its threads, and nobody could sign in meanwhile.
 */
export const SMTP_TIME_LIMITS: Readonly<Record<string, string>> = { connectionTimeout: "3000", timeout: "3000", writeTimeout: "3000" };
/** The same for every mail server, so written into the file. */
const SMTP_FIXED_KEYS = ["fromDisplayName", ...Object.keys(SMTP_TIME_LIMITS)];
/** A literal here would be a relay's address or login in a tracked file. */
const SMTP_PRIVATE_KEYS = ["host", "user", "password"];

/**
 * Keycloak's built-in flow behind "Forgot Password?": it mails the account's address a link that sets a new password,
 * and leaves everybody signed in who was, unless the person ticks a box on the page of the new password.
 */
export const RESET_CREDENTIALS_FLOW = "reset credentials";
/**
 * The realm's own flow has the same steps and one more: after the mailed link every session of the account ends. A
 * reset is what somebody does who fears that another person is in.
 */
export const CHANCE_RESET_CREDENTIALS_FLOW = "chance reset credentials";
const END_SESSIONS_STEP = "user-session-limits";
/** In this order: a link nobody followed must end no session. */
const RESET_STEPS = ["reset-credentials-choose-user", "reset-credential-email", END_SESSIONS_STEP, "reset-password"];
const RESET_SECOND_FACTOR_STEPS = ["conditional-user-configured", "reset-otp"];
/** Keycloak ends as many of the oldest sessions as it takes to stay within the limit with the login that follows. */
const END_SESSIONS_SETTINGS: Readonly<Record<string, string>> = { userRealmLimit: "1", behavior: "Terminate oldest session" };

/**
 * Google as a second way to log in, next to the password (identity brokering). The OAuth client is made in the Google
 * Cloud Console at deploy, so its id and secret come from the environment. Keycloak's provider "google" knows Google's
 * endpoints and issuer itself and fails the import on another issuer, so the config holds the client, the scopes, the
 * sync mode and the claim every login needs, and nothing else.
 */
export const GOOGLE_PROVIDER = "google";
export const GOOGLE_SETTINGS: Readonly<Record<string, string>> = {
  clientId: "GOOGLE_CLIENT_ID",
  clientSecret: "GOOGLE_CLIENT_SECRET",
};
export const GOOGLE_SCOPES: readonly string[] = ["openid", "email", "profile"];
/** The profile comes from Google at the first login only; FORCE would overwrite the account's address at every login. */
const GOOGLE_SYNC_MODE = "IMPORT";
/**
 * Keycloak's "essential claim": a login whose ID token does not hold it ends before any account is made or found.
 * Without it, an address Google has not verified gets an account that waits for the mailed link. The owner of the
 * address who follows that link proves it for whoever made the account, and is not asked for a password, because an
 * account from a provider needs none.
 */
export const VERIFIED_ADDRESS_ONLY: Readonly<Record<string, string>> = { filteredByClaim: "true", claimFilterName: "email_verified", claimFilterValue: "true" };
const GOOGLE_CONFIG_KEYS = [...Object.keys(GOOGLE_SETTINGS), "defaultScope", "syncMode", ...Object.keys(VERIFIED_ADDRESS_ONLY)];

/**
 * Keycloak's built-in flow for the first login through a provider. No provider of the realm runs it: its review page
 * lets the person change the address the provider sent, and for an account that exists it accepts a mailed link, which
 * proves the address and leaves the account the password somebody else may have chosen.
 */
export const FIRST_BROKER_LOGIN_FLOW = "first broker login";
/** The step that links a provider's login to an existing account without asking anybody. */
const AUTO_LINK_STEP = "idp-auto-link";

/**
 * The realm's own first-login flow, for Google and as the realm's default for a provider added later. A new address
 * and user name get a new account (idp-create-user-if-unique); otherwise the person confirms the link
 * (idp-confirm-link) and signs in with the existing account's password (idp-username-password-form), then with its
 * one-time code when it has one. Whoever does not know the password uses "Forgot Password?" on that page: the reset
 * mail goes to the account's address, and the new password replaces the old one.
 */
export const CHANCE_FIRST_BROKER_LOGIN_FLOW = "chance first broker login";
/** The only steps of that flow; another one needs a rule of its own here first. */
const FIRST_BROKER_LOGIN_STEPS = ["idp-create-user-if-unique", "idp-confirm-link", "idp-username-password-form", "conditional-user-configured", "auth-otp-form"];
/** Steps of Keycloak that would undo the flow, each with what it does. */
const FORBIDDEN_BROKER_STEPS: Readonly<Record<string, string>> = {
  "idp-review-profile": "its page lets the person change the address the provider sent, so the new account could carry somebody else's",
  "idp-email-verification": "a mailed link proves the address and leaves the existing account the password a stranger may have chosen",
  [AUTO_LINK_STEP]: "it links a provider's login to an existing account without asking its owner",
  "idp-detect-existing-broker-user": "it takes the existing account without any proof",
  "idp-confirm-override-link": "it replaces the provider login the account is linked to",
};

/**
 * A Google user's name here is "google." and Google's id of the account, set by the provider's only mapper. Keycloak
 * looks for an existing account by the address and then by the user name the new one would get, which by default is
 * what the provider calls the person: somebody who signed up under that name would catch the person's first Google
 * login at "Account already exists". An address as a user name would do the same, so the user profile refuses "@".
 */
export const GOOGLE_USERNAME_TEMPLATE = "google.${CLAIM.sub}";
const USERNAME_MAPPER = "oidc-username-idp-mapper";
const USERNAME_MAPPER_KEYS = ["template", "target", "syncMode"];
const USER_PROFILE_PROVIDER = "org.keycloak.userprofile.UserProfileProvider";
/** Names the user name pattern has to take, and one it has to refuse. */
const USERNAMES = { allowed: ["google.112233445566778899", "platform-admin"], refused: "somebody@example.com" };

/** Keycloak keeps the description of a flow, a client, a role and a client scope in a column of this many characters. */
export const MAX_DESCRIPTION = 255;

/**
 * Sign-up runs the realm's own flow, so the file states every step of it. With verifyEmail on, Keycloak's password
 * step keeps the password off the form, stores none and gives the new account the required action UPDATE_PASSWORD,
 * which runs after the mailed link: whoever proves the address chooses the password. A password typed into the form
 * would belong to whoever signed up, and would still open the account after the address's owner followed the link.
 */
export const REGISTRATION_FLOW = "chance registration";
const BUILT_IN_REGISTRATION_FLOW = "registration";
const REGISTRATION_FORM = "registration-page-form";
const PASSWORD_STEP = "registration-password-action";
/** The password step's option that puts the password back on the form. */
export const ALWAYS_SET_PASSWORD = "always_set_password_on_register_form";

/**
 * The required actions the realm relies on, each with what it is for. A file that lists any action replaces Keycloak's
 * defaults, so the file lists them all.
 */
export const REQUIRED_ACTIONS: Readonly<Record<string, string>> = {
  VERIFY_EMAIL: "a new account proves its address by the mailed link",
  UPDATE_PASSWORD: "a new account chooses its password after that link, the platform admin at its first login",
  UPDATE_EMAIL: "Keycloak adds it switched off, and only while it is on do the profile forms and the account console show the address read-only",
  UPDATE_PROFILE: "an admin asks a user for a complete profile with it",
  VERIFY_PROFILE: "a profile that lacks a required field is completed at the next login",
};

/**
 * The longest lifetimes, in seconds: of a login page (Keycloak's default is 1800), of a required action's page such as
 * the new password after the mailed link, and of a link that a user's own request mails (verification, reset).
 */
export const MAX_LIFESPANS: Readonly<Record<string, number>> = {
  accessCodeLifespanLogin: 900,
  accessCodeLifespanUserAction: 300,
  actionTokenGeneratedByUserLifespan: 300,
  // The session in the browser: how long unused, and how long at all.
  ssoSessionIdleTimeout: 1800,
  ssoSessionMaxLifespan: 36_000,
};

/** Further settings of the login that would weaken it without anything failing. Left out, Keycloak's own values count. */
export const LOGIN_SETTINGS: Readonly<Record<string, unknown>> = {
  // Wrong passwords: ten, then a minute, growing to a quarter of an hour. For good would let a stranger lock anybody out.
  failureFactor: 10,
  waitIncrementSeconds: 60,
  maxFailureWaitSeconds: 900,
  permanentLockout: false,
  // A session that outlives the browser.
  rememberMe: false,
  // An address leads to one account, by a reset as by Google.
  duplicateEmailsAllowed: false,
};

/** The only attributes of the web client. Others switch on more ways to a token, or lifetimes of its own. */
const WEB_ATTRIBUTES = ["pkce.code.challenge.method", "post.logout.redirect.uris"];

/** What the verification mail tells a person who never signed up, in its plain and its HTML part. */
export const VERIFICATION_MAIL_WARNING = "If you did not create this account, do not click the link and ignore this mail";
const VERIFICATION_MAIL_KEYS = ["emailVerificationBody", "emailVerificationBodyHtml"];

/**
 * No user changes their own address; an admin does it on request. With UPDATE_EMAIL on, a change goes through a link
 * mailed to the new address, and that link works in any browser: whoever follows it moves the asking account to the
 * address and marks it verified. A stranger's account could so take over an address whose owner clicks. Switching the
 * action off is worse (the forms would change the address in place), so its link is made useless instead: it expires
 * after a second, and the mail does not carry it.
 */
export const UPDATE_EMAIL_LIFESPAN = "actionTokenGeneratedByUserLifespan.update-email";
export const EMAIL_CHANGE_WARNING = "Nothing was changed, and this mail has no link to follow";
const EMAIL_CHANGE_KEYS = ["emailUpdateConfirmationBody", "emailUpdateConfirmationBodyHtml"];

/**
 * The realm attributes of the file, each with its value and what it is for. No other is allowed: an attribute can
 * change behaviour without a word, as a lifetime per kind of link ("actionTokenGeneratedByUserLifespan.verify-email")
 * overrides the realm's limit for that link.
 */
export const REALM_ATTRIBUTES: Readonly<Record<string, { value: string; why: string }>> = {
  CreateDefaultClientScopes: { value: "true", why: "an import with client scopes of its own creates none of the built-in ones otherwise" },
  [UPDATE_EMAIL_LIFESPAN]: { value: "1", why: "one second, so the link of an e-mail change never works: followed in any browser it would move the asking account to that address, verified" },
};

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

const flowNamed = (realm: Realm, alias: unknown): Record<string, unknown> | undefined =>
  typeof alias === "string" ? flowsIn(realm).find((flow) => flow["alias"] === alias) : undefined;

/** A flow's own steps, a subflow counting as one. */
const stepsIn = (flow: Record<string, unknown> | undefined): Record<string, unknown>[] => list(flow?.["authenticationExecutions"]).filter(isRecord);

/** The settings of a step that names a config ("authenticatorConfig"); none when it names nothing the file has. */
function settingsOf(realm: Realm, alias: unknown): Record<string, unknown> {
  const config = typeof alias === "string" ? list(realm["authenticatorConfig"]).filter(isRecord).find((candidate) => candidate["alias"] === alias) : undefined;
  return isRecord(config?.["config"]) ? config["config"] : {};
}

/** An authenticator of a flow, with the flow that holds it and the subflow steps that lead there, outermost first. */
type Step = { authenticator: string; requirement: unknown; priority: unknown; config: unknown; flow: string; via: Record<string, unknown>[] };

/** The authenticators of a flow with every subflow opened. A subflow the file lacks, or one inside itself, is a problem. */
function stepsOf(realm: Realm, alias: string, where: string, problems: string[], via: Record<string, unknown>[] = [], open: string[] = [alias]): Step[] {
  const flow = flowNamed(realm, alias);
  if (!flow) {
    problems.push(`${where}: the subflow "${alias}" must be defined in the file`);
    return [];
  }
  return stepsIn(flow).flatMap((step): Step[] => {
    if (step["authenticatorFlow"] !== true) {
      return [{ authenticator: shown(step["authenticator"]), requirement: step["requirement"], priority: step["priority"], config: step["authenticatorConfig"], flow: alias, via }];
    }
    const subflow = shown(step["flowAlias"]);
    if (open.includes(subflow)) {
      problems.push(`${where}: the subflow "${subflow}" contains itself`);
      return [];
    }
    return stepsOf(realm, subflow, where, problems, [...via, step], [...open, subflow]);
  });
}

/** Whether Keycloak can reach the step at all, and whether it does so for every user (no condition on the way). */
const reachable = (step: Step): boolean => step.requirement !== "DISABLED" && step.via.every((parent) => parent["requirement"] !== "DISABLED");
const unconditional = (step: Step): boolean => step.via.every((parent) => parent["requirement"] === "REQUIRED" || parent["requirement"] === "ALTERNATIVE");

/**
 * Whether a flow asks for the one-time code after that password step: in a CONDITIONAL subflow of the password's own
 * flow and later than the password, with the condition conditional-user-configured and auth-otp-form, each once and
 * REQUIRED. An account without a code skips the subflow; one with a code cannot.
 */
function asksCodeAfter(password: Step | undefined, steps: Step[]): boolean {
  const running = (authenticator: string) => steps.filter((step) => step.authenticator === authenticator && reachable(step));
  const [condition, ...moreConditions] = running("conditional-user-configured");
  const [code, ...moreCodes] = running("auth-otp-form");
  const gate = code?.via.at(-1);
  return (
    password !== undefined &&
    condition !== undefined &&
    code !== undefined &&
    moreConditions.length + moreCodes.length === 0 &&
    condition.requirement === "REQUIRED" &&
    code.requirement === "REQUIRED" &&
    condition.flow === code.flow &&
    code.via.length === password.via.length + 1 &&
    password.via.every((parent, depth) => parent === code.via[depth]) &&
    gate?.["requirement"] === "CONDITIONAL" &&
    typeof gate["priority"] === "number" &&
    typeof password.priority === "number" &&
    gate["priority"] > password.priority
  );
}

/** The realm's own texts for the English pages and mails; a key that is missing keeps Keycloak's text. */
function englishTexts(realm: Realm): Record<string, unknown> {
  const texts = isRecord(realm["localizationTexts"]) ? realm["localizationTexts"]["en"] : undefined;
  return isRecord(texts) ? texts : {};
}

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
  for (const key of Object.keys(attributes).filter((name) => !WEB_ATTRIBUTES.includes(name))) {
    problems.push(`web: the attribute ${key} is not allowed (only ${WEB_ATTRIBUTES.join(", ")})`);
  }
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
 * The realm's own client scope: exactly one, the organization scope (Keycloak's offline_access is in the file for another
 * reason, see OFFLINE_ROLE), with the membership mapper (claim
 * "organization", access and ID token) and the group mapper next to it (access and ID token, group role mappings off).
 * Roles on an organization group are copied into "realm_access" for every organization of the user, which would leak a
 * role of one organization into another, so the group mapper never adds them.
 */
function checkOrganizationScope(realm: Realm, problems: string[]): void {
  const scopes = list(realm["clientScopes"]).filter(isRecord);
  for (const other of scopes.filter((scope) => scope["name"] !== ORGANIZATION_SCOPE && scope["name"] !== OFFLINE_ROLE)) {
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
  const held = strings(admin["realmRoles"]);
  if (held.some((role) => !["platform-admin", KNOWN_USER_ROLE].includes(role)) || Object.keys(isRecord(admin["clientRoles"]) ? admin["clientRoles"] : {}).length > 0) {
    problems.push(`platform admin: holds platform-admin and ${KNOWN_USER_ROLE} and no other role (an admin role of Keycloak would open every account and the realm)`);
  }
  const actions = strings(admin["requiredActions"]);
  if (actions.join(",") !== "UPDATE_PASSWORD") {
    problems.push(`platform admin: UPDATE_PASSWORD is its only required action (has: ${actions.join(", ") || "none"})`);
  }
}

/** Roles that only a user of the file or an admin's hand may give: by default or inside another role they are everybody's. */
const GIVEN_BY_HAND: readonly string[] = [...REALM_ROLES, OFFLINE_ROLE];

/** Nobody gets a retired role, platform-admin or an offline token by default, by a group or inside another role. */
function checkRetiredRoles(realm: Realm, problems: string[]): void {
  const defaultRole = isRecord(realm["defaultRole"]) ? realm["defaultRole"] : {};
  const defaultComposites = isRecord(defaultRole["composites"]) ? defaultRole["composites"] : {};
  // "defaultRoles" is the form older exports use; an import still honours it.
  const defaults = [...strings(defaultComposites["realm"]), ...strings(realm["defaultRoles"])];
  for (const role of GIVEN_BY_HAND.filter((one) => defaults.includes(one))) {
    problems.push(`realm role "${role}" is a default role (everybody who signs up would hold it)`);
  }
  // A group of the realm, a default one above all, hands its roles to its members. The tenants' groups are in organizations.
  for (const key of ["groups", "defaultGroups"]) if (list(realm[key]).length > 0) problems.push(`${key}: the realm has no groups of its own`);
  for (const role of RETIRED_ROLES.filter((retired) => defaults.includes(retired))) {
    problems.push(`realm role "${role}" is a default role (retired: nobody gets it by default)`);
  }
  const roles = isRecord(realm["roles"]) ? list(realm["roles"]["realm"]).filter(isRecord) : [];
  for (const role of roles) {
    const composites = isRecord(role["composites"]) ? strings(role["composites"]["realm"]) : [];
    for (const retired of RETIRED_ROLES.filter((name) => composites.includes(name))) {
      problems.push(`realm role ${String(role["name"])}: a composite that contains the retired role "${retired}"`);
    }
    for (const hidden of GIVEN_BY_HAND.filter((name) => composites.includes(name))) {
      problems.push(`realm role ${String(role["name"])}: a composite that contains "${hidden}"`);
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
 * No client has Keycloak's "Full scope allowed", which is on unless the file says otherwise and puts every role of the
 * user into every token. All users have the roles of Keycloak's account API, so each service that is sent a user's
 * token could use it there: change the person's name, or take away their Google login. What a client's tokens carry
 * instead is mapped role by role, and exactly as ROLES_IN_TOKENS says.
 */
function checkRolesInTokens(realm: Realm, problems: string[]): void {
  for (const one of list(realm["clients"]).filter(isRecord)) {
    if (one["fullScopeAllowed"] !== false) {
      problems.push(`${shown(one["clientId"])}: fullScopeAllowed must be false (its tokens would carry every role of the user, those of Keycloak's account API included; has: ${shown(one["fullScopeAllowed"])})`);
    }
  }
  const ofClients = isRecord(realm["clientScopeMappings"]) ? Object.entries(realm["clientScopeMappings"]) : [];
  const mapped = [["", realm["scopeMappings"]] as const, ...ofClients.map(([owner, mappings]) => [`${owner}/`, mappings] as const)].flatMap(([owner, mappings]) =>
    list(mappings)
      .filter(isRecord)
      .flatMap((mapping) => strings(mapping["roles"]).map((role) => ({ holder: shown(mapping["client"] ?? mapping["clientScope"]), role: `${owner}${role}` }))),
  );
  for (const { holder, role } of mapped) {
    if (!ROLES_IN_TOKENS[holder]?.includes(role)) problems.push(`${holder}: its tokens must not carry the role ${role} (no scope mapping for it)`);
  }
  for (const [holder, roles] of Object.entries(ROLES_IN_TOKENS)) {
    for (const role of roles.filter((wanted) => !mapped.some((one) => one.holder === holder && one.role === wanted))) {
      problems.push(`${holder}: a scope mapping for the role ${role} is missing (its tokens would not carry it, also for a user who has it)`);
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
  for (const [key, limit] of Object.entries(SMTP_TIME_LIMITS)) {
    if (smtp[key] !== limit) problems.push(`smtpServer.${key} must be "${limit}" (a relay that hangs holds a thread of Keycloak for so long)`);
  }
  // Keycloak reads more keys than these: authTokenClientSecret would be a secret in the file, and debug writes every
  // mail, its link included, into the server log.
  const known = [...Object.keys(SMTP_SETTINGS), ...SMTP_FIXED_KEYS];
  for (const key of Object.keys(smtp).filter((name) => !known.includes(name))) {
    problems.push(`smtpServer.${key} is not allowed (only ${known.join(", ")})`);
  }
}

/**
 * The sign-up flow is the realm's own and holds one step, the form; the form holds the password step once, required
 * (without it a new account would get neither a password nor the action that asks for one), and nothing switches that
 * step back to a password on the form.
 */
function checkRegistrationSetsPasswordAfterVerification(realm: Realm, problems: string[]): void {
  // Nobody signs up: there is no form whose password could come too early.
  if (realm["registrationAllowed"] !== true) return;
  const bound = realm["registrationFlow"];
  if (bound !== REGISTRATION_FLOW) {
    const builtIn = bound === undefined || bound === BUILT_IN_REGISTRATION_FLOW;
    problems.push(`registrationFlow must be "${REGISTRATION_FLOW}" (${builtIn ? `the file cannot state the steps of Keycloak's "${BUILT_IN_REGISTRATION_FLOW}"; ` : ""}has: ${shown(bound)})`);
  }
  const where = `registration flow "${REGISTRATION_FLOW}"`;
  const top = flowNamed(realm, REGISTRATION_FLOW);
  if (!top) {
    problems.push(`${where}: must be defined in the file`);
    return;
  }
  const [formStep, ...beside] = stepsIn(top);
  if (!formStep || beside.length > 0 || formStep["authenticator"] !== REGISTRATION_FORM || formStep["authenticatorFlow"] !== true || formStep["requirement"] !== "REQUIRED") {
    problems.push(`${where}: its only step must be the sign-up form (${REGISTRATION_FORM}, REQUIRED); a step beside it could create an account past the form`);
    return;
  }
  const form = flowNamed(realm, formStep["flowAlias"]);
  if (form?.["providerId"] !== "form-flow") {
    problems.push(`${where}: the sign-up form ${shown(formStep["flowAlias"])} must be a flow of the file with providerId form-flow`);
    return;
  }
  const passwordSteps = stepsIn(form).filter((step) => step["authenticator"] === PASSWORD_STEP);
  const [passwordStep] = passwordSteps;
  if (!passwordStep || passwordSteps.length > 1 || passwordStep["requirement"] !== "REQUIRED") {
    problems.push(`${where}: the sign-up form must hold the step ${PASSWORD_STEP} once, REQUIRED (with verifyEmail on it gives the new account UPDATE_PASSWORD, so the password follows the mailed link)`);
    return;
  }
  if (String(settingsOf(realm, passwordStep["authenticatorConfig"])[ALWAYS_SET_PASSWORD]).toLowerCase() === "true") {
    problems.push(`${where}: the step ${PASSWORD_STEP} must not set ${ALWAYS_SET_PASSWORD} (a password typed into the form still opens the account after the owner of the address followed the mailed link)`);
  }
}

/** Every action of REQUIRED_ACTIONS once and on, and the address proven before the password is chosen. */
function checkRequiredActions(realm: Realm, problems: string[]): void {
  const deletion = list(realm["requiredActions"]).filter(isRecord).find((action) => action["alias"] === "delete_account");
  if (deletion?.["enabled"] !== false) problems.push("required action delete_account must be in the list and off (credits and shares would stay behind without an owner)");
  const actions = list(realm["requiredActions"]).filter(isRecord);
  if (actions.length === 0) {
    problems.push("requiredActions must be listed (Keycloak's defaults leave UPDATE_EMAIL off, and a user's address is then editable on the profile forms)");
    return;
  }
  const named = (alias: string) => actions.filter((action) => action["alias"] === alias);
  for (const [alias, why] of Object.entries(REQUIRED_ACTIONS)) {
    const [action, ...again] = named(alias);
    if (!action || again.length > 0 || action["enabled"] !== true || action["providerId"] !== alias) {
      problems.push(`required action ${alias}: must be listed once, enabled, with the providerId ${alias} (${why})`);
    }
  }
  // Keycloak runs a user's pending actions in the order of their priority, lowest first.
  const [verify, password] = ["VERIFY_EMAIL", "UPDATE_PASSWORD"].map((alias) => named(alias)[0]?.["priority"]);
  if (typeof verify !== "number" || typeof password !== "number" || verify >= password) {
    problems.push(`required action VERIFY_EMAIL must run before UPDATE_PASSWORD, by a lower priority (has: ${shown(verify)} and ${shown(password)}); the session that signed up would otherwise choose the password`);
  }
  const updateEmail = named("UPDATE_EMAIL")[0]?.["config"];
  if (isRecord(updateEmail) && String(updateEmail["verifyEmail"]).toLowerCase() === "false") {
    problems.push('required action UPDATE_EMAIL: config.verifyEmail must not be "false" (an address would change without a mail to it)');
  }
}

/** Login pages, the pages of required actions and mailed links stop working soon. */
function checkLifespans(realm: Realm, problems: string[]): void {
  for (const [key, longest] of Object.entries(MAX_LIFESPANS)) {
    const seconds = realm[key];
    if (typeof seconds !== "number" || !Number.isInteger(seconds) || seconds < 1 || seconds > longest) {
      problems.push(`${key} must be a number of seconds from 1 to ${longest} (has: ${shown(seconds)})`);
    }
  }
}

/**
 * The verification mail carries its link and tells a person who never signed up to leave it alone. Keycloak formats
 * the text as a message pattern, in which an apostrophe starts a quotation and is dropped.
 */
function checkVerificationMail(realm: Realm, problems: string[]): void {
  const texts = englishTexts(realm);
  for (const key of VERIFICATION_MAIL_KEYS) {
    const text = texts[key];
    const where = `localizationTexts.en.${key}`;
    if (typeof text !== "string" || !text.includes("{0}") || !text.includes(VERIFICATION_MAIL_WARNING)) {
      problems.push(`${where} must hold the link {0} and the sentence "${VERIFICATION_MAIL_WARNING}"`);
    } else if (text.includes("'")) {
      problems.push(`${where} must not contain an apostrophe (in a message pattern it starts a quotation and is dropped)`);
    }
  }
}

/** The mail of an e-mail change says that nothing changed and carries no link, in both of its parts. */
function checkNoEmailChangeByMail(realm: Realm, problems: string[]): void {
  const texts = englishTexts(realm);
  for (const key of EMAIL_CHANGE_KEYS) {
    const text = texts[key];
    const where = `localizationTexts.en.${key}`;
    if (typeof text !== "string" || !text.includes(EMAIL_CHANGE_WARNING)) {
      problems.push(`${where} must say "${EMAIL_CHANGE_WARNING}" (Keycloak's own text asks the reader to follow the link)`);
    } else if (text.includes("{0}")) {
      problems.push(`${where} must leave out the link {0} (whoever follows it moves the asking account to that address)`);
    } else if (text.includes("'")) {
      problems.push(`${where} must not contain an apostrophe (in a message pattern it starts a quotation and is dropped)`);
    }
  }
}

/** Exactly the attributes of REALM_ATTRIBUTES, with their values. */
function checkRealmAttributes(realm: Realm, problems: string[]): void {
  const attributes = isRecord(realm["attributes"]) ? realm["attributes"] : {};
  for (const [key, { value, why }] of Object.entries(REALM_ATTRIBUTES)) {
    if (attributes[key] !== value) problems.push(`realm attribute ${key} must be "${value}" (${why}; has: ${shown(attributes[key])})`);
  }
  for (const key of Object.keys(attributes).filter((name) => !(name in REALM_ATTRIBUTES))) {
    problems.push(`realm attribute ${key}: not allowed (only ${Object.keys(REALM_ATTRIBUTES).join(", ")}; a lifetime per kind of link, for one, would override the realm's limit)`);
  }
}

/**
 * One language. The realm's own mail texts are English; in another language Keycloak would send its own, with the
 * link of an e-mail change and without the warning of the verification mail.
 */
function checkLocales(realm: Realm, problems: string[]): void {
  if (realm["internationalizationEnabled"] !== false) {
    problems.push(`internationalizationEnabled must be false (the realm's mail texts exist in English only; has: ${shown(realm["internationalizationEnabled"])})`);
  }
  const locales = [...strings(realm["supportedLocales"]), ...(realm["defaultLocale"] === undefined || realm["defaultLocale"] === "" ? [] : [shown(realm["defaultLocale"])])];
  const others = locales.filter((locale) => locale !== "en");
  if (others.length > 0) problems.push(`supportedLocales and defaultLocale may only name "en" (has: ${others.join(", ")})`);
}

/** The profile a component holds: Keycloak keeps it as one JSON string in the component's config. */
function userProfileIn(realm: Realm): Record<string, unknown>[] | undefined {
  const components = isRecord(realm["components"]) ? list(realm["components"][USER_PROFILE_PROVIDER]).filter(isRecord) : [];
  const [component, ...more] = components;
  if (!component || more.length > 0 || component["providerId"] !== "declarative-user-profile") return undefined;
  const [text] = isRecord(component["config"]) ? strings(component["config"]["kc.user.profile.config"]) : [];
  try {
    const profile: unknown = JSON.parse(text ?? "");
    return isRecord(profile) ? list(profile["attributes"]).filter(isRecord) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The user profile is Keycloak's default with one more rule: no "@" in a user name. A realm file that holds a profile
 * replaces the default, so the file keeps Keycloak's own checks of the user name, and the address and the name stay
 * required and open to the user: the sign-up form is where they are typed.
 */
function checkUserProfile(realm: Realm, problems: string[]): void {
  const where = "user profile";
  const attributes = userProfileIn(realm);
  if (!attributes || attributes.length === 0) {
    problems.push(`${where}: exactly one ${USER_PROFILE_PROVIDER} component (declarative-user-profile) with the profile as JSON in kc.user.profile.config is required`);
    return;
  }
  const attribute = (name: string) => attributes.find((candidate) => candidate["name"] === name);
  const username = attribute("username");
  const validations = isRecord(username?.["validations"]) ? username["validations"] : {};
  const pattern = isRecord(validations["pattern"]) ? validations["pattern"]["pattern"] : undefined;
  const keepsOutAt = (): boolean => {
    try {
      const allowed = new RegExp(typeof pattern === "string" ? pattern : "$^");
      return !allowed.test(USERNAMES.refused) && USERNAMES.allowed.every((name) => allowed.test(name));
    } catch {
      return false;
    }
  };
  if (!keepsOutAt()) {
    problems.push(`${where}: the user name needs a pattern that refuses "@" and takes ${USERNAMES.allowed.join(" and ")} (a user name that is somebody's address would catch that person's first Google login)`);
  }
  for (const validation of ["length", "username-prohibited-characters", "up-username-not-idn-homograph"]) {
    if (!isRecord(validations[validation])) problems.push(`${where}: the user name must keep Keycloak's validation ${validation}`);
  }
  for (const name of ["email", "firstName", "lastName"]) {
    const found = attribute(name);
    const editors = isRecord(found?.["permissions"]) ? strings(found["permissions"]["edit"]) : [];
    const requiredOf = isRecord(found?.["required"]) ? strings(found["required"]["roles"]) : [];
    if (!editors.includes("user") || !requiredOf.includes("user")) {
      problems.push(`${where}: ${name} must be required of the user and editable by the user (the sign-up form asks for it)`);
    }
  }
}

/** The database refuses a longer description ("value too long for type character varying(255)"), and with it the import. */
function checkDescriptions(realm: Realm, problems: string[]): void {
  const described: [kind: string, items: unknown, name: string][] = [
    ["authentication flow", realm["authenticationFlows"], "alias"],
    ["client", realm["clients"], "clientId"],
    ["realm role", isRecord(realm["roles"]) ? realm["roles"]["realm"] : [], "name"],
    ["client scope", realm["clientScopes"], "name"],
  ];
  for (const [kind, items, name] of described) {
    for (const item of list(items).filter(isRecord)) {
      const description = item["description"];
      if (typeof description === "string" && description.length > MAX_DESCRIPTION) {
        problems.push(`${kind} ${shown(item[name])}: the description has ${description.length} characters, and Keycloak keeps at most ${MAX_DESCRIPTION}`);
      }
    }
  }
}

/**
 * Whoever signs up chooses a password and may forget it: "Forgot Password?" mails the account's address a link that
 * sets a new one, which replaces the old. The realm's own flow asks for that link, ends every session of the account
 * and only then has a new password chosen.
 */
function checkPasswordReset(realm: Realm, problems: string[]): void {
  // Without sign-up an admin creates every account and resets its password too.
  if (realm["registrationAllowed"] !== true) return;
  if (realm["resetPasswordAllowed"] !== true) {
    problems.push("resetPasswordAllowed must be true while people sign up themselves (a forgotten password would otherwise need an admin)");
  }
  const bound = realm["resetCredentialsFlow"];
  if (bound !== CHANCE_RESET_CREDENTIALS_FLOW) {
    problems.push(`resetCredentialsFlow must be "${CHANCE_RESET_CREDENTIALS_FLOW}" (Keycloak's own flow leaves the account's other sessions signed in; has: ${shown(bound)})`);
  }
  if (flowNamed(realm, RESET_CREDENTIALS_FLOW)) {
    problems.push(`authentication flow "${RESET_CREDENTIALS_FLOW}": must not be defined in the file (it would stand in for Keycloak's flow of that name; the realm's own is "${CHANCE_RESET_CREDENTIALS_FLOW}")`);
  }
  const where = `reset flow "${CHANCE_RESET_CREDENTIALS_FLOW}"`;
  const top = flowNamed(realm, CHANCE_RESET_CREDENTIALS_FLOW);
  if (top?.["topLevel"] !== true || top["providerId"] !== "basic-flow") {
    problems.push(`${where}: must be defined in the file as a top-level flow with providerId basic-flow`);
    return;
  }
  const steps = stepsOf(realm, CHANCE_RESET_CREDENTIALS_FLOW, where, problems);
  const known = [...RESET_STEPS, ...RESET_SECOND_FACTOR_STEPS];
  for (const step of steps.filter((candidate) => !known.includes(candidate.authenticator))) {
    problems.push(`${where}: the step ${step.authenticator} is not allowed (only ${known.join(", ")})`);
  }
  const required = RESET_STEPS.map((authenticator) => {
    const [step, ...again] = steps.filter((candidate) => candidate.authenticator === authenticator);
    return again.length === 0 && step?.via.length === 0 && step.requirement === "REQUIRED" && typeof step.priority === "number" ? step.priority : Number.NaN;
  });
  if (!required.every((priority, at) => priority > (required[at - 1] ?? -1))) {
    problems.push(`${where}: its top-level steps are ${RESET_STEPS.join(", ")}, each once, REQUIRED and in this order (the mailed link is the only proof, and nothing happens before it)`);
  }
  const settings = settingsOf(realm, steps.find((step) => step.authenticator === END_SESSIONS_STEP)?.config);
  for (const [key, value] of Object.entries(END_SESSIONS_SETTINGS)) {
    if (settings[key] !== value) {
      problems.push(`${where}: the step ${END_SESSIONS_STEP} needs ${key} "${value}" (whoever was signed in before the reset would otherwise stay, or the reset be refused; has: ${shown(settings[key])})`);
    }
  }
}

/**
 * The browser login: the session cookie, then the organization of a user the cookie has named, then the user name and
 * the password on one page with the one-time code after them. Nothing about an account shows before its password.
 */
function checkBrowserFlow(realm: Realm, problems: string[]): void {
  const bound = realm["browserFlow"];
  if (bound !== BROWSER_FLOW) {
    problems.push(`browserFlow must be "${BROWSER_FLOW}" (Keycloak's own flow asks for the user name alone and then shows that user's organizations; has: ${shown(bound)})`);
  }
  const where = `browser flow "${BROWSER_FLOW}"`;
  const top = flowNamed(realm, BROWSER_FLOW);
  if (top?.["topLevel"] !== true || top["providerId"] !== "basic-flow") {
    problems.push(`${where}: must be defined in the file as a top-level flow with providerId basic-flow`);
    return;
  }
  const steps = stepsOf(realm, BROWSER_FLOW, where, problems);
  for (const step of steps.filter((candidate) => !BROWSER_STEPS.includes(candidate.authenticator))) {
    problems.push(`${where}: the step ${step.authenticator} is not allowed (only ${BROWSER_STEPS.join(", ")}; auth-username-form, for one, asks for the user name alone)`);
  }
  const running = (authenticator: string) => steps.filter((step) => step.authenticator === authenticator && reachable(step));
  // Where a step comes in the top-level flow: its own priority there, or that of the outermost subflow around it.
  const place = (step: Step | undefined): number => {
    const priority = step === undefined ? undefined : step.via.length > 0 ? step.via[0]?.["priority"] : step.priority;
    return typeof priority === "number" ? priority : Number.NaN;
  };

  const [cookie, ...moreCookies] = running("auth-cookie");
  if (!cookie || moreCookies.length > 0 || cookie.via.length > 0 || cookie.requirement !== "ALTERNATIVE") {
    problems.push(`${where}: the session cookie (auth-cookie) must be a top-level step, once, ALTERNATIVE`);
  }
  const [password, ...morePasswords] = running("auth-username-password-form");
  if (!password || morePasswords.length > 0 || password.requirement !== "REQUIRED" || password.via.length !== 1 || password.via[0]?.["requirement"] !== "ALTERNATIVE") {
    problems.push(`${where}: the user name and the password are asked on one page, once (auth-username-password-form, REQUIRED, in a top-level ALTERNATIVE subflow)`);
  }

  // Without a user, Keycloak's organization step asks for the user name alone and answers with that user's organizations.
  const [organization, ...moreOrganizations] = running("organization");
  const condition = running("conditional-user-role").find((step) => step.flow === organization?.flow);
  const settings = settingsOf(realm, condition?.config);
  const forKnownUser =
    organization !== undefined &&
    moreOrganizations.length === 0 &&
    organization.via.length === 2 &&
    organization.via[0]?.["requirement"] === "ALTERNATIVE" &&
    organization.via[1]?.["requirement"] === "CONDITIONAL" &&
    condition?.requirement === "REQUIRED" &&
    settings["condUserRole"] === KNOWN_USER_ROLE &&
    String(settings["negate"]).toLowerCase() !== "true";
  if (!forKnownUser) {
    problems.push(`${where}: the organization step runs once and only for a user the session already knows: in a top-level ALTERNATIVE subflow, inside it a CONDITIONAL subflow with conditional-user-role "${KNOWN_USER_ROLE}", REQUIRED`);
  }
  // A signed-in session has to reach the organization before the password form, which would ask it to sign in again.
  // After the password, in the same login, the step does nothing and the login fails.
  if (!(place(cookie) < place(organization) && place(organization) < place(password)) || organization?.via[0] === password?.via[0]) {
    problems.push(`${where}: the order is the cookie, then the organization of a known user, then the user name and password in a subflow of their own`);
  }
  if (!asksCodeAfter(password, steps)) {
    problems.push(`${where}: after the password, a CONDITIONAL subflow with conditional-user-configured and auth-otp-form, both REQUIRED, asks for the one-time code of a user who has one`);
  }

  for (const user of list(realm["users"]).filter(isRecord).filter((candidate) => candidate["serviceAccountClientId"] === undefined)) {
    if (!strings(user["realmRoles"]).includes(KNOWN_USER_ROLE)) {
      problems.push(`user ${shown(user["username"])}: must hold the realm role "${KNOWN_USER_ROLE}" (an import gives no default role, and without it a signed-in session is asked for the password again)`);
    }
  }
}

/**
 * The first login through a provider: the realm's own flow, also as the default of a provider added later, with only
 * the steps listed above. An account that exists is linked after its own password and no other way.
 */
function checkFirstBrokerLoginFlow(realm: Realm, problems: string[]): void {
  const bound = realm["firstBrokerLoginFlow"];
  if (bound !== CHANCE_FIRST_BROKER_LOGIN_FLOW) {
    problems.push(`firstBrokerLoginFlow must be "${CHANCE_FIRST_BROKER_LOGIN_FLOW}" (a provider that names no flow runs the realm's; has: ${shown(bound)})`);
  }
  const where = `first-login flow "${CHANCE_FIRST_BROKER_LOGIN_FLOW}"`;
  const top = flowNamed(realm, CHANCE_FIRST_BROKER_LOGIN_FLOW);
  if (top?.["topLevel"] !== true || top["providerId"] !== "basic-flow") {
    problems.push(`${where}: must be defined in the file as a top-level flow with providerId basic-flow`);
    return;
  }
  const steps = stepsOf(realm, CHANCE_FIRST_BROKER_LOGIN_FLOW, where, problems);
  // Switched off counts too: one click in the admin console switches it on.
  for (const step of steps) {
    const harm = FORBIDDEN_BROKER_STEPS[step.authenticator];
    if (harm) problems.push(`${where}: the step ${step.authenticator} is not allowed (${harm})`);
    else if (!FIRST_BROKER_LOGIN_STEPS.includes(step.authenticator)) {
      problems.push(`${where}: the step ${step.authenticator} is not allowed (only ${FIRST_BROKER_LOGIN_STEPS.join(", ")})`);
    }
  }
  const running = (authenticator: string) => steps.filter((step) => step.authenticator === authenticator && reachable(step));
  const [create, ...moreCreates] = running("idp-create-user-if-unique");
  if (!create || moreCreates.length > 0 || create.requirement !== "ALTERNATIVE" || !unconditional(create)) {
    problems.push(`${where}: idp-create-user-if-unique must run once, ALTERNATIVE (a new address gets an account, a taken one goes on to the link)`);
  }
  const [confirm, ...moreConfirms] = running("idp-confirm-link");
  const [password, ...morePasswords] = running("idp-username-password-form");
  const inOrder =
    confirm !== undefined &&
    password !== undefined &&
    moreConfirms.length + morePasswords.length === 0 &&
    confirm.requirement === "REQUIRED" &&
    password.requirement === "REQUIRED" &&
    confirm.flow === password.flow &&
    typeof confirm.priority === "number" &&
    typeof password.priority === "number" &&
    confirm.priority < password.priority &&
    unconditional(password);
  if (!inOrder) {
    problems.push(`${where}: an existing account is linked only after idp-confirm-link and then idp-username-password-form, each once and REQUIRED, in one subflow (the person confirms, then signs in with that account's password)`);
  }
  if (!asksCodeAfter(password, steps)) {
    problems.push(`${where}: after the password, a CONDITIONAL subflow with conditional-user-configured and auth-otp-form, both REQUIRED, asks for the account's one-time code (a provider login would otherwise get past the account's second factor)`);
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
 * verification mail; a login with any other address is refused. The first login of a Google user runs the realm's own
 * first-login flow; the file leaves Keycloak's flow of that purpose alone, and no flow of the file links silently. The
 * provider's one mapper names its users by Google's id.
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
  const first = google["firstBrokerLoginFlowAlias"];
  if (first !== CHANCE_FIRST_BROKER_LOGIN_FLOW) {
    problems.push(`${where}: firstBrokerLoginFlowAlias must be "${CHANCE_FIRST_BROKER_LOGIN_FLOW}" (it links an account that exists only after that account's password; has: ${shown(first)})`);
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
  for (const [key, value] of Object.entries(VERIFIED_ADDRESS_ONLY)) {
    if (config[key] !== value) {
      problems.push(`${where}: config.${key} must be "${value}" (an address Google has not verified would get an account, which its owner's click on the mailed link verifies for somebody else; has: ${shown(config[key])})`);
    }
  }
  for (const key of Object.keys(config).filter((name) => !GOOGLE_CONFIG_KEYS.includes(name))) {
    problems.push(`${where}: config.${key} is not allowed (only ${GOOGLE_CONFIG_KEYS.join(", ")})`);
  }

  // A provider mapper can give every Google user a role, a group or an attribute; the only one sets the user name.
  const mappers = list(realm["identityProviderMappers"]);
  const namesByGoogleId = (mapper: unknown): boolean => {
    if (!isRecord(mapper) || mapper["identityProviderAlias"] !== GOOGLE_PROVIDER || mapper["identityProviderMapper"] !== USERNAME_MAPPER) return false;
    const settings = isRecord(mapper["config"]) ? mapper["config"] : {};
    // LOCAL names the account; BROKER_ID and BROKER_USERNAME only change what the link to Google records.
    const local = settings["target"] === undefined || settings["target"] === "LOCAL";
    return settings["template"] === GOOGLE_USERNAME_TEMPLATE && local && Object.keys(settings).every((key) => USERNAME_MAPPER_KEYS.includes(key));
  };
  for (const other of mappers.filter((mapper) => !namesByGoogleId(mapper))) {
    const name = isRecord(other) ? `"${shown(other["name"])}" (${shown(other["identityProviderMapper"])})` : "that is not an object";
    problems.push(`identity provider mapper ${name}: not allowed (the only one is ${USERNAME_MAPPER} on "${GOOGLE_PROVIDER}" with the template ${GOOGLE_USERNAME_TEMPLATE} and the target LOCAL)`);
  }
  if (mappers.filter(namesByGoogleId).length !== 1) {
    problems.push(`${where}: exactly one user name mapper is required (${USERNAME_MAPPER}, template ${GOOGLE_USERNAME_TEMPLATE}), so that nobody's user name catches another person's first Google login`);
  }

  for (const flow of flowsIn(realm)) {
    const alias = shown(flow["alias"]);
    if (alias === FIRST_BROKER_LOGIN_FLOW) {
      problems.push(`authentication flow "${alias}": must not be defined in the file (it would stand in for Keycloak's flow of that name; the realm's own is "${CHANCE_FIRST_BROKER_LOGIN_FLOW}")`);
    }
    if (stepsIn(flow).some((step) => step["authenticator"] === AUTO_LINK_STEP)) {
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
  if (realm["loginTheme"] !== LOGIN_THEME) {
    problems.push(`loginTheme must be "${LOGIN_THEME}" (its organization picker shows readable names and marks a suspended organization; has: ${shown(realm["loginTheme"])})`);
  }
  if (realm["sslRequired"] !== "external" && realm["sslRequired"] !== "all") problems.push("sslRequired must be external or all");
  if (realm["bruteForceProtected"] !== true) problems.push("brute-force protection must be on");
  const policy = realm["passwordPolicy"];
  if (typeof policy !== "string" || !/length\((1[2-9]|[2-9]\d)\)/.test(policy)) {
    problems.push("the password policy must require at least 12 characters");
  }
  for (const rule of ["notUsername", "notEmail"]) {
    if (typeof policy === "string" && !policy.includes(rule)) problems.push(`the password policy must have ${rule} (everybody can guess these)`);
  }
  for (const [key, value] of Object.entries(LOGIN_SETTINGS)) {
    if (realm[key] !== value) problems.push(`${key} must be ${String(value)} (has: ${shown(realm[key])})`);
  }
  if (realm["editUsernameAllowed"] === true) problems.push("editUsernameAllowed must be off (a user could take the name that somebody's Google login would get)");
  const lifespan = realm["accessTokenLifespan"];
  if (typeof lifespan !== "number" || lifespan > 900) problems.push("access tokens must live at most 15 minutes");
  if (realm["revokeRefreshToken"] !== true) problems.push("refresh tokens must be revoked once used");
  // Without the one repeat a lost answer ends the session in every tab of the browser; more would let a stolen token live on.
  if (realm["refreshTokenMaxReuse"] !== 1) {
    problems.push(`refreshTokenMaxReuse must be 1 (one repeat, for a renewal whose answer was lost; has: ${shown(realm["refreshTokenMaxReuse"])})`);
  }

  const roles = isRecord(realm["roles"]) ? list(realm["roles"]["realm"]).filter(isRecord).map((role) => role["name"]) : [];
  for (const role of REALM_ROLES) if (!roles.includes(role)) problems.push(`realm role "${role}" is missing`);
  const scopeNames = list(realm["clientScopes"]).filter(isRecord).map((scope) => scope["name"]);
  for (const [kind, names] of [["realm role", roles], ["client scope", scopeNames]] as const) {
    if (!names.includes(OFFLINE_ROLE)) problems.push(`${kind} "${OFFLINE_ROLE}" is missing (an import would give the role to everybody)`);
  }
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
  checkRolesInTokens(realm, problems);
  checkEmailVerification(realm, problems);
  checkRegistrationSetsPasswordAfterVerification(realm, problems);
  checkRequiredActions(realm, problems);
  checkLifespans(realm, problems);
  checkVerificationMail(realm, problems);
  checkNoEmailChangeByMail(realm, problems);
  checkRealmAttributes(realm, problems);
  checkLocales(realm, problems);
  checkUserProfile(realm, problems);
  checkDescriptions(realm, problems);
  checkPasswordReset(realm, problems);
  checkBrowserFlow(realm, problems);
  checkFirstBrokerLoginFlow(realm, problems);
  checkGoogleLogin(realm, problems);

  const used = placeholdersIn(realm);
  for (const name of used) if (!REALM_PLACEHOLDERS.includes(name)) problems.push(`placeholder ${name} is not in REALM_PLACEHOLDERS`);
  for (const name of REALM_PLACEHOLDERS) if (!used.includes(name)) problems.push(`REALM_PLACEHOLDERS lists ${name}, which the realm does not use`);
  return problems;
}
