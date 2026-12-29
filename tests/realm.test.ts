import { spawnSync } from "node:child_process";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  ALWAYS_SET_PASSWORD,
  BROWSER_FLOW,
  CHANCE_FIRST_BROKER_LOGIN_FLOW,
  CHANCE_RESET_CREDENTIALS_FLOW,
  EMAIL_CHANGE_WARNING,
  FIRST_BROKER_LOGIN_FLOW,
  GOOGLE_SCOPES,
  GOOGLE_SETTINGS,
  GOOGLE_USERNAME_TEMPLATE,
  KNOWN_USER_ROLE,
  LOGIN_THEME,
  MAX_DESCRIPTION,
  MAX_LIFESPANS,
  PLATFORM_ADMIN,
  REALM_CLIENTS,
  REALM_PLACEHOLDERS,
  REGISTRATION_FLOW,
  REQUIRED_ACTIONS,
  RESET_CREDENTIALS_FLOW,
  SMTP_SETTINGS,
  SMTP_TIME_LIMITS,
  TENANTS_ADMIN_ROLES,
  TOKEN_CLIENTS,
  UPDATE_EMAIL_LIFESPAN,
  VERIFICATION_MAIL_WARNING,
  checkRealm,
  placeholdersIn,
} from "../src/realm-check.js";
import type { Realm } from "../src/realm-check.js";

const read = (file: string): string => readFileSync(new URL(`../${file}`, import.meta.url), "utf8");
const realm = (): Realm => JSON.parse(read("realm/chance-realm.json")) as Realm;

type Json = Record<string, any>;
const clientOf = (r: Json, id: string): Json => r["clients"].find((c: Json) => c["clientId"] === id);
// Token mappers a change might add to a client.
const audienceMapper = (audience: string): Json => ({
  name: `audience ${audience}`,
  protocol: "openid-connect",
  protocolMapper: "oidc-audience-mapper",
  consentRequired: false,
  config: { "included.custom.audience": audience, "access.token.claim": "true", "introspection.token.claim": "true", "id.token.claim": "false" },
});
const hardcodedRole = (role: string): Json => ({
  name: `hardcoded ${role}`,
  protocol: "openid-connect",
  protocolMapper: "oidc-hardcoded-role-mapper",
  consentRequired: false,
  config: { role },
});
const hardcodedOrganization = (): Json => ({
  name: "hardcoded organization",
  protocol: "openid-connect",
  protocolMapper: "oidc-hardcoded-claim-mapper",
  consentRequired: false,
  config: { "claim.name": "organization", "claim.value": "tenant-1", "jsonType.label": "String", "access.token.claim": "true" },
});
const mutated = (change: (r: Json) => void): string[] => {
  const copy: Json = realm();
  change(copy);
  return checkRealm(copy);
};
/** A top-level flow as a change might add it to the file. */
const addFlow = (r: Json, alias: string, ...steps: Json[]): void => {
  r["authenticationFlows"] = [...(r["authenticationFlows"] ?? []), { alias, providerId: "basic-flow", topLevel: true, builtIn: false, authenticationExecutions: steps }];
};
const flowOf = (r: Json, alias: string): Json => r["authenticationFlows"].find((flow: Json) => flow["alias"] === alias);
const stepsOf = (r: Json, alias: string): Json[] => flowOf(r, alias)["authenticationExecutions"];
/** A step of a flow by its authenticator. */
const stepOf = (r: Json, alias: string, authenticator: string): Json => stepsOf(r, alias).find((step) => step["authenticator"] === authenticator) as Json;
const withoutFlow = (r: Json, alias: string): void => {
  r["authenticationFlows"] = r["authenticationFlows"].filter((flow: Json) => flow["alias"] !== alias);
};
const profileComponent = (r: Json): Json => r["components"]["org.keycloak.userprofile.UserProfileProvider"][0];
/** Keycloak keeps the user profile as one JSON string in the component's config. */
const profile = (r: Json): Json => JSON.parse(profileComponent(r)["config"]["kc.user.profile.config"][0]);
const profileAttribute = (r: Json, name: string): Json => profile(r)["attributes"].find((attribute: Json) => attribute["name"] === name);
type Weakening = [name: string, change: (r: Json) => void, expected: RegExp];
/** The realm with one change must give a problem that matches. */
const expectProblem = (change: (r: Json) => void, expected: RegExp): void => {
  const problems = mutated(change);
  expect(problems.some((problem) => expected.test(problem)), problems.join("\n")).toBe(true);
};

describe("the realm file", () => {
  it("passes every check", () => {
    expect(checkRealm(realm())).toEqual([]);
  });

  it("names only the documented placeholders", () => {
    expect(placeholdersIn(realm())).toEqual([...REALM_PLACEHOLDERS].sort());
  });
});

describe("the checks catch a weakened realm", () => {
  const organizationScope = (r: Json): Json => r["clientScopes"][0];
  const tenantsAccount = (r: Json): Json => r["users"].find((u: Json) => u["serviceAccountClientId"] === "tenants");
  const cases: Weakening[] = [
    ["organizations off", (r) => (r["organizationsEnabled"] = false), /organizations must be on/],
    ["Keycloak's own login pages, by naming no theme", (r) => delete r["loginTheme"], /^loginTheme must be "chance" \(its organization picker shows readable names .*; has: none\)$/],
    ["another login theme", (r) => (r["loginTheme"] = "keycloak.v2"), /^loginTheme must be "chance" \(.*; has: keycloak\.v2\)$/],
    ["TLS not required", (r) => (r["sslRequired"] = "none"), /sslRequired/],
    ["no brute-force protection", (r) => (r["bruteForceProtected"] = false), /brute-force/],
    ["short passwords", (r) => (r["passwordPolicy"] = "length(8)"), /12 characters/],
    ["long-lived tokens", (r) => (r["accessTokenLifespan"] = 3600), /15 minutes/],
    ["refresh tokens that work for ever", (r) => (r["revokeRefreshToken"] = false), /refresh tokens must be revoked once used/],
    ["no repeat of a renewal whose answer was lost", (r) => (r["refreshTokenMaxReuse"] = 0), /refreshTokenMaxReuse must be 1 .*has: 0/],
    ["refresh tokens used many times", (r) => (r["refreshTokenMaxReuse"] = 5), /refreshTokenMaxReuse must be 1 .*has: 5/],
    ["a missing role", (r) => (r["roles"]["realm"] = r["roles"]["realm"].filter((x: Json) => x["name"] !== "platform-admin")), /"platform-admin" is missing/],
    ["a retired role as a default role", (r) => (r["defaultRole"] = { name: "default-roles-chance", composites: { realm: ["offline_access", "trader"] } }), /realm role "trader" is a default role/],
    ["platform-admin for everybody", (r) => (r["defaultRole"] = { name: "default-roles-chance", composites: { realm: ["platform-admin"] } }), /realm role "platform-admin" is a default role/],
    ["platform-admin for everybody, the old way", (r) => (r["defaultRoles"] = ["platform-admin"]), /realm role "platform-admin" is a default role/],
    ["platform-admin inside another role", (r) => Object.assign(r["roles"]["realm"][2], { composite: true, composites: { realm: ["platform-admin"] } }), /realm role trader: a composite that contains "platform-admin"/],
    ["a default group with a role", (r) => Object.assign(r, { groups: [{ name: "all", path: "/all", realmRoles: ["platform-admin"] }], defaultGroups: ["/all"] }), /defaultGroups: the realm has no groups of its own/],
    ["an admin role of Keycloak for the platform admin", (r) => (r["users"][1]["clientRoles"] = { "realm-management": ["realm-admin"] }), /platform admin: holds platform-admin and default-roles-chance and no other role/],
    ["one more realm role for the platform admin", (r) => r["users"][1]["realmRoles"].push("offline_access"), /platform admin: holds platform-admin and default-roles-chance and no other role/],
    ["a lock only after 100000 wrong passwords", (r) => (r["failureFactor"] = 100_000), /failureFactor must be 10 \(has: /],
    ["a lock of a second", (r) => (r["maxFailureWaitSeconds"] = 1), /maxFailureWaitSeconds must be 900/],
    ["a lock for good", (r) => (r["permanentLockout"] = true), /permanentLockout must be false/],
    ["sessions of a year", (r) => (r["ssoSessionMaxLifespan"] = 31_536_000), /ssoSessionMaxLifespan must be a number of seconds from 1 to 36000/],
    ["unused sessions of a year", (r) => (r["ssoSessionIdleTimeout"] = 31_536_000), /ssoSessionIdleTimeout must be a number of seconds from 1 to 1800/],
    ["sessions that outlive the browser", (r) => (r["rememberMe"] = true), /rememberMe must be false/],
    ["two accounts with one address", (r) => (r["duplicateEmailsAllowed"] = true), /duplicateEmailsAllowed must be false/],
    ["user names that can be changed", (r) => (r["editUsernameAllowed"] = true), /editUsernameAllowed must be off/],
    ["a password that is the address", (r) => (r["passwordPolicy"] = "length(12) and notUsername"), /the password policy must have notEmail/],
    ["an access token of a day for the web app", (r) => (clientOf(r, "web")["attributes"]["access.token.lifespan"] = "86400"), /web: the attribute access\.token\.lifespan is not allowed/],
    ["the device flow for the web app", (r) => (clientOf(r, "web")["attributes"]["oauth2.device.authorization.grant.enabled"] = "true"), /web: the attribute oauth2\.device\.authorization\.grant\.enabled is not allowed/],
    ["users who delete their account", (r) => (r["requiredActions"].find((action: Json) => action["alias"] === "delete_account")["enabled"] = true), /delete_account must be in the list and off/],
    ["offline tokens for everybody", (r) => (r["defaultRole"] = { name: "default-roles-chance", composites: { realm: ["offline_access"] } }), /realm role "offline_access" is a default role/],
    ["offline tokens left to Keycloak's default by the scope", (r) => (r["clientScopes"] = r["clientScopes"].filter((scope: Json) => scope["name"] !== "offline_access")), /client scope "offline_access" is missing/],
    ["offline tokens left to Keycloak's default", (r) => (r["roles"]["realm"] = r["roles"]["realm"].filter((role: Json) => role["name"] !== "offline_access")), /realm role "offline_access" is missing/],
    ["a retired role in the old default roles", (r) => (r["defaultRoles"] = ["tenant-admin"]), /realm role "tenant-admin" is a default role/],
    [
      "a composite role that contains a retired role",
      (r) => (r["roles"]["realm"][0]["composites"] = { realm: ["tenant-admin"] }),
      /realm role platform-admin: a composite that contains the retired role "tenant-admin"/,
    ],
    ["a retired role assigned to the platform admin", (r) => r["users"][1]["realmRoles"].push("tenant-admin"), /holds the retired realm role tenant-admin/],
    ["no built-in client scopes", (r) => delete r["attributes"]["CreateDefaultClientScopes"], /CreateDefaultClientScopes must be "true"/],
    ["no organization scope", (r) => (r["clientScopes"] = []), /client scope "chance-organization" is missing/],
    ["another client scope in the file", (r) => r["clientScopes"].push({ name: "organization", protocol: "openid-connect" }), /client scope organization: not allowed/],
    ["no group mapper", (r) => (organizationScope(r)["protocolMappers"] = organizationScope(r)["protocolMappers"].slice(0, 1)), /exactly one organization group membership mapper/],
    ["no membership mapper", (r) => (organizationScope(r)["protocolMappers"] = organizationScope(r)["protocolMappers"].slice(1)), /exactly one organization membership mapper/],
    [
      "a hardcoded claim in the organization scope",
      (r) => organizationScope(r)["protocolMappers"].push(hardcodedOrganization()),
      /client scope chance-organization: the protocol mapper "hardcoded organization"/,
    ],
    ["group role mappings on", (r) => (organizationScope(r)["protocolMappers"][1]["config"]["addGroupRoleMappings"] = "true"), /group role mappings must be off/],
    [
      "groups left out of the access token",
      (r) => (organizationScope(r)["protocolMappers"][1]["config"]["access.token.claim"] = "false"),
      /organization group membership mapper must write into the access token and the ID token/,
    ],
    [
      "groups left out of the ID token",
      (r) => delete organizationScope(r)["protocolMappers"][1]["config"]["id.token.claim"],
      /organization group membership mapper must write into the access token and the ID token/,
    ],
    [
      "the organization claim under another name",
      (r) => (organizationScope(r)["protocolMappers"][0]["config"]["claim.name"] = "orgs"),
      /membership mapper must write the claim "organization"/,
    ],
    [
      "the organization id in the claim",
      (r) => (organizationScope(r)["protocolMappers"][0]["config"]["addOrganizationId"] = "true"),
      /adds neither the organization id nor its attributes/,
    ],
    ["implicit flow on the web client", (r) => (clientOf(r, "web")["implicitFlowEnabled"] = true), /implicit flow/],
    ["password grant on the web client", (r) => (clientOf(r, "web")["directAccessGrantsEnabled"] = true), /password grants/],
    ["no PKCE", (r) => delete clientOf(r, "web")["attributes"]["pkce.code.challenge.method"], /PKCE/],
    ["a wildcard redirect", (r) => clientOf(r, "web")["redirectUris"].push("*"), /redirect URI/],
    ["a foreign web origin", (r) => clientOf(r, "web")["webOrigins"].push("https://evil.example"), /web origin/],
    ["no organization claim", (r) => (clientOf(r, "web")["defaultClientScopes"] = ["roles", "basic"]), /"chance-organization" is missing/],
    [
      "the organization scope only as an optional one",
      (r) => {
        clientOf(r, "web")["defaultClientScopes"] = ["roles", "basic"];
        clientOf(r, "web")["optionalClientScopes"] = ["chance-organization"];
      },
      /"chance-organization" must be one of its default client scopes/,
    ],
    ["the built-in organization scope on the web client", (r) => clientOf(r, "web")["defaultClientScopes"].push("organization"), /web: the built-in scope "organization" is not allowed/],
    ["the built-in organization scope as an optional one", (r) => clientOf(r, "web")["optionalClientScopes"].push("organization"), /web: the built-in scope "organization" is not allowed/],
    ["no audience", (r) => (clientOf(r, "web")["protocolMappers"] = []), /audience mapper/],
    ["offline tokens for the web client", (r) => clientOf(r, "web")["optionalClientScopes"].push("offline_access"), /"offline_access" is not allowed/],
    ["offline tokens by default for the web client", (r) => clientOf(r, "web")["defaultClientScopes"].push("offline_access"), /"offline_access" is not allowed/],
    ["the admin API scope on the web client", (r) => clientOf(r, "web")["optionalClientScopes"].push("kc-admin-api"), /web: the scope "kc-admin-api" is not allowed/],
    [
      "a client nobody listed",
      (r) => r["clients"].push({ clientId: "extra", publicClient: false, secret: "${TENANTS_CLIENT_SECRET}" }),
      /client extra: not an allowed client \(allowed: web, tenants, payments, /,
    ],
    ["no admin API scope for the service account", (r) => (clientOf(r, "tenants")["defaultClientScopes"] = ["basic", "roles"]), /kc-admin-api" is missing/],
    ["profile data in the service token", (r) => clientOf(r, "tenants")["defaultClientScopes"].push("profile"), /only basic, roles and kc-admin-api/],
    ["a literal client secret", (r) => (clientOf(r, "tenants")["secret"] = "hunter2hunter2"), /placeholder/],
    ["the payments secret on tenants", (r) => (clientOf(r, "tenants")["secret"] = "${PAYMENTS_CLIENT_SECRET}"), /tenants: the client secret must be the placeholder/],
    ["a signed-JWT login for tenants", (r) => (clientOf(r, "tenants")["clientAuthenticatorType"] = "client-jwt"), /tenants: the client must log in with its secret/],
    ["a public tenants client", (r) => (clientOf(r, "tenants")["publicClient"] = true), /confidential/],
    ["a browser login for the service account", (r) => (clientOf(r, "tenants")["standardFlowEnabled"] = true), /standardFlowEnabled must be off/],
    ["too many admin roles", (r) => tenantsAccount(r)["clientRoles"]["realm-management"].push("realm-admin"), /must hold exactly/],
    ["a realm role on the service account", (r) => (tenantsAccount(r)["realmRoles"] = ["platform-admin"]), /no other roles/],
    [
      "an audience mapper on tenants",
      (r) => (clientOf(r, "tenants")["protocolMappers"] = [audienceMapper("chance")]),
      /tenants: no protocol mappers are allowed \(has: "audience chance" \(oidc-audience-mapper\)\)/,
    ],
    [
      "an audience mapper on a client with admin roles",
      (r) => (clientOf(r, "tenants")["protocolMappers"] = [audienceMapper("chance")]),
      /tenants: a client whose service account holds admin roles must not carry an audience mapper/,
    ],
    [
      "a hardcoded role on tenants",
      (r) => (clientOf(r, "tenants")["protocolMappers"] = [hardcodedRole("platform-admin")]),
      /tenants: no protocol mappers are allowed \(has: "hardcoded platform-admin" \(oidc-hardcoded-role-mapper\)\)/,
    ],
    [
      "a hardcoded platform-admin role on the web client",
      (r) => clientOf(r, "web")["protocolMappers"].push(hardcodedRole("platform-admin")),
      /web: the protocol mapper "hardcoded platform-admin" \(oidc-hardcoded-role-mapper\) is not allowed/,
    ],
    [
      "a hardcoded organization claim on the web client",
      (r) => clientOf(r, "web")["protocolMappers"].push(hardcodedOrganization()),
      /web: the protocol mapper "hardcoded organization" \(oidc-hardcoded-claim-mapper\) is not allowed/,
    ],
    [
      "a second audience mapper on the web client",
      (r) => clientOf(r, "web")["protocolMappers"].push(audienceMapper("realm-management")),
      /web: exactly one audience mapper is allowed \(has: 2\)/,
    ],
    [
      "an audience mapper that leaves the access token out on the web client",
      (r) => (clientOf(r, "web")["protocolMappers"][0]["config"]["access.token.claim"] = "false"),
      /web: an audience mapper must put "chance" into the access token/,
    ],
    ["the tenants secret on payments", (r) => (clientOf(r, "payments")["secret"] = "${TENANTS_CLIENT_SECRET}"), /payments: the client secret must be the placeholder/],
    [
      "an admin role on the payments account",
      (r) => r["users"].push({ username: "service-account-payments", serviceAccountClientId: "payments", clientRoles: { "realm-management": ["view-users"] } }),
      /payments: the service account holds no realm role and no admin role/,
    ],
    [
      "a realm role on the payments account",
      (r) => r["users"].push({ username: "service-account-payments", serviceAccountClientId: "payments", realmRoles: ["platform-admin"] }),
      /payments: the service account holds no realm role and no admin role/,
    ],
    [
      "a client audience next to chance on payments",
      (r) => (clientOf(r, "payments")["protocolMappers"][0]["config"]["included.client.audience"] = "realm-management"),
      /payments: the audience mapper names only the custom audience "chance"/,
    ],
    // tenants-markets belongs to the tenants service, whose own client holds the admin roles: neither its secret nor
    // its roles may end up here.
    ["the tenants secret on tenants-markets", (r) => (clientOf(r, "tenants-markets")["secret"] = "${TENANTS_CLIENT_SECRET}"), /tenants-markets: the client secret must be the placeholder/],
    [
      "an admin role on the tenants-markets account",
      (r) =>
        r["users"].push({ username: "service-account-tenants-markets", serviceAccountClientId: "tenants-markets", clientRoles: { "realm-management": ["view-users"] } }),
      /tenants-markets: the service account holds no realm role and no admin role/,
    ],
    [
      "the admin roles of tenants on tenants-markets",
      (r) =>
        r["users"].push({
          username: "service-account-tenants-markets",
          serviceAccountClientId: "tenants-markets",
          clientRoles: { "realm-management": ["manage-organizations", "manage-users"] },
        }),
      /tenants-markets: a client whose service account holds admin roles must not carry an audience mapper/,
    ],
    ["a literal password", (r) => (r["users"][1]["credentials"][0]["value"] = "Secret-password-1"), /credential value/],
    ["a permanent imported password", (r) => (r["users"][1]["credentials"][0]["temporary"] = false), /temporary/],
    ["no forced password change", (r) => delete r["users"][1]["requiredActions"], /UPDATE_PASSWORD/],
    ["a second platform admin", (r) => r["users"].push({ username: "x", realmRoles: ["platform-admin"] }), /exactly one platform admin/],
    ["an undocumented placeholder", (r) => (r["displayName"] = "${SOMETHING_NEW}"), /SOMETHING_NEW is not in REALM_PLACEHOLDERS/],
    ["a missing web client", (r) => (r["clients"] = r["clients"].filter((c: Json) => c["clientId"] !== "web")), /client "web" is missing/],
    ["a missing tenants client", (r) => (r["clients"] = r["clients"].filter((c: Json) => c["clientId"] !== "tenants")), /client "tenants" is missing/],
  ];

  it.each(cases)("%s", (_name, change, expected) => expectProblem(change, expected));
});

describe("the service accounts that only get tokens", () => {
  const accounts = Object.entries(TOKEN_CLIENTS);
  // Each must hold for every such account, not just the first one written.
  const mutations: [string, (c: Json) => void, RegExp][] = [
    ["a public client", (c) => (c["publicClient"] = true), /must be a confidential client/],
    ["a signed-JWT login", (c) => (c["clientAuthenticatorType"] = "client-jwt"), /must log in with its secret/],
    ["no service account", (c) => (c["serviceAccountsEnabled"] = false), /the service account must be on/],
    ["a browser login", (c) => (c["standardFlowEnabled"] = true), /standardFlowEnabled must be off/],
    ["the implicit flow", (c) => (c["implicitFlowEnabled"] = true), /implicitFlowEnabled must be off/],
    ["password grants", (c) => (c["directAccessGrantsEnabled"] = true), /directAccessGrantsEnabled must be off/],
    ["a literal secret", (c) => (c["secret"] = "hunter2hunter2"), /the client secret must be the placeholder/],
    ["the admin API scope", (c) => c["defaultClientScopes"].push("kc-admin-api"), /"kc-admin-api" is not allowed/],
    ["the admin API scope as an optional one", (c) => (c["optionalClientScopes"] = ["kc-admin-api"]), /"kc-admin-api" is not allowed/],
    ["profile data", (c) => c["defaultClientScopes"].push("profile"), /default client scopes are exactly basic and roles/],
    ["no roles scope", (c) => (c["defaultClientScopes"] = ["basic"]), /default client scopes are exactly basic and roles/],
    ["an optional scope", (c) => (c["optionalClientScopes"] = ["email"]), /no optional client scopes/],
    ["no audience", (c) => (c["protocolMappers"] = []), /an audience mapper must put "chance"/],
    ["another audience", (c) => (c["protocolMappers"][0]["config"]["included.custom.audience"] = "other"), /an audience mapper must put "chance"/],
    ["an audience left out of the access token", (c) => (c["protocolMappers"][0]["config"]["access.token.claim"] = "false"), /an audience mapper must put "chance"/],
    ["a second audience mapper", (c) => c["protocolMappers"].push(audienceMapper("realm-management")), /exactly one audience mapper is allowed \(has: 2\)/],
    ["a hardcoded platform-admin role", (c) => c["protocolMappers"].push(hardcodedRole("platform-admin")), /the protocol mapper "hardcoded platform-admin"/],
    ["a hardcoded organization claim", (c) => c["protocolMappers"].push(hardcodedOrganization()), /the protocol mapper "hardcoded organization"/],
  ];

  it("exist, each with a secret placeholder of its own", () => {
    for (const [id, setting] of accounts) expect(clientOf(realm(), id)?.["secret"], id).toBe(`\${${setting}}`);
    expect(new Set(accounts.map(([, setting]) => setting)).size).toBe(accounts.length);
  });

  it.each(accounts.flatMap(([id]) => mutations.map(([name, change, expected]) => [id, name, change, expected] as const)))(
    "%s: %s",
    (id, _name, change, expected) => {
      const problems = mutated((r) => change(clientOf(r, id)));
      expect(problems.some((problem) => problem.startsWith(`${id}: `) && expected.test(problem)), problems.join("\n")).toBe(true);
    },
  );

  it("takes another client's secret as a mistake", () => {
    // Easy to paste: two neighbouring clients of one team.
    const problems = mutated((r) => (clientOf(r, "markets")["secret"] = "${MARKET_MAKER_CLIENT_SECRET}"));
    expect(problems.some((problem) => /^markets: the client secret must be the placeholder/.test(problem)), problems.join("\n")).toBe(true);
  });

  it.each(accounts.map(([id]) => id))("%s is missing", (id) => {
    expect(mutated((r) => (r["clients"] = r["clients"].filter((c: Json) => c["clientId"] !== id)))).toContain(`client "${id}" is missing`);
  });
});

describe("the roles in the tokens", () => {
  const adminRoles = (r: Json): Json => r["clientScopeMappings"]["realm-management"][0];

  it("are mapped one by one: platform-admin for the web app, the admin roles for tenants, none for the others", () => {
    const r: Json = realm();
    expect(r["clients"].map((c: Json) => [c["clientId"], c["fullScopeAllowed"]])).toEqual(REALM_CLIENTS.map((name) => [name, false]));
    expect(r["scopeMappings"]).toEqual([{ client: "web", roles: ["platform-admin"] }]);
    expect(r["clientScopeMappings"]).toEqual({ "realm-management": [{ client: "tenants", roles: TENANTS_ADMIN_ROLES }] });
  });

  it.each([...REALM_CLIENTS])("the check refuses full scope on %s, set or left to Keycloak's default", (name) => {
    const problem = new RegExp(`^${name}: fullScopeAllowed must be false \\(its tokens would carry every role of the user, .*; has: (true|none)\\)$`);
    expectProblem((r) => (clientOf(r, name)["fullScopeAllowed"] = true), problem);
    expectProblem((r) => delete clientOf(r, name)["fullScopeAllowed"], problem);
  });

  const weakened: Weakening[] = [
    ["the roles of the account API for the web app", (r) => (r["clientScopeMappings"]["account"] = [{ client: "web", roles: ["manage-account"] }]), /^web: its tokens must not carry the role account\/manage-account/],
    ["an admin role for the web app", (r) => r["clientScopeMappings"]["realm-management"].push({ client: "web", roles: ["view-users"] }), /^web: its tokens must not carry the role realm-management\/view-users/],
    ["offline tokens for the web app", (r) => r["scopeMappings"][0]["roles"].push("offline_access"), /^web: its tokens must not carry the role offline_access/],
    ["one more admin role for tenants", (r) => adminRoles(r)["roles"].push("realm-admin"), /^tenants: its tokens must not carry the role realm-management\/realm-admin/],
    ["platform-admin for a service", (r) => r["scopeMappings"].push({ client: "payments", roles: ["platform-admin"] }), /^payments: its tokens must not carry the role platform-admin/],
    ["a role for every client with the organization scope", (r) => r["scopeMappings"].push({ clientScope: "chance-organization", roles: ["platform-admin"] }), /^chance-organization: its tokens must not carry the role platform-admin/],
    ["a platform admin whose token does not say so", (r) => delete r["scopeMappings"], /^web: a scope mapping for the role platform-admin is missing/],
    ["an admin role of tenants that its token lacks", (r) => adminRoles(r)["roles"].pop(), /^tenants: a scope mapping for the role realm-management\/manage-users is missing/],
    ["no admin roles in the token of tenants", (r) => delete r["clientScopeMappings"], /^tenants: a scope mapping for the role realm-management\/manage-organizations is missing/],
  ];

  it.each(weakened)("the check refuses %s", (_name, change, expected) => expectProblem(change, expected));
});

describe("e-mail verification", () => {
  const smtp = (r: Json): Json => r["smtpServer"];

  it("is on, and the mail server takes every setting from the environment", () => {
    const r: Json = realm();
    expect(r["verifyEmail"]).toBe(true);
    for (const [key, setting] of Object.entries(SMTP_SETTINGS)) {
      expect(smtp(r)[key], key).toBe(`\${${setting}}`);
      expect(REALM_PLACEHOLDERS, setting).toContain(setting);
    }
    expect(Object.keys(smtp(r)).sort()).toEqual([...Object.keys(SMTP_SETTINGS), "fromDisplayName", ...Object.keys(SMTP_TIME_LIMITS)].sort());
    expect(smtp(r)["fromDisplayName"]).toBe("Chance");
  });

  const weakened: Weakening[] = [
    ["verification switched off", (r) => (r["verifyEmail"] = false), /^verifyEmail must be true/],
    ["verification left out", (r) => delete r["verifyEmail"], /^verifyEmail must be true/],
    ["verification as the string \"true\"", (r) => (r["verifyEmail"] = "true"), /^verifyEmail must be true/],
    ["no mail server", (r) => delete r["smtpServer"], /^smtpServer is missing/],
    ["a mail server that is a string", (r) => (r["smtpServer"] = "${SMTP_HOST}"), /^smtpServer is missing/],
    ["a host written into the file", (r) => (smtp(r)["host"] = "smtp.example.com"), /^smtpServer\.host must be the placeholder \$\{SMTP_HOST\} \(a literal/],
    ["a login written into the file", (r) => (smtp(r)["user"] = "mailer"), /^smtpServer\.user must be the placeholder \$\{SMTP_USER\} \(a literal/],
    ["a password written into the file", (r) => (smtp(r)["password"] = "hunter2hunter2"), /^smtpServer\.password must be the placeholder \$\{SMTP_PASSWORD\} \(a literal/],
    ["no password key", (r) => delete smtp(r)["password"], /^smtpServer\.password must be the placeholder \$\{SMTP_PASSWORD\}$/],
    ["the login's setting as the password", (r) => (smtp(r)["password"] = "${SMTP_USER}"), /^smtpServer\.password must be the placeholder \$\{SMTP_PASSWORD\}$/],
    ["a fixed sender", (r) => (smtp(r)["from"] = "no-reply@example.com"), /^smtpServer\.from must be the placeholder \$\{SMTP_FROM\}$/],
    ["a fixed port", (r) => (smtp(r)["port"] = "587"), /^smtpServer\.port must be the placeholder \$\{SMTP_PORT\}$/],
    ["TLS fixed off", (r) => (smtp(r)["ssl"] = "false"), /^smtpServer\.ssl must be the placeholder \$\{SMTP_SSL\}$/],
    ["STARTTLS fixed on", (r) => (smtp(r)["starttls"] = "true"), /^smtpServer\.starttls must be the placeholder \$\{SMTP_STARTTLS\}$/],
    ["the login fixed off", (r) => (smtp(r)["auth"] = "false"), /^smtpServer\.auth must be the placeholder \$\{SMTP_AUTH\}$/],
    ["a token login with its secret", (r) => Object.assign(smtp(r), { authType: "token", authTokenClientSecret: "s3cret" }), /^smtpServer\.authTokenClientSecret is not allowed/],
    ["mails written to the server log", (r) => (smtp(r)["debug"] = "true"), /^smtpServer\.debug is not allowed/],
    ["another key, even with a placeholder", (r) => (smtp(r)["replyTo"] = "${SMTP_FROM}"), /^smtpServer\.replyTo is not allowed \(only host, .*fromDisplayName.*\)$/],
    ["a relay that may take its time to answer", (r) => delete smtp(r)["timeout"], /^smtpServer\.timeout must be "3000"/],
    ["a longer wait for its connection", (r) => (smtp(r)["connectionTimeout"] = "10000"), /^smtpServer\.connectionTimeout must be "3000"/],
    ["a time limit that is a number", (r) => (smtp(r)["writeTimeout"] = 3000), /^smtpServer\.writeTimeout must be "3000"/],
  ];

  it.each(weakened)("the check refuses %s", (_name, change, expected) => expectProblem(change, expected));

  it("calls a literal host a leak, another setting's placeholder only wrong", () => {
    expect(mutated((r) => (smtp(r)["host"] = "${SMTP_FROM}"))).toContain("smtpServer.host must be the placeholder ${SMTP_HOST}");
  });
});

describe("sign-up sets the password only after the mail link", () => {
  const FORM = "chance registration form";
  const PASSWORD_STEP = "registration-password-action";
  const formStep = (r: Json): Json => stepsOf(r, REGISTRATION_FLOW)[0] as Json;
  const passwordStep = (r: Json): Json => stepOf(r, FORM, PASSWORD_STEP);
  /** The option as the admin console stores it: a config of its own, named by the step. */
  const passwordOnTheForm =
    (value: unknown) =>
    (r: Json): void => {
      r["authenticatorConfig"] = [...(r["authenticatorConfig"] ?? []), { alias: "sign-up password", config: { [ALWAYS_SET_PASSWORD]: value } }];
      passwordStep(r)["authenticatorConfig"] = "sign-up password";
    };

  it("runs the realm's own flow: the form alone, its password step required and without the option that asks on the form", () => {
    const r: Json = realm();
    expect(r["registrationAllowed"]).toBe(true);
    expect(r["verifyEmail"]).toBe(true);
    expect(r["registrationFlow"]).toBe(REGISTRATION_FLOW);
    expect(stepsOf(r, REGISTRATION_FLOW)).toEqual([{ authenticator: "registration-page-form", authenticatorFlow: true, flowAlias: FORM, requirement: "REQUIRED", priority: 10 }]);
    expect(flowOf(r, FORM)["providerId"]).toBe("form-flow");
    expect(stepsOf(r, FORM).map((step) => [step["authenticator"], step["requirement"]])).toEqual([
      ["registration-user-creation", "REQUIRED"],
      [PASSWORD_STEP, "REQUIRED"],
      ["registration-recaptcha-action", "DISABLED"],
      ["registration-terms-and-conditions", "DISABLED"],
    ]);
    expect(passwordStep(r)["authenticatorConfig"]).toBeUndefined();
    expect(JSON.stringify(r)).not.toContain(ALWAYS_SET_PASSWORD);
  });

  const weakened: Weakening[] = [
    ["Keycloak's built-in sign-up, by naming no flow", (r) => delete r["registrationFlow"], /^registrationFlow must be "chance registration" \(the file cannot state the steps of Keycloak's "registration"; has: none\)$/],
    ["Keycloak's built-in sign-up, by its name", (r) => (r["registrationFlow"] = "registration"), /^registrationFlow must be "chance registration" \(the file cannot state .*; has: registration\)$/],
    [
      "another flow of the file bound for sign-up",
      (r) => {
        addFlow(r, "quick sign-up");
        r["registrationFlow"] = "quick sign-up";
      },
      /^registrationFlow must be "chance registration" \(has: quick sign-up\)$/,
    ],
    ["a file without the sign-up flow", (r) => withoutFlow(r, REGISTRATION_FLOW), /^registration flow "chance registration": must be defined in the file$/],
    ["a file without any flow", (r) => delete r["authenticationFlows"], /^registration flow "chance registration": must be defined in the file$/],
    ["a sign-up flow without steps", (r) => (flowOf(r, REGISTRATION_FLOW)["authenticationExecutions"] = []), /^registration flow "chance registration": its only step must be the sign-up form/],
    ["the form as one way of several", (r) => (formStep(r)["requirement"] = "ALTERNATIVE"), /its only step must be the sign-up form \(registration-page-form, REQUIRED\)/],
    ["another authenticator in the form's place", (r) => (formStep(r)["authenticator"] = "registration-user-creation"), /its only step must be the sign-up form/],
    [
      "a step beside the form",
      (r) => stepsOf(r, REGISTRATION_FLOW).push({ authenticator: "registration-user-creation", authenticatorFlow: false, requirement: "ALTERNATIVE", priority: 20 }),
      /its only step must be the sign-up form .*a step beside it could create an account past the form$/,
    ],
    ["the form as a plain flow", (r) => (flowOf(r, FORM)["providerId"] = "basic-flow"), /the sign-up form chance registration form must be a flow of the file with providerId form-flow$/],
    ["a form the file does not define", (r) => (formStep(r)["flowAlias"] = "registration form"), /the sign-up form registration form must be a flow of the file/],
    ["a form step that names no flow", (r) => delete formStep(r)["flowAlias"], /the sign-up form none must be a flow of the file/],
    // T3 of the README's "Account takeover protections".
    ["the password on the form", passwordOnTheForm("true"), /^registration flow "chance registration": the step registration-password-action must not set always_set_password_on_register_form/],
    ["the password on the form, the option as a boolean", passwordOnTheForm(true), /must not set always_set_password_on_register_form/],
    ["the password on the form, the option in capitals", passwordOnTheForm("TRUE"), /must not set always_set_password_on_register_form/],
    ["the password step switched off", (r) => (passwordStep(r)["requirement"] = "DISABLED"), /the sign-up form must hold the step registration-password-action once, REQUIRED/],
    [
      "a form without the password step",
      (r) => (flowOf(r, FORM)["authenticationExecutions"] = stepsOf(r, FORM).filter((step) => step["authenticator"] !== PASSWORD_STEP)),
      /the sign-up form must hold the step registration-password-action once/,
    ],
    ["the password step twice", (r) => stepsOf(r, FORM).push({ ...passwordStep(r), priority: 80 }), /the sign-up form must hold the step registration-password-action once/],
  ];

  it.each(weakened)("the check refuses %s", (_name, change, expected) => expectProblem(change, expected));

  it("takes the option set to false, and a step that names a config nobody defined", () => {
    expect(mutated(passwordOnTheForm("false"))).toEqual([]);
    expect(mutated((r) => (passwordStep(r)["authenticatorConfig"] = "gone"))).toEqual([]);
  });

  it("refuses the option whether or not addresses are verified", () => {
    const problems = mutated((r) => {
      r["verifyEmail"] = false;
      passwordOnTheForm("true")(r);
    });
    expect(problems).toHaveLength(2);
    expect(problems[0]).toMatch(/^verifyEmail must be true/);
    expect(problems[1]).toMatch(/must not set always_set_password_on_register_form/);
  });

  it("asks for nothing while nobody can sign up", () => {
    const closed = mutated((r) => {
      r["registrationAllowed"] = false;
      delete r["registrationFlow"];
      withoutFlow(r, REGISTRATION_FLOW);
    });
    expect(closed).toEqual([]);
  });
});

describe("password reset", () => {
  const RESET = CHANCE_RESET_CREDENTIALS_FLOW;
  const LIMITS = "user-session-limits";
  const limits = (r: Json): Json => r["authenticatorConfig"].find((config: Json) => config["alias"] === stepOf(r, RESET, LIMITS)["authenticatorConfig"])["config"];

  it("is on and ends every session of the account between the mailed link and the new password", () => {
    const r: Json = realm();
    expect(r["registrationAllowed"]).toBe(true);
    expect(r["resetPasswordAllowed"]).toBe(true);
    expect(r["resetCredentialsFlow"]).toBe(RESET);
    expect(stepsOf(r, RESET).map((step) => [step["authenticator"] ?? step["flowAlias"], step["requirement"], step["priority"]])).toEqual([
      ["reset-credentials-choose-user", "REQUIRED", 10],
      ["reset-credential-email", "REQUIRED", 20],
      [LIMITS, "REQUIRED", 30],
      ["reset-password", "REQUIRED", 40],
      ["chance reset credentials second factor", "CONDITIONAL", 50],
    ]);
    expect(limits(r)).toEqual({ userRealmLimit: "1", userClientLimit: "0", behavior: "Terminate oldest session" });
    expect(JSON.stringify(r)).not.toContain(`"alias":"${RESET_CREDENTIALS_FLOW}"`);
  });

  const ORDER = /^reset flow "chance reset credentials": its top-level steps are reset-credentials-choose-user, reset-credential-email, user-session-limits, reset-password, each once, REQUIRED and in this order/;
  const weakened: Weakening[] = [
    ["the reset switched off", (r) => (r["resetPasswordAllowed"] = false), /^resetPasswordAllowed must be true while people sign up themselves/],
    ["the reset left out", (r) => delete r["resetPasswordAllowed"], /^resetPasswordAllowed must be true/],
    ["the reset as the string \"true\"", (r) => (r["resetPasswordAllowed"] = "true"), /^resetPasswordAllowed must be true/],
    ["Keycloak's own reset flow, by naming none", (r) => delete r["resetCredentialsFlow"], /^resetCredentialsFlow must be "chance reset credentials" \(Keycloak's own flow leaves the account's other sessions signed in; has: none\)$/],
    ["Keycloak's own reset flow by its name", (r) => (r["resetCredentialsFlow"] = RESET_CREDENTIALS_FLOW), /^resetCredentialsFlow must be "chance reset credentials" \(.*; has: reset credentials\)$/],
    ["a flow bound that is not even a name", (r) => (r["resetCredentialsFlow"] = { alias: "browser" }), /^resetCredentialsFlow must be .*; has: \{"alias":"browser"\}\)$/],
    ["a reset flow of the file's own under Keycloak's name", (r) => addFlow(r, RESET_CREDENTIALS_FLOW), /^authentication flow "reset credentials": must not be defined in the file/],
    ["a file without the reset flow", (r) => withoutFlow(r, RESET), /^reset flow "chance reset credentials": must be defined in the file as a top-level flow with providerId basic-flow$/],
    ["the other sessions left signed in", (r) => stepsOf(r, RESET).splice(2, 1), ORDER],
    ["the step that ends them switched off", (r) => (stepOf(r, RESET, LIMITS)["requirement"] = "DISABLED"), ORDER],
    ["sessions that end before anybody followed the link", (r) => (stepOf(r, RESET, LIMITS)["priority"] = 15), ORDER],
    ["a reset without the mailed link", (r) => stepsOf(r, RESET).splice(1, 1), ORDER],
    ["the mailed link as one way of several", (r) => (stepOf(r, RESET, "reset-credential-email")["requirement"] = "ALTERNATIVE"), ORDER],
    ["a new password before the link", (r) => (stepOf(r, RESET, "reset-password")["priority"] = 5), ORDER],
    ["two steps at one priority", (r) => (stepOf(r, RESET, LIMITS)["priority"] = 20), ORDER],
    ["a step without a rule of its own", (r) => stepsOf(r, RESET).push({ authenticator: "auth-cookie", authenticatorFlow: false, requirement: "ALTERNATIVE", priority: 5 }), /^reset flow "chance reset credentials": the step auth-cookie is not allowed/],
    ["room for one session beside the new login", (r) => (limits(r)["userRealmLimit"] = "2"), /^reset flow "chance reset credentials": the step user-session-limits needs userRealmLimit "1" \(.*; has: 2\)$/],
    ["a reset refused while somebody is signed in", (r) => (limits(r)["behavior"] = "Deny new session"), /needs behavior "Terminate oldest session" \(.*; has: Deny new session\)$/],
    ["the limit left to Keycloak's default of three", (r) => delete stepOf(r, RESET, LIMITS)["authenticatorConfig"], /needs userRealmLimit "1" \(.*; has: none\)$/],
  ];

  it.each(weakened)("the check refuses %s", (_name, change, expected) => expectProblem(change, expected));

  it("asks for nothing while nobody can sign up", () => {
    const closed = mutated((r) => {
      r["registrationAllowed"] = false;
      r["resetPasswordAllowed"] = false;
      r["resetCredentialsFlow"] = "browser";
    });
    expect(closed).toEqual([]);
  });
});

describe("the browser login", () => {
  const ORGANIZATION = "chance browser organization";
  const KNOWN_USER = "chance browser organization of a known user";
  const FORMS = "chance browser forms";
  const SECOND_FACTOR = "chance browser second factor";
  const PASSWORD_FORM = "auth-username-password-form";
  const step = (authenticator: string, requirement: string, priority: number): Json => ({ authenticator, authenticatorFlow: false, requirement, priority });
  const subflow = (flowAlias: string, requirement: string, priority: number): Json => ({ authenticatorFlow: true, flowAlias, requirement, priority });
  const subflowStep = (r: Json, alias: string, flowAlias: string): Json => stepsOf(r, alias).find((candidate) => candidate["flowAlias"] === flowAlias) as Json;
  const shape = (r: Json, alias: string): unknown[] => stepsOf(r, alias).map((candidate) => [candidate["authenticator"] ?? candidate["flowAlias"], candidate["requirement"]]);
  const knownUser = (r: Json): Json => r["authenticatorConfig"].find((config: Json) => config["alias"] === "chance browser known user")["config"];
  const admin = (r: Json): Json => r["users"].find((user: Json) => user["username"] === PLATFORM_ADMIN.username);

  it("asks for the user name and the password on one page, and for the organization only in a session that is signed in", () => {
    const r: Json = realm();
    expect(r["browserFlow"]).toBe(BROWSER_FLOW);
    expect(flowOf(r, BROWSER_FLOW)).toMatchObject({ topLevel: true, providerId: "basic-flow" });
    expect(shape(r, BROWSER_FLOW)).toEqual([
      ["auth-cookie", "ALTERNATIVE"],
      ["identity-provider-redirector", "ALTERNATIVE"],
      [ORGANIZATION, "ALTERNATIVE"],
      [FORMS, "ALTERNATIVE"],
    ]);
    expect(shape(r, ORGANIZATION)).toEqual([[KNOWN_USER, "CONDITIONAL"]]);
    expect(shape(r, KNOWN_USER)).toEqual([
      ["conditional-user-role", "REQUIRED"],
      ["organization", "ALTERNATIVE"],
    ]);
    expect(stepOf(r, KNOWN_USER, "conditional-user-role")["authenticatorConfig"]).toBe("chance browser known user");
    expect(knownUser(r)).toEqual({ condUserRole: KNOWN_USER_ROLE, negate: "false" });
    expect(shape(r, FORMS)).toEqual([
      [PASSWORD_FORM, "REQUIRED"],
      [SECOND_FACTOR, "CONDITIONAL"],
    ]);
    // Keycloak's own flow asks for the user name on a page of its own.
    expect(JSON.stringify(r)).not.toMatch(/auth-username-form|auth-password-form/);
  });

  it("asks for the one-time code as the first login through a provider does, and lets a user set one up", () => {
    const r: Json = realm();
    const code = [
      ["conditional-user-configured", "REQUIRED"],
      ["auth-otp-form", "REQUIRED"],
    ];
    expect(shape(r, SECOND_FACTOR)).toEqual(code);
    expect(shape(r, "chance first broker login second factor")).toEqual(code);
    expect(r["requiredActions"].find((action: Json) => action["alias"] === "CONFIGURE_TOTP")).toMatchObject({ providerId: "CONFIGURE_TOTP", enabled: true });
  });

  it("gives the users the file creates the role the organization step looks for", () => {
    const r: Json = realm();
    expect(KNOWN_USER_ROLE).toBe(`default-roles-${r["realm"]}`);
    expect(admin(r)["realmRoles"]).toEqual(["platform-admin", KNOWN_USER_ROLE]);
    // A service account never opens a login page.
    expect(r["users"].filter((user: Json) => user["serviceAccountClientId"] !== undefined).every((user: Json) => user["realmRoles"] === undefined)).toBe(true);
  });

  const weakened: Weakening[] = [
    ["Keycloak's own browser flow, by naming none", (r) => delete r["browserFlow"], /^browserFlow must be "chance browser" \(Keycloak's own flow asks for the user name alone .*; has: none\)$/],
    ["Keycloak's own browser flow, by its name", (r) => (r["browserFlow"] = "browser"), /^browserFlow must be "chance browser" \(.*; has: browser\)$/],
    ["a file without the browser flow", (r) => withoutFlow(r, BROWSER_FLOW), /^browser flow "chance browser": must be defined in the file as a top-level flow with providerId basic-flow$/],
    ["the browser flow as a subflow of something", (r) => (flowOf(r, BROWSER_FLOW)["topLevel"] = false), /^browser flow "chance browser": must be defined in the file as a top-level flow/],
    ["a subflow the file does not define", (r) => withoutFlow(r, FORMS), /^browser flow "chance browser": the subflow "chance browser forms" must be defined in the file$/],
    ["a subflow inside itself", (r) => stepsOf(r, SECOND_FACTOR).push(subflow(FORMS, "REQUIRED", 30)), /^browser flow "chance browser": the subflow "chance browser forms" contains itself$/],
    ["the user name asked alone", (r) => (stepOf(r, FORMS, PASSWORD_FORM)["authenticator"] = "auth-username-form"), /the step auth-username-form is not allowed \(only auth-cookie, .*asks for the user name alone\)$/],
    ["the user name and the password on two pages", (r) => (stepOf(r, FORMS, PASSWORD_FORM)["authenticator"] = "auth-username-form"), /the user name and the password are asked on one page, once/],
    ["the password asked twice", (r) => stepsOf(r, FORMS).push(step(PASSWORD_FORM, "REQUIRED", 30)), /the user name and the password are asked on one page, once/],
    ["the password form as one way of several", (r) => (stepOf(r, FORMS, PASSWORD_FORM)["requirement"] = "ALTERNATIVE"), /auth-username-password-form, REQUIRED, in a top-level ALTERNATIVE subflow/],
    ["the password form at the top of the flow", (r) => stepsOf(r, BROWSER_FLOW).splice(3, 1, step(PASSWORD_FORM, "REQUIRED", 40)), /auth-username-password-form, REQUIRED, in a top-level ALTERNATIVE subflow/],
    ["a step nobody wrote a rule for", (r) => stepsOf(r, BROWSER_FLOW).push(step("auth-spnego", "ALTERNATIVE", 25)), /^browser flow "chance browser": the step auth-spnego is not allowed/],
    ["a step nobody wrote a rule for, switched off", (r) => stepsOf(r, BROWSER_FLOW).push(step("auth-spnego", "DISABLED", 25)), /the step auth-spnego is not allowed/],
    ["a login without the session cookie", (r) => stepsOf(r, BROWSER_FLOW).shift(), /the session cookie \(auth-cookie\) must be a top-level step, once, ALTERNATIVE$/],
    ["the session cookie as the only way in", (r) => (stepOf(r, BROWSER_FLOW, "auth-cookie")["requirement"] = "REQUIRED"), /the session cookie \(auth-cookie\) must be a top-level step/],
    ["the session cookie inside a subflow", (r) => stepsOf(r, FORMS).unshift(...stepsOf(r, BROWSER_FLOW).splice(0, 1)), /the session cookie \(auth-cookie\) must be a top-level step/],
    [
      "Keycloak's organization step for a user nobody knows yet",
      (r) => stepsOf(r, KNOWN_USER).shift(),
      /^browser flow "chance browser": the organization step runs once and only for a user the session already knows: .*conditional-user-role "default-roles-chance", REQUIRED$/,
    ],
    ["the organization step outside its condition", (r) => (subflowStep(r, ORGANIZATION, KNOWN_USER)["requirement"] = "REQUIRED"), /the organization step runs once and only for a user the session already knows/],
    ["the known-user condition turned around", (r) => (knownUser(r)["negate"] = "true"), /only for a user the session already knows/],
    ["the known-user condition on a role few hold", (r) => (knownUser(r)["condUserRole"] = "platform-admin"), /only for a user the session already knows/],
    ["the condition without its settings", (r) => delete r["authenticatorConfig"], /only for a user the session already knows/],
    ["the condition as one way of several", (r) => (stepOf(r, KNOWN_USER, "conditional-user-role")["requirement"] = "ALTERNATIVE"), /only for a user the session already knows/],
    ["a login that never asks for the organization", (r) => stepsOf(r, KNOWN_USER).pop(), /the organization step runs once and only for a user/],
    ["the organization step switched off", (r) => (stepOf(r, KNOWN_USER, "organization")["requirement"] = "DISABLED"), /the organization step runs once and only for a user/],
    [
      "the organization asked after the password, in the same login",
      (r) => {
        stepsOf(r, BROWSER_FLOW).splice(2, 1);
        stepsOf(r, FORMS).push(subflow(KNOWN_USER, "CONDITIONAL", 30));
      },
      /the order is the cookie, then the organization of a known user, then the user name and password in a subflow of their own$/,
    ],
    ["the password form before the organization", (r) => (subflowStep(r, BROWSER_FLOW, ORGANIZATION)["priority"] = 50), /the order is the cookie, then the organization of a known user/],
    ["the organization before the session cookie", (r) => (subflowStep(r, BROWSER_FLOW, ORGANIZATION)["priority"] = 5), /the order is the cookie, then the organization of a known user/],
    ["a login without the one-time code", (r) => stepsOf(r, FORMS).pop(), /after the password, a CONDITIONAL subflow with conditional-user-configured and auth-otp-form, both REQUIRED, asks for the one-time code of a user who has one$/],
    ["the one-time code switched off", (r) => (subflowStep(r, FORMS, SECOND_FACTOR)["requirement"] = "DISABLED"), /asks for the one-time code of a user who has one/],
    ["the one-time code asked before the password", (r) => (subflowStep(r, FORMS, SECOND_FACTOR)["priority"] = 5), /asks for the one-time code of a user who has one/],
    ["the one-time code as one way of several", (r) => (stepOf(r, SECOND_FACTOR, "auth-otp-form")["requirement"] = "ALTERNATIVE"), /asks for the one-time code of a user who has one/],
    [
      "the platform admin without the default role",
      (r) => (admin(r)["realmRoles"] = ["platform-admin"]),
      /^user \$\{PLATFORM_ADMIN_USERNAME\}: must hold the realm role "default-roles-chance" \(an import gives no default role/,
    ],
    ["another user of the file without the default role", (r) => r["users"].push({ username: "support", enabled: true }), /^user support: must hold the realm role "default-roles-chance"/],
  ];

  it.each(weakened)("the check refuses %s", (_name, change, expected) => expectProblem(change, expected));
});

describe("Google login", () => {
  const google = (r: Json): Json => r["identityProviders"].find((provider: Json) => provider["alias"] === "google");
  const config = (r: Json): Json => google(r)["config"];
  const github = (): Json => ({ alias: "github", providerId: "github", enabled: true, config: { clientId: "${GOOGLE_CLIENT_ID}", clientSecret: "${GOOGLE_CLIENT_SECRET}" } });

  it("is on the login page next to the password form, with its client from the environment and Google's verified address trusted", () => {
    const r: Json = realm();
    expect(r["identityProviders"]).toHaveLength(1);
    expect(google(r)).toMatchObject({
      providerId: "google",
      enabled: true,
      trustEmail: true,
      hideOnLogin: false,
      linkOnly: false,
      authenticateByDefault: false,
      storeToken: false,
      addReadTokenRoleOnCreate: false,
    });
    for (const [key, setting] of Object.entries(GOOGLE_SETTINGS)) {
      expect(config(r)[key], key).toBe(`\${${setting}}`);
      expect(REALM_PLACEHOLDERS, setting).toContain(setting);
    }
    expect(config(r)["defaultScope"].split(" ").sort()).toEqual([...GOOGLE_SCOPES].sort());
    expect(Object.keys(config(r)).sort()).toEqual(["claimFilterName", "claimFilterValue", "clientId", "clientSecret", "defaultScope", "filteredByClaim", "syncMode"]);
    expect(config(r)["syncMode"]).toBe("IMPORT");
    expect(config(r)).toMatchObject({ filteredByClaim: "true", claimFilterName: "email_verified", claimFilterValue: "true" });
    expect(google(r)["firstBrokerLoginFlowAlias"]).toBe(CHANCE_FIRST_BROKER_LOGIN_FLOW);
    // One mapper, which names the account by Google's id of it.
    expect(GOOGLE_USERNAME_TEMPLATE).toBe("google.${CLAIM.sub}");
    expect(r["identityProviderMappers"]).toEqual([
      { name: "google user name", identityProviderAlias: "google", identityProviderMapper: "oidc-username-idp-mapper", config: { template: GOOGLE_USERNAME_TEMPLATE, target: "LOCAL", syncMode: "IMPORT" } },
    ]);
  });

  const weakened: Weakening[] = [
    ["a realm without the provider", (r) => delete r["identityProviders"], /^identity provider google: exactly one is required \(has: 0\)$/],
    ["Google listed twice", (r) => r["identityProviders"].push({ ...google(r) }), /^identity provider google: exactly one is required \(has: 2\)$/],
    ["a second provider", (r) => r["identityProviders"].push(github()), /^identity provider github: not allowed \(the only one is "google"/],
    ["a provider entry that is no object", (r) => r["identityProviders"].push("google"), /^identity provider that is not an object: not allowed/],
    ["Google through the generic OpenID Connect provider", (r) => (google(r)["providerId"] = "oidc"), /^identity provider google: providerId must be "google" .*has: oidc\)$/],
    ["the provider disabled", (r) => (google(r)["enabled"] = false), /^identity provider google: must be enabled$/],
    ["Google's address not trusted", (r) => (google(r)["trustEmail"] = false), /^identity provider google: trustEmail must be true/],
    ["trustEmail left to Keycloak's default", (r) => delete google(r)["trustEmail"], /^identity provider google: trustEmail must be true/],
    ["the button hidden on the login page", (r) => (google(r)["hideOnLogin"] = true), /^identity provider google: hideOnLogin must be off \(the login page offers Google/],
    ["Google only for linking", (r) => (google(r)["linkOnly"] = true), /^identity provider google: linkOnly must be off/],
    ["every login sent to Google", (r) => (google(r)["authenticateByDefault"] = true), /^identity provider google: authenticateByDefault must be off \(every login would go to Google/],
    ["Google's tokens stored", (r) => (google(r)["storeToken"] = true), /^identity provider google: storeToken must be off \(Google's tokens are not kept\)$/],
    ["a role to read Google's tokens", (r) => (google(r)["addReadTokenRoleOnCreate"] = true), /^identity provider google: addReadTokenRoleOnCreate must be off/],
    ["no first-login flow named on the provider", (r) => delete google(r)["firstBrokerLoginFlowAlias"], /^identity provider google: firstBrokerLoginFlowAlias must be "chance first broker login" \(.*; has: none\)$/],
    [
      "Keycloak's own first-login flow, with its review page and mailed link",
      (r) => (google(r)["firstBrokerLoginFlowAlias"] = FIRST_BROKER_LOGIN_FLOW),
      /^identity provider google: firstBrokerLoginFlowAlias must be "chance first broker login" \(.*; has: first broker login\)$/,
    ],
    ["another flow of the file as the first-login flow", (r) => (google(r)["firstBrokerLoginFlowAlias"] = REGISTRATION_FLOW), /firstBrokerLoginFlowAlias must be "chance first broker login" \(.*; has: chance registration\)$/],
    ["Keycloak's first-login flow as the realm's default", (r) => (r["firstBrokerLoginFlow"] = FIRST_BROKER_LOGIN_FLOW), /^firstBrokerLoginFlow must be "chance first broker login" \(.*; has: first broker login\)$/],
    ["no default first-login flow for the realm", (r) => delete r["firstBrokerLoginFlow"], /^firstBrokerLoginFlow must be "chance first broker login" \(.*; has: none\)$/],
    ["a flow after the first login", (r) => (google(r)["postBrokerLoginFlowAlias"] = "browser"), /^identity provider google: postBrokerLoginFlowAlias must be left out \(has: browser\)$/],
    ["a client id written into the file", (r) => (config(r)["clientId"] = "1234-abc.apps.googleusercontent.com"), /^identity provider google: config\.clientId must be the placeholder \$\{GOOGLE_CLIENT_ID\} \(a literal/],
    ["a client secret written into the file", (r) => (config(r)["clientSecret"] = "hunter2hunter2"), /^identity provider google: config\.clientSecret must be the placeholder \$\{GOOGLE_CLIENT_SECRET\} \(a literal/],
    ["no client secret", (r) => delete config(r)["clientSecret"], /^identity provider google: config\.clientSecret must be the placeholder \$\{GOOGLE_CLIENT_SECRET\}$/],
    ["the client id's setting as the secret", (r) => (config(r)["clientSecret"] = "${GOOGLE_CLIENT_ID}"), /^identity provider google: config\.clientSecret must be the placeholder \$\{GOOGLE_CLIENT_SECRET\}$/],
    ["the secret of one of our own clients", (r) => (config(r)["clientSecret"] = "${TENANTS_CLIENT_SECRET}"), /^identity provider google: config\.clientSecret must be the placeholder \$\{GOOGLE_CLIENT_SECRET\}$/],
    ["no config at all", (r) => delete google(r)["config"], /^identity provider google: config\.clientId must be the placeholder \$\{GOOGLE_CLIENT_ID\}$/],
    ["the address left out of the scopes", (r) => (config(r)["defaultScope"] = "openid profile"), /^identity provider google: config\.defaultScope must be "openid email profile", in any order \(has: openid profile\)$/],
    ["offline access asked of Google", (r) => (config(r)["defaultScope"] = "openid email profile offline_access"), /config\.defaultScope must be "openid email profile"/],
    ["no scopes", (r) => delete config(r)["defaultScope"], /config\.defaultScope must be "openid email profile", in any order \(has: none\)$/],
    ["the profile overwritten at every login", (r) => (config(r)["syncMode"] = "FORCE"), /^identity provider google: config\.syncMode must be "IMPORT" .*has: FORCE\)$/],
    ["an issuer that is not Google's", (r) => (config(r)["issuer"] = "https://accounts.example.com"), /^identity provider google: config\.issuer is not allowed \(only clientId, clientSecret, defaultScope, syncMode, filteredByClaim, claimFilterName, claimFilterValue\)$/],
    [
      "T11: addresses Google has not verified",
      (r) => delete config(r)["filteredByClaim"],
      /^identity provider google: config\.filteredByClaim must be "true" \(an address Google has not verified would get an account, .*; has: none\)$/,
    ],
    ["T11: the claim check switched off", (r) => (config(r)["filteredByClaim"] = "false"), /^identity provider google: config\.filteredByClaim must be "true" \(.*; has: false\)$/],
    ["T11: another claim checked", (r) => (config(r)["claimFilterName"] = "email"), /^identity provider google: config\.claimFilterName must be "email_verified" \(.*; has: email\)$/],
    ["T11: any value of the claim taken", (r) => (config(r)["claimFilterValue"] = ".*"), /^identity provider google: config\.claimFilterValue must be "true" \(.*; has: \.\*\)$/],
    ["a refresh token from Google", (r) => (config(r)["offlineAccess"] = "true"), /^identity provider google: config\.offlineAccess is not allowed/],
    [
      "a mapper that makes every Google user a platform admin",
      (r) => r["identityProviderMappers"].push({ name: "platform admins", identityProviderAlias: "google", identityProviderMapper: "oidc-hardcoded-role-idp-mapper", config: { role: "platform-admin" } }),
      /^identity provider mapper "platform admins" \(oidc-hardcoded-role-idp-mapper\): not allowed \(the only one is oidc-username-idp-mapper on "google"/,
    ],
    ["a mapper entry that is no object", (r) => r["identityProviderMappers"].push("google user name"), /^identity provider mapper that is not an object: not allowed/],
    ["Keycloak's first-login flow redefined by the file", (r) => addFlow(r, FIRST_BROKER_LOGIN_FLOW), /^authentication flow "first broker login": must not be defined in the file/],
    [
      "a flow that links without asking",
      (r) => addFlow(r, "silent link", { authenticator: "idp-auto-link", authenticatorFlow: false, requirement: "REQUIRED", priority: 10 }),
      /^authentication flow "silent link": the step idp-auto-link is not allowed/,
    ],
  ];

  it.each(weakened)("the check refuses %s", (_name, change, expected) => expectProblem(change, expected));

  it("takes the scopes in another order", () => {
    expect(mutated((r) => (config(r)["defaultScope"] = "profile  email openid"))).toEqual([]);
  });

  it("has its client id in the chart's ConfigMap and its secret only in the Secret; compose.yaml holds stand-ins for both", () => {
    const compose = read("compose.yaml");
    expect(compose).toMatch(/^\s+GOOGLE_CLIENT_ID: \S+\.apps\.googleusercontent\.com # hooks:allow local development only$/m);
    expect(compose).toMatch(/^\s+GOOGLE_CLIENT_SECRET: \S+ # hooks:allow local development only$/m);
    const env = (JSON.parse(read("helm/values.schema.json")) as Json)["properties"]["env"];
    const notInConfigMap: string[] = env["propertyNames"]["not"]["enum"];
    expect(env["required"]).toContain("GOOGLE_CLIENT_ID");
    expect(notInConfigMap).not.toContain("GOOGLE_CLIENT_ID");
    expect(env["required"]).not.toContain("GOOGLE_CLIENT_SECRET");
    expect(notInConfigMap).toContain("GOOGLE_CLIENT_SECRET");
    expect(read("helm/values.yaml")).toMatch(/^ {2}GOOGLE_CLIENT_ID: ""$/m);
    // prod: empty until the client exists, then its id
    expect(read("helm/values-prod.yaml")).toMatch(/^ {2}GOOGLE_CLIENT_ID: (""|\S+\.apps\.googleusercontent\.com)$/m);
  });
});

// T1 to T9 are the rows of "Account takeover protections" in the README.
describe("account takeover protections", () => {
  const action = (r: Json, alias: string): Json => r["requiredActions"].find((candidate: Json) => candidate["alias"] === alias);
  const texts = (r: Json): Json => r["localizationTexts"]["en"];
  const CREATE_OR_LINK = "chance first broker login create or link";
  const LINK = "chance first broker login link existing";
  const SECOND_FACTOR = "chance first broker login second factor";
  const PASSWORD = "idp-username-password-form";
  /** The realm with its user profile changed. */
  const withProfile =
    (change: (attribute: (name: string) => Json, profile: Json) => void) =>
    (r: Json): void => {
      const edited = profile(r);
      change((name) => edited["attributes"].find((attribute: Json) => attribute["name"] === name), edited);
      profileComponent(r)["config"]["kc.user.profile.config"] = [JSON.stringify(edited)];
    };
  const step = (authenticator: string, requirement: string, priority: number): Json => ({ authenticator, authenticatorFlow: false, requirement, priority });
  const subflowStep = (r: Json, alias: string): Json => stepsOf(r, alias).find((candidate) => candidate["authenticatorFlow"] === true) as Json;
  const shape = (r: Json, alias: string): unknown[] => stepsOf(r, alias).map((candidate) => [candidate["authenticator"] ?? candidate["flowAlias"], candidate["requirement"]]);

  it("runs the realm's own first-login flow: a new account, or an existing one only after its password and its one-time code", () => {
    const r: Json = realm();
    expect(r["firstBrokerLoginFlow"]).toBe(CHANCE_FIRST_BROKER_LOGIN_FLOW);
    for (const provider of r["identityProviders"]) expect(provider["firstBrokerLoginFlowAlias"], provider["alias"]).toBe(CHANCE_FIRST_BROKER_LOGIN_FLOW);
    expect(flowOf(r, CHANCE_FIRST_BROKER_LOGIN_FLOW)).toMatchObject({ topLevel: true, providerId: "basic-flow" });
    expect(shape(r, CHANCE_FIRST_BROKER_LOGIN_FLOW)).toEqual([[CREATE_OR_LINK, "REQUIRED"]]);
    expect(shape(r, CREATE_OR_LINK)).toEqual([
      ["idp-create-user-if-unique", "ALTERNATIVE"],
      [LINK, "ALTERNATIVE"],
    ]);
    expect(shape(r, LINK)).toEqual([
      ["idp-confirm-link", "REQUIRED"],
      [PASSWORD, "REQUIRED"],
      [SECOND_FACTOR, "CONDITIONAL"],
    ]);
    expect(shape(r, SECOND_FACTOR)).toEqual([
      ["conditional-user-configured", "REQUIRED"],
      ["auth-otp-form", "REQUIRED"],
    ]);
    expect(JSON.stringify(r)).not.toMatch(/idp-review-profile|idp-email-verification|idp-auto-link/);
  });

  it("refuses an @ in user names, keeps Keycloak's own checks of them and leaves the sign-up form its fields", () => {
    const r: Json = realm();
    expect(r["components"]["org.keycloak.userprofile.UserProfileProvider"]).toHaveLength(1);
    expect(profileComponent(r)["providerId"]).toBe("declarative-user-profile");
    const attribute = (name: string): Json => profileAttribute(r, name);
    const allowed = new RegExp(attribute("username")["validations"]["pattern"]["pattern"]);
    for (const name of ["victim@example.com", "@", "a@b"]) expect(allowed.test(name), name).toBe(false);
    for (const name of ["google.112233445566778899", "platform-admin", "trader-2118509049", "ana.kovac"]) expect(allowed.test(name), name).toBe(true);
    expect(Object.keys(attribute("username")["validations"]).sort()).toEqual(["length", "pattern", "up-username-not-idn-homograph", "username-prohibited-characters"]);
    for (const name of ["email", "firstName", "lastName"]) {
      expect(attribute(name)["required"], name).toEqual({ roles: ["user"] });
      expect(attribute(name)["permissions"]["edit"], name).toContain("user");
    }
    expect(profile(r)["attributes"].map((candidate: Json) => candidate["name"])).toEqual(["username", "email", "firstName", "lastName"]);
  });

  it("keeps every description within Keycloak's 255 characters", () => {
    const r: Json = realm();
    const described: Json[] = [...r["authenticationFlows"], ...r["clients"], ...r["roles"]["realm"], ...r["clientScopes"]];
    expect(described.length).toBeGreaterThan(15);
    for (const item of described) expect((item["description"] ?? "").length, item["alias"] ?? item["clientId"] ?? item["name"]).toBeLessThanOrEqual(MAX_DESCRIPTION);
    expect(mutated((changed) => (clientOf(changed, "web")["description"] = "y".repeat(MAX_DESCRIPTION)))).toEqual([]);
  });

  it("lists every required action it relies on, UPDATE_EMAIL switched on, and proves the address before the password is chosen", () => {
    const r: Json = realm();
    for (const alias of Object.keys(REQUIRED_ACTIONS)) {
      expect(r["requiredActions"].filter((candidate: Json) => candidate["alias"] === alias), alias).toHaveLength(1);
      expect(action(r, alias), alias).toMatchObject({ providerId: alias, enabled: true });
    }
    expect(Object.keys(REQUIRED_ACTIONS)).toContain("UPDATE_EMAIL");
    expect(action(r, "UPDATE_EMAIL")["config"]).toBeUndefined();
    expect(action(r, "VERIFY_EMAIL")["priority"]).toBeLessThan(action(r, "UPDATE_PASSWORD")["priority"]);
  });

  it("keeps login pages, required action pages, mailed links and sessions short-lived, and warns in both parts of the verification mail", () => {
    const r: Json = realm();
    expect(Object.keys(MAX_LIFESPANS).sort()).toEqual(["accessCodeLifespanLogin", "accessCodeLifespanUserAction", "actionTokenGeneratedByUserLifespan", "ssoSessionIdleTimeout", "ssoSessionMaxLifespan"]);
    for (const [key, longest] of Object.entries(MAX_LIFESPANS)) {
      expect(r[key], key).toBeGreaterThan(0);
      expect(r[key], key).toBeLessThanOrEqual(longest);
    }
    for (const key of ["emailVerificationBody", "emailVerificationBodyHtml"]) {
      expect(texts(r)[key], key).toContain(VERIFICATION_MAIL_WARNING);
      expect(texts(r)[key], key).toContain("{0}");
      expect(texts(r)[key], key).not.toContain("'");
    }
  });

  it("lets no user change their own address: the mail of a change says so without a link, and the link would last a second", () => {
    const r: Json = realm();
    expect(r["attributes"]).toEqual({ CreateDefaultClientScopes: "true", [UPDATE_EMAIL_LIFESPAN]: "1" });
    for (const key of ["emailUpdateConfirmationBody", "emailUpdateConfirmationBodyHtml"]) {
      expect(texts(r)[key], key).toContain(EMAIL_CHANGE_WARNING);
      expect(texts(r)[key], key).not.toContain("{0}");
      expect(texts(r)[key], key).not.toContain("'");
    }
    expect(r["internationalizationEnabled"]).toBe(false);
    expect(r["supportedLocales"]).toBeUndefined();
    expect(r["defaultLocale"]).toBeUndefined();
  });

  it("takes English named as the only language", () => {
    const named = mutated((r) => {
      r["supportedLocales"] = ["en"];
      r["defaultLocale"] = "en";
    });
    expect(named).toEqual([]);
    expect(mutated((r) => (r["defaultLocale"] = ""))).toEqual([]);
  });

  const weakened: Weakening[] = [
    // T1 and T7: a provider login reaches an account that exists only through that account's password.
    [
      "T1: a mailed link as the proof",
      (r) => stepsOf(r, LINK).splice(1, 0, step("idp-email-verification", "ALTERNATIVE", 15)),
      /^first-login flow "chance first broker login": the step idp-email-verification is not allowed \(a mailed link proves the address and leaves the existing account the password/,
    ],
    ["T1: a link without asking", (r) => stepsOf(r, CREATE_OR_LINK).push(step("idp-auto-link", "ALTERNATIVE", 30)), /^first-login flow "chance first broker login": the step idp-auto-link is not allowed \(it links/],
    ["T1: the existing account taken on sight", (r) => (stepOf(r, LINK, PASSWORD)["authenticator"] = "idp-detect-existing-broker-user"), /the step idp-detect-existing-broker-user is not allowed \(it takes the existing account without any proof\)/],
    ["T1: another provider's link replaced", (r) => stepsOf(r, LINK).push(step("idp-confirm-override-link", "REQUIRED", 30)), /the step idp-confirm-override-link is not allowed/],
    ["T1: a link without the account's password", (r) => (flowOf(r, LINK)["authenticationExecutions"] = stepsOf(r, LINK).filter((candidate) => candidate["authenticator"] !== PASSWORD)), /linked only after idp-confirm-link and then idp-username-password-form/],
    ["T1: the password as one way of several", (r) => (stepOf(r, LINK, PASSWORD)["requirement"] = "ALTERNATIVE"), /linked only after idp-confirm-link and then idp-username-password-form, each once and REQUIRED/],
    ["T1: the password step switched off", (r) => (stepOf(r, LINK, PASSWORD)["requirement"] = "DISABLED"), /linked only after idp-confirm-link and then idp-username-password-form/],
    ["the password asked before the confirmation", (r) => (stepOf(r, LINK, PASSWORD)["priority"] = 5), /linked only after idp-confirm-link and then idp-username-password-form/],
    [
      "the password in a subflow of its own",
      (r) => {
        const [password] = stepsOf(r, LINK).splice(1, 1, { authenticatorFlow: true, flowAlias: "password apart", requirement: "REQUIRED", priority: 20 });
        r["authenticationFlows"].push({ alias: "password apart", providerId: "basic-flow", topLevel: false, builtIn: false, authenticationExecutions: [password] });
      },
      /each once and REQUIRED, in one subflow/,
    ],
    ["no confirmation before the link", (r) => (stepOf(r, LINK, "idp-confirm-link")["requirement"] = "DISABLED"), /linked only after idp-confirm-link/],
    ["the confirmation asked twice", (r) => stepsOf(r, LINK).push(step("idp-confirm-link", "REQUIRED", 30)), /linked only after idp-confirm-link/],
    ["the link behind a condition", (r) => (subflowStep(r, CREATE_OR_LINK)["requirement"] = "CONDITIONAL"), /linked only after idp-confirm-link/],
    ["the whole link switched off", (r) => (subflowStep(r, CREATE_OR_LINK)["requirement"] = "DISABLED"), /linked only after idp-confirm-link/],
    ["no new accounts through a provider", (r) => (stepOf(r, CREATE_OR_LINK, "idp-create-user-if-unique")["requirement"] = "REQUIRED"), /idp-create-user-if-unique must run once, ALTERNATIVE/],
    ["the step that creates accounts switched off", (r) => (stepOf(r, CREATE_OR_LINK, "idp-create-user-if-unique")["requirement"] = "DISABLED"), /idp-create-user-if-unique must run once, ALTERNATIVE/],
    ["a step without a rule of its own", (r) => stepsOf(r, LINK).push(step("auth-cookie", "ALTERNATIVE", 40)), /the step auth-cookie is not allowed \(only idp-create-user-if-unique, idp-confirm-link, idp-username-password-form/],
    ["a subflow the file does not define", (r) => (subflowStep(r, CREATE_OR_LINK)["flowAlias"] = "Handle Existing Account"), /^first-login flow "chance first broker login": the subflow "Handle Existing Account" must be defined in the file$/],
    ["a subflow inside itself", (r) => stepsOf(r, LINK).push({ authenticatorFlow: true, flowAlias: CREATE_OR_LINK, requirement: "ALTERNATIVE", priority: 30 }), /the subflow "chance first broker login create or link" contains itself$/],
    ["a file without the first-login flow", (r) => withoutFlow(r, CHANCE_FIRST_BROKER_LOGIN_FLOW), /^first-login flow "chance first broker login": must be defined in the file as a top-level flow with providerId basic-flow$/],
    ["the first-login flow as a subflow", (r) => (flowOf(r, CHANCE_FIRST_BROKER_LOGIN_FLOW)["topLevel"] = false), /^first-login flow "chance first broker login": must be defined in the file as a top-level flow/],
    // T4: the address a provider sent is never edited on the way into an account.
    [
      "T4: a profile review before the account is created",
      (r) => stepsOf(r, CHANCE_FIRST_BROKER_LOGIN_FLOW).unshift(step("idp-review-profile", "REQUIRED", 5)),
      /the step idp-review-profile is not allowed \(its page lets the person change the address the provider sent/,
    ],
    ["T4: a profile review that is only switched off", (r) => stepsOf(r, CREATE_OR_LINK).unshift(step("idp-review-profile", "DISABLED", 5)), /the step idp-review-profile is not allowed/],
    // T1 again: an account with a one-time code is not linked on its password alone.
    [
      "T1: a link without the account's one-time code",
      (r) => (flowOf(r, LINK)["authenticationExecutions"] = stepsOf(r, LINK).filter((candidate) => candidate["authenticatorFlow"] !== true)),
      /^first-login flow "chance first broker login": after the password, a CONDITIONAL subflow with conditional-user-configured and auth-otp-form, both REQUIRED/,
    ],
    ["T1: the one-time code switched off", (r) => (subflowStep(r, LINK)["requirement"] = "DISABLED"), /after the password, a CONDITIONAL subflow with conditional-user-configured and auth-otp-form/],
    ["T1: the one-time code as one way of several", (r) => (stepOf(r, SECOND_FACTOR, "auth-otp-form")["requirement"] = "ALTERNATIVE"), /after the password, a CONDITIONAL subflow/],
    ["the one-time code without its condition", (r) => stepsOf(r, SECOND_FACTOR).shift(), /after the password, a CONDITIONAL subflow/],
    ["the one-time code asked of accounts that have none", (r) => (subflowStep(r, LINK)["requirement"] = "REQUIRED"), /after the password, a CONDITIONAL subflow/],
    ["the one-time code asked before the password", (r) => (subflowStep(r, LINK)["priority"] = 15), /after the password, a CONDITIONAL subflow/],
    ["the one-time code in the password's own flow", (r) => stepsOf(r, LINK).splice(2, 1, ...stepsOf(r, SECOND_FACTOR)), /after the password, a CONDITIONAL subflow/],
    ["the one-time code asked twice", (r) => stepsOf(r, SECOND_FACTOR).push(step("auth-otp-form", "REQUIRED", 30)), /after the password, a CONDITIONAL subflow/],
    // T5: an address changes only through a mail to it, never in place on a form.
    [
      "T5: UPDATE_EMAIL switched off",
      (r) => (action(r, "UPDATE_EMAIL")["enabled"] = false),
      /^required action UPDATE_EMAIL: must be listed once, enabled, with the providerId UPDATE_EMAIL \(Keycloak adds it switched off, and only while it is on .* read-only\)$/,
    ],
    ["T5: UPDATE_EMAIL left out of the list", (r) => (r["requiredActions"] = r["requiredActions"].filter((a: Json) => a["alias"] !== "UPDATE_EMAIL")), /^required action UPDATE_EMAIL: must be listed once/],
    ["T5: no list of required actions, which is Keycloak's defaults with UPDATE_EMAIL off", (r) => delete r["requiredActions"], /^requiredActions must be listed/],
    ["T5: an empty list of required actions", (r) => (r["requiredActions"] = []), /^requiredActions must be listed/],
    ["T5: an UPDATE_EMAIL that changes the address without a mail", (r) => (action(r, "UPDATE_EMAIL")["config"] = { verifyEmail: "false" }), /^required action UPDATE_EMAIL: config\.verifyEmail must not be "false"/],
    // T5, the other half: the link of a change works in any browser, so no change goes by mail at all.
    [
      "T5: a link of an e-mail change that works",
      (r) => delete r["attributes"][UPDATE_EMAIL_LIFESPAN],
      /^realm attribute actionTokenGeneratedByUserLifespan\.update-email must be "1" \(one second, so the link of an e-mail change never works: .*; has: none\)$/,
    ],
    ["T5: a link of an e-mail change that works for five minutes", (r) => (r["attributes"][UPDATE_EMAIL_LIFESPAN] = "300"), /^realm attribute actionTokenGeneratedByUserLifespan\.update-email must be "1" \(.*; has: 300\)$/],
    ["T5: the link back in the mail of an e-mail change", (r) => (texts(r)["emailUpdateConfirmationBody"] += " {0}"), /^localizationTexts\.en\.emailUpdateConfirmationBody must leave out the link \{0\}/],
    [
      "T5: Keycloak's own mail of an e-mail change",
      (r) => delete texts(r)["emailUpdateConfirmationBodyHtml"],
      /^localizationTexts\.en\.emailUpdateConfirmationBodyHtml must say "Nothing was changed, and this mail has no link to follow"/,
    ],
    ["T5: a mail of an e-mail change that says nothing of it", (r) => (texts(r)["emailUpdateConfirmationBody"] = "Hello {1}."), /^localizationTexts\.en\.emailUpdateConfirmationBody must say "Nothing was changed/],
    ["an apostrophe in the mail of an e-mail change", (r) => (texts(r)["emailUpdateConfirmationBodyHtml"] += "<p>That's all.</p>"), /^localizationTexts\.en\.emailUpdateConfirmationBodyHtml must not contain an apostrophe/],
    // An attribute or a second language would bring back what the rules above took away.
    [
      "a lifetime of its own for the verification link",
      (r) => (r["attributes"]["actionTokenGeneratedByUserLifespan.verify-email"] = "86400"),
      /^realm attribute actionTokenGeneratedByUserLifespan\.verify-email: not allowed \(only CreateDefaultClientScopes, actionTokenGeneratedByUserLifespan\.update-email; /,
    ],
    ["the built-in client scopes switched off", (r) => (r["attributes"]["CreateDefaultClientScopes"] = "false"), /^realm attribute CreateDefaultClientScopes must be "true" \(.*; has: false\)$/],
    ["no realm attributes", (r) => delete r["attributes"], /^realm attribute actionTokenGeneratedByUserLifespan\.update-email must be "1" \(.*; has: none\)$/],
    ["other languages switched on", (r) => (r["internationalizationEnabled"] = true), /^internationalizationEnabled must be false \(the realm's mail texts exist in English only; has: true\)$/],
    ["the languages left to Keycloak's default", (r) => delete r["internationalizationEnabled"], /^internationalizationEnabled must be false \(.*; has: none\)$/],
    ["a second language", (r) => (r["supportedLocales"] = ["en", "sl"]), /^supportedLocales and defaultLocale may only name "en" \(has: sl\)$/],
    ["another default language", (r) => (r["defaultLocale"] = "sl"), /^supportedLocales and defaultLocale may only name "en" \(has: sl\)$/],
    // T9: nobody's user name catches another person's first Google login.
    ["T9: Google users under the name Google gives them", (r) => (r["identityProviderMappers"] = []), /^identity provider google: exactly one user name mapper is required \(oidc-username-idp-mapper, template google\.\$\{CLAIM\.sub\}\)/],
    ["T9: no provider mappers in the file", (r) => delete r["identityProviderMappers"], /^identity provider google: exactly one user name mapper is required/],
    [
      "T9: a user name from what Google calls the person",
      (r) => (r["identityProviderMappers"][0]["config"]["template"] = "${ALIAS}.${CLAIM.preferred_username}"),
      /^identity provider mapper "google user name" \(oidc-username-idp-mapper\): not allowed \(the only one is oidc-username-idp-mapper on "google" with the template google\.\$\{CLAIM\.sub\} and the target LOCAL\)$/,
    ],
    ["T9: the template only on what the link records", (r) => (r["identityProviderMappers"][0]["config"]["target"] = "BROKER_USERNAME"), /^identity provider google: exactly one user name mapper is required/],
    ["T9: the mapper on a provider the realm does not have", (r) => (r["identityProviderMappers"][0]["identityProviderAlias"] = "github"), /^identity provider mapper "google user name" \(oidc-username-idp-mapper\): not allowed/],
    ["a further setting on the user name mapper", (r) => (r["identityProviderMappers"][0]["config"]["are.claim.values.regex"] = "true"), /^identity provider mapper "google user name" .*: not allowed/],
    ["the user name mapper twice", (r) => r["identityProviderMappers"].push({ ...r["identityProviderMappers"][0] }), /^identity provider google: exactly one user name mapper is required/],
    ["T9: no user profile in the file, which is Keycloak's own", (r) => delete r["components"], /^user profile: exactly one org\.keycloak\.userprofile\.UserProfileProvider component \(declarative-user-profile\)/],
    ["a second user profile", (r) => r["components"]["org.keycloak.userprofile.UserProfileProvider"].push({ ...profileComponent(r) }), /^user profile: exactly one org\.keycloak\.userprofile\.UserProfileProvider component/],
    ["a user profile of another provider", (r) => (profileComponent(r)["providerId"] = "legacy-user-profile"), /^user profile: exactly one .* component \(declarative-user-profile\)/],
    ["a user profile that is not JSON", (r) => (profileComponent(r)["config"]["kc.user.profile.config"] = ["attributes: []"]), /^user profile: exactly one .* with the profile as JSON in kc\.user\.profile\.config is required$/],
    ["a user profile that is a JSON list", (r) => (profileComponent(r)["config"]["kc.user.profile.config"] = ["[]"]), /^user profile: exactly one/],
    ["a user profile without attributes", withProfile((_attribute, edited) => (edited["attributes"] = [])), /^user profile: exactly one/],
    [
      "T9: an address as a user name",
      withProfile((attribute) => delete attribute("username")["validations"]["pattern"]),
      /^user profile: the user name needs a pattern that refuses "@" and takes google\.112233445566778899 and platform-admin/,
    ],
    ["T9: a pattern that takes every name", withProfile((attribute) => (attribute("username")["validations"]["pattern"]["pattern"] = ".*")), /^user profile: the user name needs a pattern that refuses "@"/],
    ["a pattern that refuses the names of Google users", withProfile((attribute) => (attribute("username")["validations"]["pattern"]["pattern"] = "^[a-z-]+$")), /^user profile: the user name needs a pattern/],
    ["a pattern that is no expression", withProfile((attribute) => (attribute("username")["validations"]["pattern"]["pattern"] = "(")), /^user profile: the user name needs a pattern/],
    ["a profile without the user name", withProfile((_attribute, edited) => edited["attributes"].shift()), /^user profile: the user name needs a pattern/],
    [
      "Keycloak's own check of user names dropped",
      withProfile((attribute) => delete attribute("username")["validations"]["username-prohibited-characters"]),
      /^user profile: the user name must keep Keycloak's validation username-prohibited-characters$/,
    ],
    ["user names of any length", withProfile((attribute) => delete attribute("username")["validations"]["length"]), /^user profile: the user name must keep Keycloak's validation length$/],
    ["a sign-up form without the address", withProfile((attribute) => (attribute("email")["permissions"]["edit"] = ["admin"])), /^user profile: email must be required of the user and editable by the user/],
    ["a last name nobody has to give", withProfile((attribute) => delete attribute("lastName")["required"]), /^user profile: lastName must be required of the user/],
    ["a profile without the first name", withProfile((_attribute, edited) => edited["attributes"].splice(2, 1)), /^user profile: firstName must be required of the user/],
    // Keycloak's column for descriptions.
    [
      "a flow description of 256 characters",
      (r) => (flowOf(r, CHANCE_FIRST_BROKER_LOGIN_FLOW)["description"] = "x".repeat(256)),
      /^authentication flow chance first broker login: the description has 256 characters, and Keycloak keeps at most 255$/,
    ],
    ["a client description of 300 characters", (r) => (clientOf(r, "web")["description"] = "y".repeat(300)), /^client web: the description has 300 characters/],
    ["a role description that is too long", (r) => (r["roles"]["realm"][0]["description"] = "z".repeat(256)), /^realm role platform-admin: the description has 256 characters/],
    ["a client scope description that is too long", (r) => (r["clientScopes"][0]["description"] = "z".repeat(1000)), /^client scope chance-organization: the description has 1000 characters/],
    ["VERIFY_EMAIL switched off", (r) => (action(r, "VERIFY_EMAIL")["enabled"] = false), /^required action VERIFY_EMAIL: must be listed once, enabled/],
    ["UPDATE_PASSWORD run by another provider", (r) => (action(r, "UPDATE_PASSWORD")["providerId"] = "delete_account"), /^required action UPDATE_PASSWORD: must be listed once, enabled, with the providerId UPDATE_PASSWORD/],
    ["UPDATE_PROFILE listed twice", (r) => r["requiredActions"].push({ ...action(r, "UPDATE_PROFILE") }), /^required action UPDATE_PROFILE: must be listed once/],
    ["VERIFY_PROFILE switched off", (r) => (action(r, "VERIFY_PROFILE")["enabled"] = false), /^required action VERIFY_PROFILE: must be listed once, enabled/],
    // T2 and T3: the session that signed up never chooses the password; the mailed link comes first.
    [
      "T2, T3: the password chosen before the address is proven",
      (r) => (action(r, "UPDATE_PASSWORD")["priority"] = 45),
      /^required action VERIFY_EMAIL must run before UPDATE_PASSWORD, by a lower priority \(has: 50 and 45\)/,
    ],
    ["T2, T3: the two actions at one priority", (r) => (action(r, "UPDATE_PASSWORD")["priority"] = 50), /^required action VERIFY_EMAIL must run before UPDATE_PASSWORD.*\(has: 50 and 50\)/],
    ["an action without a priority", (r) => delete action(r, "VERIFY_EMAIL")["priority"], /^required action VERIFY_EMAIL must run before UPDATE_PASSWORD.*\(has: none and 57\)/],
    // A page left open or a mail read late is worth little.
    ["login pages that stay open for Keycloak's 30 minutes", (r) => (r["accessCodeLifespanLogin"] = 1800), /^accessCodeLifespanLogin must be a number of seconds from 1 to 900 \(has: 1800\)$/],
    ["no limit for the pages of required actions", (r) => delete r["accessCodeLifespanUserAction"], /^accessCodeLifespanUserAction must be a number of seconds from 1 to 300 \(has: none\)$/],
    ["mailed links that work for an hour", (r) => (r["actionTokenGeneratedByUserLifespan"] = 3600), /^actionTokenGeneratedByUserLifespan must be a number of seconds from 1 to 300 \(has: 3600\)$/],
    ["a lifetime written as a string", (r) => (r["actionTokenGeneratedByUserLifespan"] = "300"), /^actionTokenGeneratedByUserLifespan must be a number of seconds/],
    ["a lifetime of zero", (r) => (r["accessCodeLifespanLogin"] = 0), /^accessCodeLifespanLogin must be a number of seconds from 1 to 900 \(has: 0\)$/],
    ["a lifetime of half a second", (r) => (r["accessCodeLifespanUserAction"] = 0.5), /^accessCodeLifespanUserAction must be a number of seconds/],
    // T3: the mail tells a person who never signed up to leave the link alone.
    ["T3: Keycloak's own verification mail", (r) => delete r["localizationTexts"], /^localizationTexts\.en\.emailVerificationBody must hold the link \{0\} and the sentence "If you did not create this account/],
    ["T3: texts for another language only", (r) => (r["localizationTexts"] = { sl: texts(r) }), /^localizationTexts\.en\.emailVerificationBodyHtml must hold the link/],
    ["T3: the warning in the plain part only", (r) => (texts(r)["emailVerificationBodyHtml"] = '<p><a href="{0}">Verify</a></p>'), /^localizationTexts\.en\.emailVerificationBodyHtml must hold the link \{0\} and the sentence/],
    [
      "a verification mail without its link",
      (r) => (texts(r)["emailVerificationBody"] = texts(r)["emailVerificationBody"].replace("{0}", "")),
      /^localizationTexts\.en\.emailVerificationBody must hold the link \{0\}/,
    ],
    ["an apostrophe in the mail text", (r) => (texts(r)["emailVerificationBody"] += " Don't."), /^localizationTexts\.en\.emailVerificationBody must not contain an apostrophe/],
  ];

  it.each(weakened)("the check refuses %s", (_name, change, expected) => expectProblem(change, expected));

  it("builds the image with the feature behind UPDATE_EMAIL, named and never switched off", () => {
    const [buildStage = ""] = read("Dockerfile").split(/^RUN .*kc\.sh build$/m);
    expect(buildStage).toMatch(/^ {4}KC_FEATURES=update-email$/m);
    expect(read("Dockerfile")).not.toMatch(/KC_FEATURES_DISABLED/);
  });
});

describe("the first platform admin", () => {
  const admin = (r: Json): Json => r["users"].find((user: Json) => user["username"] === PLATFORM_ADMIN.username);

  it("is imported complete: its address from the environment and verified, a name, and only the password left to change", () => {
    expect(admin(realm())).toMatchObject({
      email: "${PLATFORM_ADMIN_EMAIL}",
      emailVerified: true,
      firstName: "Platform",
      lastName: "Admin",
      requiredActions: ["UPDATE_PASSWORD"],
    });
    expect(REALM_PLACEHOLDERS).toContain("PLATFORM_ADMIN_EMAIL");
  });

  const incomplete: Weakening[] = [
    ["without an address", (r) => delete admin(r)["email"], /^platform admin: email must be the placeholder \$\{PLATFORM_ADMIN_EMAIL\}/],
    ["with an address written into the file", (r) => (admin(r)["email"] = "admin@example.com"), /^platform admin: email must be the placeholder/],
    ["with the mail sender as its address", (r) => (admin(r)["email"] = "${SMTP_FROM}"), /^platform admin: email must be the placeholder/],
    ["with an unverified address", (r) => (admin(r)["emailVerified"] = false), /^platform admin: emailVerified must be true/],
    ["with emailVerified left out", (r) => delete admin(r)["emailVerified"], /^platform admin: emailVerified must be true/],
    ["without a first name", (r) => delete admin(r)["firstName"], /^platform admin: firstName must be a name written in the file/],
    ["with a blank last name", (r) => (admin(r)["lastName"] = " "), /^platform admin: lastName must be a name written in the file/],
    ["with a name from the environment", (r) => (admin(r)["lastName"] = "${PLATFORM_ADMIN_USERNAME}"), /^platform admin: lastName must be a name written in the file/],
    ["that also has to update its profile", (r) => admin(r)["requiredActions"].push("UPDATE_PROFILE"), /^platform admin: UPDATE_PASSWORD is its only required action \(has: UPDATE_PASSWORD, UPDATE_PROFILE\)$/],
    ["that also has to verify its address", (r) => admin(r)["requiredActions"].unshift("VERIFY_EMAIL"), /^platform admin: UPDATE_PASSWORD is its only required action/],
    ["under a fixed user name", (r) => (admin(r)["username"] = "root"), /^platform admin: no user is named \$\{PLATFORM_ADMIN_USERNAME\}$/],
  ];

  it.each(incomplete)("the check refuses one %s", (_name, change, expected) => expectProblem(change, expected));

  it("is never named with the @ the user profile refuses: the entrypoint and the chart's schema hold the profile's pattern", () => {
    const r: Json = realm();
    const pattern: string = profileAttribute(r, "username")["validations"]["pattern"]["pattern"];
    // The import fills in the placeholder without the profile's checks; the setting's checks stand in for them.
    expect(admin(r)["username"]).toBe(PLATFORM_ADMIN.username);
    expect(/^user_name='([^']*)'$/m.exec(read("docker-entrypoint.sh"))?.[1]).toBe(pattern);
    const env = (JSON.parse(read("helm/values.schema.json")) as Json)["properties"]["env"];
    expect(env["properties"]["PLATFORM_ADMIN_USERNAME"]["pattern"]).toBe(pattern);
    for (const file of ["compose.yaml", "helm/values.yaml"]) {
      const name = /^\s+PLATFORM_ADMIN_USERNAME: (\S+)$/m.exec(read(file))?.[1] ?? "";
      expect(new RegExp(pattern).test(name), `${file}: ${name}`).toBe(true);
    }
  });

  it("has a local address in compose.yaml and an empty key in the chart; the real one is in the Secret, which envFrom lists last", () => {
    expect(read("compose.yaml")).toMatch(/^\s+PLATFORM_ADMIN_EMAIL: platform-admin@chance\.localhost # hooks:allow local development only$/m);
    const env = (JSON.parse(read("helm/values.schema.json")) as Json)["properties"]["env"];
    // Required and not refused: the ConfigMap has to hold the key, empty.
    expect(env["required"]).toContain("PLATFORM_ADMIN_EMAIL");
    expect(env["propertyNames"]["not"]["enum"]).not.toContain("PLATFORM_ADMIN_EMAIL");
    for (const values of ["helm/values.yaml", "helm/values-prod.yaml"]) expect(read(values), values).toMatch(/^ {2}PLATFORM_ADMIN_EMAIL: ""$/m);
    // Of a name in several envFrom sources Kubernetes keeps the value of the last.
    const envFrom = /^ {10}envFrom:\n((?: {12}.*\n)+)/m.exec(read("helm/templates/deployment.yaml"))?.[1] ?? "";
    expect([...envFrom.matchAll(/^ {12}- (\w+):$/gm)].map((match) => match[1])).toEqual(["configMapRef", "secretRef"]);
  });
});

describe("the image", () => {
  it("refuses to start without any of the realm's settings", () => {
    const entrypoint = read("docker-entrypoint.sh");
    for (const name of REALM_PLACEHOLDERS) expect(entrypoint).toMatch(new RegExp(`^\\s+${name}$`, "m"));
  });

  it("has a local value for every secret in compose.yaml, which the chart keeps out of its ConfigMap", () => {
    const compose = read("compose.yaml");
    const schema = JSON.parse(read("helm/values.schema.json")) as Json;
    const notInConfigMap: string[] = schema["properties"]["env"]["propertyNames"]["not"]["enum"];
    // The relay's user name counts too: with some relays it is an access key id.
    for (const name of REALM_PLACEHOLDERS.filter((placeholder) => /SECRET|PASSWORD|^SMTP_USER$/.test(placeholder))) {
      expect(compose, name).toMatch(new RegExp(`^\\s+${name}: \\S+ # hooks:allow local development only$`, "m"));
      expect(notInConfigMap, name).toContain(name);
      expect(read("helm/values.yaml"), name).toContain(name);
    }
  });

  describe("its entrypoint checks the settings before Keycloak starts", () => {
    const script = fileURLToPath(new URL("../docker-entrypoint.sh", import.meta.url));
    const start = (env: NodeJS.ProcessEnv) => spawnSync("bash", [script], { env, encoding: "utf8" });
    // Past every check the script execs Keycloak, which this machine does not have: bash answers 127.
    const STARTED = 127;
    const names = [...(/^required=\(\n([^)]*)\)/m.exec(read("docker-entrypoint.sh"))?.[1] ?? "").matchAll(/\S+/g)].map(([name]) => name);
    const relay = (): NodeJS.ProcessEnv => ({
      PATH: process.env["PATH"],
      ...Object.fromEntries(names.map((name) => [name, "set"])),
      SMTP_PORT: "587",
      SMTP_FROM: "no-reply@chance.example",
      SMTP_SSL: "false",
      SMTP_STARTTLS: "true",
      SMTP_AUTH: "true",
      PLATFORM_ADMIN_EMAIL: "platform-admin@chance.example",
    });

    it("reads the settings it requires from one list", () => {
      expect(names).toEqual(expect.arrayContaining(REALM_PLACEHOLDERS));
      expect(names).toContain("KC_HOSTNAME");
    });

    it.each<[string, NodeJS.ProcessEnv]>([
      ["a relay with a login over STARTTLS", {}],
      ["a relay with a login over TLS", { SMTP_PORT: "465", SMTP_SSL: "true", SMTP_STARTTLS: "false" }],
      ["the local mail catcher, plain and without a login", { SMTP_PORT: "1025", SMTP_FROM: "no-reply@chance.localhost", SMTP_STARTTLS: "false", SMTP_AUTH: "false" }],
      ["the highest port", { SMTP_PORT: "65535" }],
      ["the platform admin's name of the chart", { PLATFORM_ADMIN_USERNAME: "platform-admin" }],
      ["a platform admin's name with a dot", { PLATFORM_ADMIN_USERNAME: "ana.kovac" }],
    ])("starts with %s", (_name, change) => {
      const result = start({ ...relay(), ...change });
      expect(result.status, result.stderr).toBe(STARTED);
    });

    it.each<[string, NodeJS.ProcessEnv, RegExp]>([
      ["an empty host", { SMTP_HOST: "" }, /^identity: missing settings: SMTP_HOST$/m],
      ["no password, even where no login is sent", { SMTP_AUTH: "false", SMTP_STARTTLS: "false", SMTP_PASSWORD: undefined }, /^identity: missing settings: SMTP_PASSWORD$/m],
      ["two missing settings, both named", { SMTP_USER: "", SMTP_PASSWORD: "" }, /^identity: missing settings: SMTP_USER SMTP_PASSWORD$/m],
      ["yes for a switch", { SMTP_STARTTLS: "yes" }, /^identity: SMTP_STARTTLS must be true or false$/m],
      ["TRUE for a switch", { SMTP_AUTH: "TRUE" }, /^identity: SMTP_AUTH must be true or false$/m],
      ["a service name as the port", { SMTP_PORT: "smtp" }, /^identity: SMTP_PORT must be a port from 1 to 65535$/m],
      ["port 0", { SMTP_PORT: "0" }, /SMTP_PORT must be a port/],
      ["port 65536", { SMTP_PORT: "65536" }, /SMTP_PORT must be a port/],
      ["a name as the sender", { SMTP_FROM: "Chance" }, /^identity: SMTP_FROM must be an address alone/m],
      ["a sender without a domain", { SMTP_FROM: "no-reply@" }, /SMTP_FROM must be an address alone/],
      ["a sender with a display name", { SMTP_FROM: "Chance <no-reply@chance.example>" }, /SMTP_FROM must be an address alone/],
      ["a login over a plain connection", { SMTP_STARTTLS: "false" }, /^identity: SMTP_AUTH=true needs SMTP_SSL=true or SMTP_STARTTLS=true$/m],
      ["TLS and STARTTLS at once", { SMTP_SSL: "true" }, /^identity: SMTP_SSL and SMTP_STARTTLS are both true: choose one$/m],
      ["no address for the platform admin", { PLATFORM_ADMIN_EMAIL: "" }, /^identity: missing settings: PLATFORM_ADMIN_EMAIL$/m],
      ["a name as the platform admin's address", { PLATFORM_ADMIN_EMAIL: "Platform Admin" }, /^identity: PLATFORM_ADMIN_EMAIL must be an address alone/m],
      ["a platform admin's address without a domain", { PLATFORM_ADMIN_EMAIL: "platform-admin@" }, /PLATFORM_ADMIN_EMAIL must be an address alone/],
      ["a platform admin's address with a display name", { PLATFORM_ADMIN_EMAIL: "Admin <platform-admin@chance.example>" }, /PLATFORM_ADMIN_EMAIL must be an address alone/],
      [
        "an address as the platform admin's name",
        { PLATFORM_ADMIN_USERNAME: "platform-admin@chance.example" },
        /^identity: PLATFORM_ADMIN_USERNAME must be a name without @, such as platform-admin$/m,
      ],
      ["an @ at the end of the platform admin's name", { PLATFORM_ADMIN_USERNAME: "platform-admin@" }, /PLATFORM_ADMIN_USERNAME must be a name without @/],
      ["an @ alone as the platform admin's name", { PLATFORM_ADMIN_USERNAME: "@" }, /PLATFORM_ADMIN_USERNAME must be a name without @/],
      ["no Google client id", { GOOGLE_CLIENT_ID: "" }, /^identity: missing settings: GOOGLE_CLIENT_ID$/m],
      ["no Google client secret", { GOOGLE_CLIENT_SECRET: undefined }, /^identity: missing settings: GOOGLE_CLIENT_SECRET$/m],
      ["neither half of the Google client", { GOOGLE_CLIENT_ID: undefined, GOOGLE_CLIENT_SECRET: "" }, /^identity: missing settings: GOOGLE_CLIENT_ID GOOGLE_CLIENT_SECRET$/m],
      // What the prod chart renders when the pipeline did not fill in the public host.
      ["an empty public address (KC_HOSTNAME)", { KC_HOSTNAME: "" }, /^identity: missing settings: KC_HOSTNAME$/m],
      ["an empty web address (CHANCE_WEB_URL)", { CHANCE_WEB_URL: "" }, /^identity: missing settings: CHANCE_WEB_URL$/m],
      ["both public addresses empty", { KC_HOSTNAME: "", CHANCE_WEB_URL: "" }, /^identity: missing settings: KC_HOSTNAME CHANCE_WEB_URL$/m],
    ])("refuses %s", (_name, change, message) => {
      const result = start({ ...relay(), ...change });
      expect(result.status).toBe(64);
      expect(result.stderr).toMatch(message);
      expect(result.stdout).toBe("");
    });
  });

  it("gets its public addresses from the pipeline: empty in the prod values, built from the public host by the workflow", () => {
    const prod = read("helm/values-prod.yaml");
    const workflow = read(".github/workflows/ci-cd.yml");
    expect(workflow).toMatch(/^ {6}public-host: \$\{\{ vars\.PUBLIC_HOST \}\}$/m);
    for (const key of ["KC_HOSTNAME", "CHANCE_WEB_URL"]) {
      expect(prod, key).toMatch(new RegExp(`^ {2}${key}: ""$`, "m"));
      expect(workflow, key).toMatch(new RegExp(`^ {8}env\\.${key}=https://\\{host\\}$`, "m"));
    }
  });

  it("serves Prometheus metrics on the management port only: built in, annotated, admitted for monitoring, not in the Service", () => {
    const dockerfile = read("Dockerfile");
    // Once per stage: the runtime stage has to repeat what the build stage baked in.
    for (const option of ["KC_METRICS_ENABLED=true", "KC_HTTP_METRICS_HISTOGRAMS_ENABLED=true"]) {
      expect(dockerfile.split(option), option).toHaveLength(3);
    }
    const deployment = read("helm/templates/deployment.yaml");
    expect(deployment).toMatch(/^\s+prometheus\.io\/scrape: "true"$/m);
    expect(deployment).toMatch(/^\s+prometheus\.io\/port: "9000"$/m);
    expect(deployment).toMatch(/^\s+prometheus\.io\/path: \/metrics$/m);
    expect(deployment).toMatch(/- name: management\n\s+containerPort: 9000\n/);

    const policy = read("helm/templates/networkpolicy.yaml");
    const [incoming = ""] = policy.split(/^ {2}egress:$/m);
    const rules = incoming.split(/^ {4}- from:$/m).slice(1);
    expect(rules).toHaveLength(2);
    expect(rules[0]).toMatch(/- port: http\n/);
    expect(rules[0]).not.toMatch(/management/);
    expect(rules[1]).toMatch(/kubernetes\.io\/metadata\.name: \{\{ \.Values\.networkPolicy\.metrics\.namespace \| quote \}\}/);
    expect(rules[1]).toMatch(/- port: management\n/);
    expect(rules[1]).not.toMatch(/podSelector|- port: http/);
    expect(read("helm/values.yaml")).toMatch(/^ {2}metrics:\n {4}namespace: monitoring$/m);

    expect(read("helm/templates/service.yaml").match(/^\s+- name: \S+$/gm)).toEqual(["    - name: http"]);
    const schema = JSON.parse(read("helm/values.schema.json")) as Json;
    const taken = new RegExp(schema["properties"]["podAnnotations"]["propertyNames"]["not"]["pattern"] as string);
    expect(taken.test("prometheus.io/port")).toBe(true);
    expect(taken.test("example.com/team")).toBe(false);
  });

  it("pins the Keycloak base image by digest and imports the realm on start", () => {
    const dockerfile = read("Dockerfile");
    const bases = [...dockerfile.matchAll(/^FROM (\S+)/gm)].map((match) => match[1] ?? "");
    expect(bases.length).toBeGreaterThan(0);
    for (const base of bases) expect(base).toMatch(/^quay\.io\/keycloak\/keycloak:\d+\.\d+\.\d+@sha256:[0-9a-f]{64}$/);
    expect(dockerfile).toContain("realm/chance-realm.json /opt/keycloak/data/import/");
    expect(dockerfile).toMatch(/CMD \["start", "--optimized", "--import-realm"\]/);
  });

  it("holds the login theme the realm names: the organization picker, a ticked box that signs the other devices out and three messages", () => {
    const login = `themes/${LOGIN_THEME}/login`;
    expect(readdirSync(new URL(`../${login}`, import.meta.url)).filter((file) => file.endsWith(".ftl")).sort()).toEqual(["password-commons.ftl", "select-organization.ftl"]);
    // Keycloak's pages call the macro by this name, and its required actions read the box by its own.
    expect(read(`${login}/password-commons.ftl`)).toMatch(/<#macro logoutOtherSessions>\s*<@field\.checkbox name="logout-sessions" [^>]*value=true \/>/);
    expect(realm()["loginTheme"]).toBe(LOGIN_THEME);
    expect(read("Dockerfile")).toMatch(/^COPY --chown=1000:0 themes\/ \/opt\/keycloak\/themes\/$/m);
    expect(read(".dockerignore")).toMatch(/^!themes\/$/m);
    const properties = read(`${login}/theme.properties`);
    expect(properties).toMatch(/^parent=keycloak\.v2$/m);

    const picker = read(`${login}/select-organization.ftl`);
    // Keycloak's organization step reads the button's name and value back.
    expect(picker).toContain('name="kc.org" value="${organization.alias!}"');
    // The two attributes the tenants service writes; without them the tenant id shows.
    expect(picker).toContain("(organization.attributes.displayName)![]");
    expect(picker).toContain('((organization.attributes.status)![])?seq_contains("suspended")');
    expect(picker).toContain("<#else>${organization.name!}</#if>");
    // An unset property renders as nothing and would leave a suspended organization looking like the others.
    expect(picker).toContain("${properties.kcOrganizationSuspendedClass!}");
    expect(properties).toMatch(/^kcOrganizationSuspendedClass=\S+$/m);
    // Tenant names are user input.
    expect(picker).not.toContain("no_esc");
    // A suspended organization is marked, never switched off (ADR-066).
    expect(picker).not.toMatch(/\bdisabled\b|aria-disabled|DisabledClass/);
    const messages = read(`${login}/messages/messages_en.properties`);
    for (const key of ["organizationSelectTitle", "organizationSuspended"]) {
      expect(picker, key).toContain(`msg("${key}")`);
      expect(messages, key).toMatch(new RegExp(`^${key}=\\S`, "m"));
    }
    // Keycloak's own text speaks of an ID token and sends the person to an administrator.
    expect(messages).toMatch(/^federatedIdentityUnmatchedEssentialClaimMessage=.*e-mail address/m);
  });

  it("runs on a read-only file system with a tmp folder of its own, under compose and in the chart", () => {
    const compose = read("compose.yaml");
    expect(read("Dockerfile")).toMatch(/^USER 1000$/m);
    expect(compose).toMatch(/^ {4}read_only: true$/m);
    // Owned by the user of the image: Keycloak keeps the gzip copies of theme resources there.
    expect(compose).toMatch(/^ {6}- \/opt\/keycloak\/data\/tmp:uid=1000,gid=0,mode=0770$/m);
    const deployment = read("helm/templates/deployment.yaml");
    expect(deployment).toMatch(/- name: keycloak-tmp\n\s+mountPath: \/opt\/keycloak\/data\/tmp\n/);
    expect(deployment).toMatch(/- name: keycloak-tmp\n\s+emptyDir:/);
  });
});
