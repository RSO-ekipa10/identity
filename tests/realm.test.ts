import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  PLATFORM_ADMIN,
  REALM_PLACEHOLDERS,
  RESET_CREDENTIALS_FLOW,
  SMTP_SETTINGS,
  TOKEN_CLIENTS,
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
    ["TLS not required", (r) => (r["sslRequired"] = "none"), /sslRequired/],
    ["no brute-force protection", (r) => (r["bruteForceProtected"] = false), /brute-force/],
    ["short passwords", (r) => (r["passwordPolicy"] = "length(8)"), /12 characters/],
    ["long-lived tokens", (r) => (r["accessTokenLifespan"] = 3600), /15 minutes/],
    ["a missing role", (r) => (r["roles"]["realm"] = r["roles"]["realm"].filter((x: Json) => x["name"] !== "platform-admin")), /"platform-admin" is missing/],
    ["a retired role as a default role", (r) => (r["defaultRole"] = { name: "default-roles-chance", composites: { realm: ["offline_access", "trader"] } }), /realm role "trader" is a default role/],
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

describe("e-mail verification", () => {
  const smtp = (r: Json): Json => r["smtpServer"];

  it("is on, and the mail server takes every setting from the environment", () => {
    const r: Json = realm();
    expect(r["verifyEmail"]).toBe(true);
    for (const [key, setting] of Object.entries(SMTP_SETTINGS)) {
      expect(smtp(r)[key], key).toBe(`\${${setting}}`);
      expect(REALM_PLACEHOLDERS, setting).toContain(setting);
    }
    expect(Object.keys(smtp(r)).sort()).toEqual([...Object.keys(SMTP_SETTINGS), "fromDisplayName"].sort());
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
    ["another key, even with a placeholder", (r) => (smtp(r)["replyTo"] = "${SMTP_FROM}"), /^smtpServer\.replyTo is not allowed \(only host, .*fromDisplayName\)$/],
  ];

  it.each(weakened)("the check refuses %s", (_name, change, expected) => expectProblem(change, expected));

  it("calls a literal host a leak, another setting's placeholder only wrong", () => {
    expect(mutated((r) => (smtp(r)["host"] = "${SMTP_FROM}"))).toContain("smtpServer.host must be the placeholder ${SMTP_HOST}");
  });
});

describe("password reset", () => {
  it("is on, and the flow behind it is Keycloak's own", () => {
    const r: Json = realm();
    expect(r["registrationAllowed"]).toBe(true);
    expect(r["resetPasswordAllowed"]).toBe(true);
    expect(r["resetCredentialsFlow"]).toBeUndefined();
    expect(JSON.stringify(r)).not.toContain(`"alias":"${RESET_CREDENTIALS_FLOW}"`);
  });

  const weakened: Weakening[] = [
    ["the reset switched off", (r) => (r["resetPasswordAllowed"] = false), /^resetPasswordAllowed must be true while people sign up themselves/],
    ["the reset left out", (r) => delete r["resetPasswordAllowed"], /^resetPasswordAllowed must be true/],
    ["the reset as the string \"true\"", (r) => (r["resetPasswordAllowed"] = "true"), /^resetPasswordAllowed must be true/],
    ["another flow bound for the reset", (r) => (r["resetCredentialsFlow"] = "browser"), /^resetCredentialsFlow must be Keycloak's "reset credentials" or left out \(has: browser\)$/],
    ["a flow bound that is not even a name", (r) => (r["resetCredentialsFlow"] = { alias: "browser" }), /^resetCredentialsFlow must be .* \(has: \{"alias":"browser"\}\)$/],
    [
      "a reset flow of the file's own under Keycloak's name",
      (r) => (r["authenticationFlows"] = [{ alias: RESET_CREDENTIALS_FLOW, providerId: "basic-flow", topLevel: true, builtIn: false, authenticationExecutions: [] }]),
      /^authentication flow "reset credentials": must not be defined in the file/,
    ],
  ];

  it.each(weakened)("the check refuses %s", (_name, change, expected) => expectProblem(change, expected));

  it("takes the built-in flow named in the file as well", () => {
    expect(mutated((r) => (r["resetCredentialsFlow"] = RESET_CREDENTIALS_FLOW))).toEqual([]);
  });

  it("asks for nothing while nobody can sign up", () => {
    const closed = mutated((r) => {
      r["registrationAllowed"] = false;
      r["resetPasswordAllowed"] = false;
      r["resetCredentialsFlow"] = "browser";
    });
    expect(closed).toEqual([]);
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
    for (const name of REALM_PLACEHOLDERS.filter((placeholder) => /SECRET|PASSWORD/.test(placeholder))) {
      expect(compose, name).toMatch(new RegExp(`^\\s+${name}: \\S+ # hooks:allow local development only$`, "m"));
      expect(notInConfigMap, name).toContain(name);
      expect(read("helm/values.yaml"), name).toContain(name);
    }
  });

  describe("its entrypoint checks the mail settings before Keycloak starts", () => {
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
    ])("refuses %s", (_name, change, message) => {
      const result = start({ ...relay(), ...change });
      expect(result.status).toBe(64);
      expect(result.stderr).toMatch(message);
      expect(result.stdout).toBe("");
    });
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
    const rules = policy.split(/^ {4}- from:$/m).slice(1);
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
});
