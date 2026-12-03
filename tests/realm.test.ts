import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { REALM_PLACEHOLDERS, checkRealm, placeholdersIn } from "../src/realm-check.js";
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
  const cases: [string, (r: Json) => void, RegExp][] = [
    ["organizations off", (r) => (r["organizationsEnabled"] = false), /organizations must be on/],
    ["TLS not required", (r) => (r["sslRequired"] = "none"), /sslRequired/],
    ["no brute-force protection", (r) => (r["bruteForceProtected"] = false), /brute-force/],
    ["short passwords", (r) => (r["passwordPolicy"] = "length(8)"), /12 characters/],
    ["long-lived tokens", (r) => (r["accessTokenLifespan"] = 3600), /15 minutes/],
    ["a missing role", (r) => (r["roles"]["realm"] = r["roles"]["realm"].filter((x: Json) => x["name"] !== "platform-admin")), /"platform-admin" is missing/],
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
    ["no audience", (r) => (clientOf(r, "web")["protocolMappers"] = []), /audience mapper/],
    ["offline tokens for the web client", (r) => clientOf(r, "web")["optionalClientScopes"].push("offline_access"), /"offline_access" is not allowed/],
    ["offline tokens by default for the web client", (r) => clientOf(r, "web")["defaultClientScopes"].push("offline_access"), /"offline_access" is not allowed/],
    ["no admin API scope for the service account", (r) => (clientOf(r, "tenants")["defaultClientScopes"] = ["basic", "roles"]), /kc-admin-api" is missing/],
    ["profile data in the service token", (r) => clientOf(r, "tenants")["defaultClientScopes"].push("profile"), /only basic, roles and kc-admin-api/],
    ["a literal client secret", (r) => (clientOf(r, "tenants")["secret"] = "hunter2hunter2"), /placeholder/],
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
    ["a literal password", (r) => (r["users"][1]["credentials"][0]["value"] = "Secret-password-1"), /credential value/],
    ["a permanent imported password", (r) => (r["users"][1]["credentials"][0]["temporary"] = false), /temporary/],
    ["no forced password change", (r) => delete r["users"][1]["requiredActions"], /UPDATE_PASSWORD/],
    ["a second platform admin", (r) => r["users"].push({ username: "x", realmRoles: ["platform-admin"] }), /exactly one platform admin/],
    ["an undocumented placeholder", (r) => (r["displayName"] = "${SOMETHING_NEW}"), /SOMETHING_NEW is not in REALM_PLACEHOLDERS/],
    ["a missing web client", (r) => (r["clients"] = r["clients"].filter((c: Json) => c["clientId"] !== "web")), /client "web" is missing/],
  ];

  it.each(cases)("%s", (_name, change, expected) => {
    const problems = mutated(change);
    expect(problems.some((problem) => expected.test(problem)), problems.join("\n")).toBe(true);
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
    for (const name of REALM_PLACEHOLDERS.filter((placeholder) => /SECRET|PASSWORD/.test(placeholder))) {
      expect(compose, name).toMatch(new RegExp(`^\\s+${name}: \\S+ # hooks:allow local development only$`, "m"));
      expect(notInConfigMap, name).toContain(name);
      expect(read("helm/values.yaml"), name).toContain(name);
    }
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
