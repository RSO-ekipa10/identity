import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { DockerComposeEnvironment, Wait } from "testcontainers";
import type { StartedDockerComposeEnvironment } from "testcontainers";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

// Starts compose.yaml (the image built from the Dockerfile, with its database and the mail catcher) and checks what
// the services rely on.
// The secrets are the local development values of compose.yaml.
const ROOT = new URL("../../", import.meta.url).pathname;
const BASE = "http://localhost:8081";
const MANAGEMENT = "http://localhost:9001";
const ADMIN = `${BASE}/admin/realms/chance`;
const MAILPIT = "http://localhost:8025/api/v1";
const LOCAL = {
  tenantsSecret: "tenants-local-secret",
  paymentsSecret: "payments-local-secret",
  marketMakerSecret: "market-maker-local-secret",
  marketsSecret: "markets-local-secret",
  tenantsMarketsSecret: "tenants-markets-local-secret",
  admin: "admin",
  adminPassword: "admin-local-only",
}; // hooks:allow local development values

type Json = Record<string, any>;

let environment: StartedDockerComposeEnvironment | undefined;

async function tokenFor(realm: string, form: Record<string, string>): Promise<string> {
  const response = await fetch(`${BASE}/realms/${realm}/protocol/openid-connect/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(form),
  });
  const body = (await response.json()) as Json;
  if (!response.ok) throw new Error(`no token from ${realm}: ${response.status} ${JSON.stringify(body)}`);
  return body["access_token"] as string;
}

/** What the tenants service gets with its client credentials. */
const tenantsToken = () => tokenFor("chance", { grant_type: "client_credentials", client_id: "tenants", client_secret: LOCAL.tenantsSecret });
/** What the payments service gets with its client credentials. */
const paymentsToken = () => tokenFor("chance", { grant_type: "client_credentials", client_id: "payments", client_secret: LOCAL.paymentsSecret });
/** Keycloak's own admin, to set up what the test needs. */
const masterToken = () =>
  tokenFor("master", { grant_type: "password", client_id: "admin-cli", username: LOCAL.admin, password: LOCAL.adminPassword });

/** A call of the Admin REST API (a path below the realm, or a full URL). */
async function api(token: string, method: string, path: string, body?: unknown) {
  const response = await fetch(path.startsWith("http") ? path : `${ADMIN}${path}`, {
    method,
    headers: { authorization: `Bearer ${token}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const text = await response.text();
  return { status: response.status, location: response.headers.get("location"), json: text ? (JSON.parse(text) as unknown) : null };
}

/** The payload of a JWT, unverified: Keycloak signed it a moment ago. */
const claims = (jwt: string): Json => JSON.parse(Buffer.from(jwt.split(".")[1] ?? "", "base64url").toString("utf8")) as Json;

/** A verified user with a password; returns its id. */
async function createUser(admin: string, username: string): Promise<string> {
  const created = await api(admin, "POST", "/users", {
    username,
    email: `${username}@example.com`,
    firstName: "Test",
    lastName: "User",
    enabled: true,
    emailVerified: true,
    credentials: [{ type: "password", value: "Integration-test-1", temporary: false }],
  });
  expect(created.status).toBe(201);
  return created.location?.split("/").at(-1) ?? "";
}

/** Creates the organization of a tenant as the tenants service does (alias = tenant id) and returns its id. */
async function createOrganization(tenants: string, tenantId: string): Promise<string> {
  expect((await api(tenants, "POST", "/organizations", { name: tenantId, alias: tenantId, description: "Acme", enabled: true })).status).toBe(201);
  const found = (await api(tenants, "GET", `/organizations?search=${tenantId}&exact=true`)).json as Json[];
  expect(found).toHaveLength(1);
  return found[0]?.["id"] as string;
}

/** Creates one of the organization's role groups and returns its id. */
async function createGroup(tenants: string, organizationId: string, name: string): Promise<string> {
  const created = await api(tenants, "POST", `/organizations/${organizationId}/groups`, { name });
  expect(created.status, name).toBe(201);
  return created.location?.split("/").at(-1) ?? "";
}

/** The mails Mailpit holds for an address, newest first; it stores a mail a moment after Keycloak hands it over. */
async function mailsTo(address: string): Promise<Json[]> {
  for (let attempt = 0; attempt < 20; attempt += 1) {
    const found = (await (await fetch(`${MAILPIT}/search?query=${encodeURIComponent(`to:"${address}"`)}`)).json()) as Json;
    if ((found["messages"] as Json[]).length > 0) return found["messages"] as Json[];
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  return [];
}

/** Keycloak's sign-up page as the web app opens it (prompt=create), with the cookies that tie the form to it. */
async function signUpForm(): Promise<{ status: number; html: string; cookies: string }> {
  const query = new URLSearchParams({
    client_id: "web",
    response_type: "code",
    scope: "openid",
    redirect_uri: "http://localhost:5173/auth/callback",
    code_challenge: "integration-test-challenge-0123456789-abcdefghij",
    code_challenge_method: "S256",
    prompt: "create",
  });
  const page = await fetch(`${BASE}/realms/chance/protocol/openid-connect/auth?${query.toString()}`);
  const cookies = page.headers.getSetCookie().map((cookie) => cookie.split(";")[0]);
  return { status: page.status, html: await page.text(), cookies: cookies.join("; ") };
}

beforeAll(async () => {
  environment = await new DockerComposeEnvironment(ROOT, "compose.yaml")
    .withBuild()
    .withWaitStrategy("keycloak-1", Wait.forHttp("/health/ready", 9000).forStatusCode(200).withStartupTimeout(300_000))
    .up();
});

afterAll(async () => {
  await environment?.down({ removeVolumes: true });
});

describe("the imported realm", () => {
  it("publishes the issuer and the signing keys the services expect", async () => {
    const discovery = (await (await fetch(`${BASE}/realms/chance/.well-known/openid-configuration`)).json()) as Json;
    expect(discovery["issuer"]).toBe(`${BASE}/realms/chance`);
    const jwks = (await (await fetch(discovery["jwks_uri"] as string)).json()) as Json;
    expect((jwks["keys"] as Json[]).some((key) => key["use"] === "sig" && key["kty"] === "RSA")).toBe(true);
  });

  it("answers health on the management port and nowhere else", async () => {
    expect((await fetch(`${MANAGEMENT}/health/ready`)).status).toBe(200);
    expect((await fetch(`${BASE}/health/ready`)).status).toBe(404);
  });

  it("serves its metrics for Prometheus on the management port and nowhere else, with request histograms", async () => {
    // One request first: the request series exist only once something was served.
    await fetch(`${BASE}/realms/chance/.well-known/openid-configuration`);
    const metrics = await fetch(`${MANAGEMENT}/metrics`);
    expect(metrics.status).toBe(200);
    const text = await metrics.text();
    expect(text).toMatch(/^# HELP /m);
    expect(text).toMatch(/^http_server_requests_seconds_bucket\{/m);
    expect((await fetch(`${BASE}/metrics`)).status).toBe(404);
  });

  it("imports the first platform admin complete, with only its temporary password left to change", async () => {
    const admin = await masterToken();
    const [user] = (await api(admin, "GET", "/users?username=platform-admin&exact=true")).json as Json[];
    expect(user).toMatchObject({
      email: "platform-admin@chance.localhost",
      emailVerified: true,
      firstName: "Platform",
      lastName: "Admin",
      enabled: true,
      requiredActions: ["UPDATE_PASSWORD"],
    });
    const credentials = (await api(admin, "GET", `/users/${user?.["id"]}/credentials`)).json as Json[];
    expect(credentials.map((credential) => credential["type"])).toEqual(["password"]);
    const roles = (await api(admin, "GET", `/users/${user?.["id"]}/role-mappings/realm`)).json as Json[];
    expect(roles.map((role) => role["name"])).toContain("platform-admin");
  });

  it("has the placeholders filled in, also where they are part of a longer value", async () => {
    const [web] = (await api(await masterToken(), "GET", "/clients?clientId=web")).json as Json[];
    expect(web).toMatchObject({ publicClient: true, redirectUris: ["http://localhost:5173/*"], webOrigins: ["http://localhost:5173"] });
    expect(web?.["attributes"]).toMatchObject({ "pkce.code.challenge.method": "S256", "post.logout.redirect.uris": "http://localhost:5173/*" });
  });
});

describe("e-mail verification", () => {
  it("is on, with the mail server of compose.yaml and its password hidden from the admin API", async () => {
    const realm = (await api(await masterToken(), "GET", "")).json as Json;
    expect(realm["verifyEmail"]).toBe(true);
    expect(realm["smtpServer"]).toMatchObject({
      host: "mailpit",
      port: "1025",
      from: "no-reply@chance.localhost",
      fromDisplayName: "Chance",
      ssl: "false",
      starttls: "false",
      auth: "false",
      user: "mailpit-local",
    });
    expect(realm["smtpServer"]["password"]).not.toContain("mailpit");
  });

  it("mails a new address a link into the realm, which the mail catcher keeps", async () => {
    const admin = await masterToken();
    const address = `signup-${randomUUID().slice(0, 8)}@example.com`;
    const created = await api(admin, "POST", "/users", { username: address.split("@")[0], email: address, enabled: true, emailVerified: false });
    expect(created.status).toBe(201);
    const userId = created.location?.split("/").at(-1) ?? "";
    expect((await api(admin, "PUT", `/users/${userId}/send-verify-email`)).status).toBe(204);

    const [mail] = await mailsTo(address);
    expect(mail, "no mail arrived").toBeDefined();
    expect(mail?.["From"]).toMatchObject({ Name: "Chance", Address: "no-reply@chance.localhost" });
    const message = (await (await fetch(`${MAILPIT}/message/${mail?.["ID"]}`)).json()) as Json;
    expect(message["Text"]).toContain(`${BASE}/realms/chance/login-actions/action-token?key=`);

    // The mail alone proves nothing: the address counts only once the link is followed.
    expect(((await api(admin, "GET", `/users/${userId}`)).json as Json)["emailVerified"]).toBe(false);
  });

  it("opens the sign-up form for the web app, without a password field while the address is unproven", async () => {
    const { status, html } = await signUpForm();
    expect(status).toBe(200);
    expect(html).toMatch(/id="email"/);
    // With verifyEmail on, Keycloak asks for the password after the mailed link, not on this form.
    expect(html).not.toMatch(/id="password"/);
  });

  it("signs a person up through that form: the mail goes out, and the account has no password until its link", async () => {
    const { html, cookies } = await signUpForm();
    const action = /id="kc-register-form"[^>]*\saction="([^"]+)"/.exec(html)?.[1]?.replaceAll("&amp;", "&") ?? "";
    const name = `dana-${randomUUID().slice(0, 8)}`;
    const sent = await fetch(action, {
      method: "POST",
      redirect: "manual",
      headers: { cookie: cookies, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ username: name, email: `${name}@example.com`, firstName: "Dana", lastName: "Zupan" }),
    });
    expect(sent.status).toBe(302);
    // Keycloak sends the mail when it shows the page that asks for the link, so the browser's next step is part of it.
    const session = [cookies, ...sent.headers.getSetCookie().map((cookie) => cookie.split(";")[0])].join("; ");
    const waiting = await fetch(sent.headers.get("location") ?? "", { headers: { cookie: session } });
    expect(await waiting.text()).toMatch(/verify your email/i);

    const admin = await masterToken();
    const [user] = (await api(admin, "GET", `/users?username=${name}&exact=true`)).json as Json[];
    expect(user).toMatchObject({ username: name, email: `${name}@example.com`, emailVerified: false, enabled: true });
    expect(user?.["requiredActions"]).toContain("UPDATE_PASSWORD");
    expect((await api(admin, "GET", `/users/${user?.["id"]}/credentials`)).json).toEqual([]);
    expect(await mailsTo(`${name}@example.com`)).toHaveLength(1);
  });
});

describe("the tenants service account", () => {
  it("can do what the tenants service does", async () => {
    const tenants = await tenantsToken();
    const userId = await createUser(await masterToken(), `member-${randomUUID().slice(0, 8)}`);
    const organizationId = await createOrganization(tenants, randomUUID());

    // A member is added once; the repeat answers 409, which the service takes as done.
    const members = `/organizations/${organizationId}/members`;
    expect((await api(tenants, "POST", members, userId)).status).toBe(201);
    expect((await api(tenants, "POST", members, userId)).status).toBe(409);

    // The two role groups; a second one of a name answers 409, which the service takes as done.
    const trader = await createGroup(tenants, organizationId, "trader");
    const admin = await createGroup(tenants, organizationId, "tenant-admin");
    expect((await api(tenants, "POST", `/organizations/${organizationId}/groups`, { name: "trader" })).status).toBe(409);

    // A role change as the service makes it: into the new group first, then out of the old one. Joining twice answers
    // 409 and leaving a group the user is not in 400, which is why the service reads the member's groups first.
    const member = (groupId: string) => `/organizations/${organizationId}/groups/${groupId}/members/${userId}`;
    const held = async () => ((await api(tenants, "GET", `${members}/${userId}/groups`)).json as Json[]).map((group) => group["id"] as string);
    expect((await api(tenants, "PUT", member(trader))).status).toBe(204);
    expect((await api(tenants, "PUT", member(trader))).status).toBe(409);
    expect((await api(tenants, "PUT", member(admin))).status).toBe(204);
    expect((await api(tenants, "DELETE", member(trader))).status).toBe(204);
    expect(await held()).toEqual([admin]);
    expect((await api(tenants, "DELETE", member(trader))).status).toBe(400);

    // The service never removes a member; the account may, which also tidies up.
    expect((await api(tenants, "DELETE", `${members}/${userId}`)).status).toBe(204);
  });

  it("can neither change the realm nor reach another one", async () => {
    const tenants = await tenantsToken();
    expect((await api(tenants, "POST", "/roles", { name: `extra-${randomUUID()}` })).status).toBe(403);
    expect((await api(tenants, "POST", "/clients", { clientId: `extra-${randomUUID()}` })).status).toBe(403);
    expect([401, 403]).toContain((await api(tenants, "GET", `${BASE}/admin/realms/master/users`)).status);
  });
});

describe("the payments service account", () => {
  it("gets a token by client credentials with the audience chance and nothing that grants rights", async () => {
    const token = claims(await paymentsToken());

    expect(token).toMatchObject({ iss: `${BASE}/realms/chance`, azp: "payments" });
    expect([token["aud"]].flat()).toContain("chance");
    // No role of ours and no admin right: trading tells it apart from a user and from the tenants account.
    const roles = (token["realm_access"]?.["roles"] ?? []) as string[];
    for (const role of ["platform-admin", "tenant-admin", "trader"]) expect(roles).not.toContain(role);
    expect(Object.keys(token["resource_access"] ?? {})).not.toContain("realm-management");
    expect(String(token["scope"]).split(" ")).not.toContain("kc-admin-api");
    expect(token["organization"]).toBeUndefined();
  });

  it("is turned away by the Admin REST API, for reading and for writing", async () => {
    const payments = await paymentsToken();
    for (const [method, path, body] of [
      ["GET", "/organizations"],
      ["GET", "/users"],
      ["GET", "/roles/trader"],
      ["POST", "/roles", { name: `extra-${randomUUID()}` }],
      ["GET", `${BASE}/admin/realms/master/users`],
    ] as const) {
      expect([401, 403], `${method} ${path}`).toContain((await api(payments, method, path, body)).status);
    }
  });

  it("gets no token with a wrong secret, and none for a user's password", async () => {
    const request = (form: Record<string, string>) =>
      fetch(`${BASE}/realms/chance/protocol/openid-connect/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams(form),
      });
    expect((await request({ grant_type: "client_credentials", client_id: "payments", client_secret: "not-the-secret" })).status).toBe(401);
    const password = await request({
      grant_type: "password",
      client_id: "payments",
      client_secret: LOCAL.paymentsSecret,
      username: "platform-admin",
      password: "anything",
    });
    expect(password.ok).toBe(false);
  });
});

describe("the market-maker, markets and tenants-markets service accounts", () => {
  it.each([
    ["market-maker", LOCAL.marketMakerSecret],
    ["markets", LOCAL.marketsSecret],
    ["tenants-markets", LOCAL.tenantsMarketsSecret],
  ])("%s gets a token with the audience chance, no role of ours and no admin right", async (clientId, secret) => {
    const raw = await tokenFor("chance", { grant_type: "client_credentials", client_id: clientId, client_secret: secret });
    const token = claims(raw);
    // The callee tells these apart by azp: trading admits markets and the market maker, markets admits tenants-markets.
    expect(token["azp"]).toBe(clientId);
    expect([token["aud"]].flat()).toContain("chance");
    const roles = (token["realm_access"]?.["roles"] ?? []) as string[];
    for (const role of ["platform-admin", "tenant-admin", "trader"]) expect(roles).not.toContain(role);
    expect(Object.keys(token["resource_access"] ?? {})).not.toContain("realm-management");
    expect(token["organization"]).toBeUndefined();
    expect([401, 403]).toContain((await api(raw, "GET", "/organizations")).status);
  });

  it("leaves the audience chance out of the tenants token, so no service accepts it", async () => {
    expect([claims(await tenantsToken())["aud"]].flat()).not.toContain("chance");
  });
});

describe("a member's access token", () => {
  it("carries the tenant, the member's group there and the audience chance", async () => {
    const admin = await masterToken();
    const tenants = await tenantsToken();
    const tenantId = randomUUID();
    const otherTenant = randomUUID();
    const username = `trader-${tenantId.slice(0, 8)}`;
    const userId = await createUser(admin, username);
    // A trader in one organization and the admin of another: the role of the second must not reach a token for the
    // first, which is what a realm role would do.
    for (const [tenant, group] of [
      [tenantId, "trader"],
      [otherTenant, "tenant-admin"],
    ] as const) {
      const organizationId = await createOrganization(tenants, tenant);
      expect((await api(tenants, "POST", `/organizations/${organizationId}/members`, userId)).status).toBe(201);
      const groupId = await createGroup(tenants, organizationId, group);
      expect((await api(tenants, "PUT", `/organizations/${organizationId}/groups/${groupId}/members/${userId}`)).status).toBe(204);
    }

    // The web client allows the browser login only, so the test signs in through a client of its own with a password
    // login and the web client's scopes and audience mapper.
    const realm = JSON.parse(readFileSync(new URL("../../realm/chance-realm.json", import.meta.url), "utf8")) as Json;
    const web = (realm["clients"] as Json[]).find((client) => client["clientId"] === "web") ?? {};
    const clientId = `it-${tenantId.slice(0, 8)}`;
    const client = await api(admin, "POST", "/clients", {
      clientId,
      publicClient: true,
      standardFlowEnabled: false,
      directAccessGrantsEnabled: true,
      defaultClientScopes: web["defaultClientScopes"],
      protocolMappers: web["protocolMappers"],
    });
    expect(client.status).toBe(201);

    const tokenIn = async (alias: string): Promise<Json> =>
      claims(
        await tokenFor("chance", {
          grant_type: "password",
          client_id: clientId,
          username,
          password: "Integration-test-1",
          scope: `openid chance-organization:${alias}`,
        }),
      );

    const token = await tokenIn(tenantId);
    expect(token["iss"]).toBe(`${BASE}/realms/chance`);
    expect(token["sub"]).toBe(userId);
    expect([token["aud"]].flat()).toContain("chance");
    // The requested organization and no other, with the member's group there; no tenant role among the realm roles.
    expect(token["organization"]).toEqual({ [tenantId]: { groups: ["/trader"] } });
    const realmRoles = (token["realm_access"]?.["roles"] ?? []) as string[];
    for (const role of ["trader", "tenant-admin", "platform-admin"]) expect(realmRoles).not.toContain(role);

    expect((await tokenIn(otherTenant))["organization"]).toEqual({ [otherTenant]: { groups: ["/tenant-admin"] } });
  });
});
