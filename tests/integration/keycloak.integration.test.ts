import { createHash, createHmac, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { DockerComposeEnvironment, Wait } from "testcontainers";
import type { StartedDockerComposeEnvironment } from "testcontainers";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { EMAIL_CHANGE_WARNING, GOOGLE_USERNAME_TEMPLATE, TENANTS_ADMIN_ROLES, VERIFICATION_MAIL_WARNING, VERIFIED_ADDRESS_ONLY } from "../../src/realm-check.js";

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

/** The token endpoint's whole answer: the access token and, for a user, the refresh token. */
async function tokensFor(realm: string, form: Record<string, string>): Promise<Json> {
  const response = await fetch(`${BASE}/realms/${realm}/protocol/openid-connect/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(form),
  });
  const body = (await response.json()) as Json;
  if (!response.ok) throw new Error(`no token from ${realm}: ${response.status} ${JSON.stringify(body)}`);
  return body;
}

const tokenFor = async (realm: string, form: Record<string, string>): Promise<string> => (await tokensFor(realm, form))["access_token"] as string;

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
async function createUser(admin: string, username: string, more: { password?: string; otpSecret?: string } = {}): Promise<string> {
  // A one-time code as an authenticator app would hold it: Keycloak's defaults, the secret as plain text.
  const otp = { type: "otp", secretData: JSON.stringify({ value: more.otpSecret }), credentialData: JSON.stringify({ subType: "totp", digits: 6, period: 30, algorithm: "HmacSHA1" }) };
  const created = await api(admin, "POST", "/users", {
    username,
    email: `${username}@example.com`,
    firstName: "Test",
    lastName: "User",
    enabled: true,
    emailVerified: true,
    credentials: [{ type: "password", value: more.password ?? "Integration-test-1", temporary: false }, ...(more.otpSecret === undefined ? [] : [otp])],
  });
  expect(created.status).toBe(201);
  return created.location?.split("/").at(-1) ?? "";
}

/** The code an authenticator app shows for that secret now (RFC 6238: SHA-1, six digits, 30 seconds). */
function oneTimeCode(secret: string): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const mac = createHmac("sha1", secret).update(counter).digest();
  const offset = (mac.at(-1) ?? 0) & 15;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

/** Creates the organization of a tenant as the tenants service does (alias = tenant id) and returns its id. */
async function createOrganization(tenants: string, tenantId: string, more: Json = {}): Promise<string> {
  expect((await api(tenants, "POST", "/organizations", { name: tenantId, alias: tenantId, description: "Acme", enabled: true, ...more })).status).toBe(201);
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

type Page = { status: number; location: string | null; html: string };
type Browser = (url: string, form?: Record<string, string>) => Promise<Page>;

/**
 * One person's browser: it keeps Keycloak's cookies and stops at every redirect, so a test sees where each one leads.
 * Cookies go by their path, because two realms of one server set cookies of the same name.
 */
function browser(): Browser {
  const jar = new Map<string, { path: string; pair: string }>();
  return async (url, form) => {
    const { pathname } = new URL(url);
    const cookies = [...jar.values()].filter(({ path }) => pathname.startsWith(path)).map(({ pair }) => pair);
    const response = await fetch(url, {
      method: form ? "POST" : "GET",
      redirect: "manual",
      headers: { cookie: cookies.join("; "), ...(form ? { "content-type": "application/x-www-form-urlencoded" } : {}) },
      ...(form ? { body: new URLSearchParams(form) } : {}),
    });
    for (const cookie of response.headers.getSetCookie()) {
      const [pair = "", ...attributes] = cookie.split(";").map((part) => part.trim());
      const name = pair.slice(0, pair.indexOf("="));
      const path = attributes.find((attribute) => /^path=/i.test(attribute))?.slice(5) ?? "/";
      // Keycloak takes a cookie back by setting it empty.
      if (pair.endsWith("=")) jar.delete(`${name} ${path}`);
      else jar.set(`${name} ${path}`, { path, pair });
    }
    return { status: response.status, location: response.headers.get("location"), html: await response.text() };
  };
}

/** Goes on through the redirects that stay on this Keycloak and returns the first page, or the redirect that leaves it. */
async function follow(open: Browser, from: Page): Promise<Page> {
  let page = from;
  for (let hops = 0; hops < 10 && page.status >= 300 && page.status < 400 && (page.location ?? "").startsWith(BASE); hops += 1) {
    page = await open(page.location ?? "");
  }
  return page;
}

/** Where the form of a Keycloak page posts to. */
function formAction(html: string): string {
  const action = /<form[^>]*\saction="([^"]+)"/.exec(html)?.[1];
  if (action === undefined) throw new Error(`no form on the page: ${html.slice(0, 300)}`);
  return action.replaceAll("&amp;", "&");
}

const REDIRECT_URI = "http://localhost:5173/auth/callback";

/** The address a client sends the browser to for a login (authorization code flow). */
const authorizeUrl = (clientId: string, more: Record<string, string> = {}): string =>
  `${BASE}/realms/chance/protocol/openid-connect/auth?${new URLSearchParams({ client_id: clientId, response_type: "code", scope: "openid", redirect_uri: REDIRECT_URI, ...more }).toString()}`;

/** A public client of a test's own that logs in through the browser as the web app does, without its PKCE. */
async function browserClient(clientId: string): Promise<void> {
  const created = await api(await masterToken(), "POST", "/clients", { clientId, publicClient: true, standardFlowEnabled: true, redirectUris: [REDIRECT_URI] });
  expect(created.status).toBe(201);
}

/** The same with the web client's scopes, audience mapper and lack of full scope, so its tokens carry what the web app's do, but no role. */
async function clientLikeWeb(clientId: string, flows: Json = { standardFlowEnabled: true, redirectUris: [REDIRECT_URI] }): Promise<void> {
  const realm = JSON.parse(readFileSync(new URL("../../realm/chance-realm.json", import.meta.url), "utf8")) as Json;
  const web = (realm["clients"] as Json[]).find((client) => client["clientId"] === "web") ?? {};
  const client = { clientId, publicClient: true, ...flows, defaultClientScopes: web["defaultClientScopes"], protocolMappers: web["protocolMappers"], fullScopeAllowed: web["fullScopeAllowed"] };
  expect((await api(await masterToken(), "POST", "/clients", client)).status).toBe(201);
}

/** The scope the web app signs in with; it appends ":<alias>" to ask for one organization. */
const SIGN_IN_SCOPE = "openid profile email chance-organization";

/** Redeems the code of a redirect back to the client. */
function redeem(clientId: string, location: string | null): Promise<Json> {
  const code = new URL(location ?? REDIRECT_URI).searchParams.get("code") ?? "";
  return tokensFor("chance", { grant_type: "authorization_code", client_id: clientId, code, redirect_uri: REDIRECT_URI });
}

/** The aliases of the organizations an access token names. */
const organizationsIn = (tokens: Json): string[] => Object.keys(claims(tokens["access_token"] as string)["organization"] ?? {});

/** The buttons of the organization picker by the alias each submits: the label as served, switched off, marked suspended. */
function pickerButtons(html: string): Record<string, { label: string; disabled: boolean; marked: boolean }> {
  const buttons = [...html.matchAll(/<button([^>]*)>\s*<span class="([^"]*)">([^<]*)<\/span>/g)].filter(([, tag = ""]) => tag.includes('name="kc.org"'));
  return Object.fromEntries(
    buttons.map(([, tag = "", spanClass = "", label = ""]) => [
      /\svalue="([^"]*)"/.exec(tag)?.[1] ?? "",
      { label: label.trim(), disabled: /\s(aria-)?disabled(\s|=|$)/.test(tag), marked: spanClass.split(" ").includes("pf-v5-u-danger-color-100") },
    ]),
  );
}

/** Signs a person in at that address: the user name and the password go to the one page that asks for both. */
async function signIn(open: Browser, url: string, username: string, password: string): Promise<Page> {
  const login = await follow(open, await open(url));
  return follow(open, await open(formAction(login.html), { username, password }));
}

/** Keycloak's sign-up page as the web app opens it (prompt=create). */
function signUpPage(open: Browser): Promise<Page> {
  return open(authorizeUrl("web", { code_challenge: "integration-test-challenge-0123456789-abcdefghij", code_challenge_method: "S256", prompt: "create" }));
}

/**
 * Signs a person up through that page and returns the page that waits for the mailed link, with its address. Keycloak
 * sends the mail when it shows that page, so the redirect after the form is part of the sign-up.
 */
async function signUp(open: Browser, name: string): Promise<Page & { url: string }> {
  const form = await signUpPage(open);
  const sent = await open(formAction(form.html), { username: name, email: `${name}@example.com`, firstName: "Dana", lastName: "Zupan" });
  expect(sent.status).toBe(302);
  const url = sent.location ?? "";
  return { ...(await open(url)), url };
}

/** The newest mail to an address: its plain and its HTML part. */
async function mailedText(address: string): Promise<{ text: string; html: string }> {
  const [mail] = await mailsTo(address);
  expect(mail, `no mail to ${address}`).toBeDefined();
  const message = (await (await fetch(`${MAILPIT}/message/${mail?.["ID"]}`)).json()) as Json;
  return { text: message["Text"] as string, html: message["HTML"] as string };
}

/** The same, with the link the plain part prints. */
async function mailedLink(address: string): Promise<{ link: string; text: string; html: string }> {
  const parts = await mailedText(address);
  return { ...parts, link: /http\S+\/login-actions\/action-token\?\S+/.exec(parts.text)?.[0] ?? "" };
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

  it("serves the login page's style sheets compressed, which needs a tmp folder it can write", async () => {
    const login = await browser()(authorizeUrl("web", { code_challenge: "integration-test-challenge-0123456789-abcdefghij", code_challenge_method: "S256" }));
    const sheets = [...login.html.matchAll(/href="(\/resources\/[^"]+\.css)"/g)].map(([, path = ""]) => path);
    expect(sheets.length).toBeGreaterThan(0);
    for (const path of sheets) {
      const sheet = await fetch(`${BASE}${path}`, { headers: { "accept-encoding": "gzip" } });
      expect(sheet.status, path).toBe(200);
      expect(sheet.headers.get("content-encoding"), path).toBe("gzip");
    }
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
    // The default role is the realm file's doing: an import gives a user only the roles the file lists, as the
    // tenants service account shows, which the file lists without it.
    expect(roles.map((role) => role["name"]).sort()).toEqual(["default-roles-chance", "platform-admin"]);
    const [account] = (await api(admin, "GET", "/users?username=service-account-tenants&exact=true")).json as Json[];
    const accountRoles = (await api(admin, "GET", `/users/${account?.["id"]}/role-mappings/realm`)).json as Json[];
    expect(accountRoles.map((role) => role["name"])).not.toContain("default-roles-chance");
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
      connectionTimeout: "3000",
      timeout: "3000",
      writeTimeout: "3000",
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
    const { link, text, html } = await mailedLink(address);
    expect(link).toContain(`${BASE}/realms/chance/login-actions/action-token?key=`);
    // The realm's own text, in both parts of the mail.
    for (const part of [text, html]) expect(part).toContain(`${VERIFICATION_MAIL_WARNING}: without the link nobody can use the account.`);
    expect(html).toContain(`<a href="${link}"`);

    // The mail alone proves nothing: the address counts only once the link is followed.
    expect(((await api(admin, "GET", `/users/${userId}`)).json as Json)["emailVerified"]).toBe(false);
  });
});

describe("sign-up", () => {
  const account = async (name: string): Promise<Json> => {
    const admin = await masterToken();
    const [user] = (await api(admin, "GET", `/users?username=${name}&exact=true`)).json as Json[];
    const credentials = (await api(admin, "GET", `/users/${user?.["id"]}/credentials`)).json as Json[];
    return { ...user, credentials: credentials.map((credential) => credential["type"] as string) };
  };

  it("runs the realm's own flow, proves the address before the password and keeps pages and links short-lived", async () => {
    const admin = await masterToken();
    const realm = (await api(admin, "GET", "")).json as Json;
    expect(realm).toMatchObject({
      registrationFlow: "chance registration",
      accessCodeLifespanLogin: 900,
      accessCodeLifespanUserAction: 300,
      actionTokenGeneratedByUserLifespan: 300,
    });
    const steps = (await api(admin, "GET", `/authentication/flows/${encodeURIComponent("chance registration")}/executions`)).json as Json[];
    expect(steps.map((step) => [step["level"], step["providerId"], step["requirement"]])).toEqual([
      [0, "registration-page-form", "REQUIRED"],
      [1, "registration-user-creation", "REQUIRED"],
      [1, "registration-password-action", "REQUIRED"],
      [1, "registration-recaptcha-action", "DISABLED"],
      [1, "registration-terms-and-conditions", "DISABLED"],
    ]);
    // No config on the password step: the option that asks for the password on the form lives in one.
    expect(steps.find((step) => step["providerId"] === "registration-password-action")?.["authenticationConfig"]).toBeUndefined();

    const actions = (await api(admin, "GET", "/authentication/required-actions")).json as Json[];
    const action = (alias: string) => actions.find((candidate) => candidate["alias"] === alias);
    for (const alias of ["VERIFY_EMAIL", "UPDATE_PASSWORD", "UPDATE_EMAIL", "UPDATE_PROFILE", "VERIFY_PROFILE", "CONFIGURE_TOTP"]) {
      expect(action(alias)?.["enabled"], alias).toBe(true);
    }
    expect(action("VERIFY_EMAIL")?.["priority"]).toBeLessThan(action("UPDATE_PASSWORD")?.["priority"]);
    // The image has the feature the UPDATE_EMAIL action needs.
    const server = (await api(admin, "GET", `${BASE}/admin/serverinfo`)).json as Json;
    expect((server["features"] as Json[]).find((feature) => feature["name"] === "UPDATE_EMAIL")?.["enabled"]).toBe(true);
  });

  it("opens the form for the web app, without a password field", async () => {
    const { status, html } = await signUpPage(browser());
    expect(status).toBe(200);
    expect(html).toMatch(/id="kc-register-form"/);
    expect(html).toMatch(/id="email"/);
    expect(html).not.toMatch(/id="password"/);
  });

  it("refuses an @ in a user name, so nobody signs up under another person's address", async () => {
    const open = browser();
    const form = await signUpPage(open);
    const name = `stranger-${randomUUID().slice(0, 8)}`;
    const refused = await open(formAction(form.html), { username: `somebody-${name}@example.com`, email: `${name}@example.com`, firstName: "Dana", lastName: "Zupan" });
    expect(refused.status).toBe(200);
    expect(refused.html).toContain("A user name cannot contain @.");
    expect((await api(await masterToken(), "GET", `/users?email=${encodeURIComponent(`${name}@example.com`)}&exact=true`)).json).toEqual([]);
  });

  it("creates the account without a password and mails its address the link", async () => {
    const name = `dana-${randomUUID().slice(0, 8)}`;
    const waiting = await signUp(browser(), name);
    expect(waiting.html).toMatch(/verify your email/i);

    expect(await account(name)).toMatchObject({
      username: name,
      email: `${name}@example.com`,
      emailVerified: false,
      enabled: true,
      requiredActions: ["VERIFY_EMAIL", "UPDATE_PASSWORD"],
      credentials: [],
    });
    expect(await mailsTo(`${name}@example.com`)).toHaveLength(1);
  });

  it("lets whoever follows the mailed link choose the password, and ends the session that signed up", async () => {
    // Somebody signs up with an address that is another person's.
    const name = `owner-${randomUUID().slice(0, 8)}`;
    const stranger = browser();
    const waiting = await signUp(stranger, name);
    const { link, text } = await mailedLink(`${name}@example.com`);
    expect(text).toContain("The link works for 5 minutes.");

    // The owner opens the link in a browser of their own: Keycloak asks before it goes on, then for the password.
    const owner = browser();
    const asked = await owner(link);
    expect(asked.status).toBe(200);
    expect(asked.html).not.toMatch(/id="password-new"/);
    expect((await account(name))["emailVerified"]).toBe(false);
    const proceed = [...asked.html.matchAll(/href="([^"]+)"/g)].map(([, href = ""]) => href.replaceAll("&amp;", "&")).find((href) => href.includes("/login-actions/action-token?"));
    const confirmed = await owner(proceed ?? "");
    expect(confirmed.status).toBe(302);
    expect(confirmed.location).toContain("execution=UPDATE_PASSWORD");
    expect(await account(name)).toMatchObject({ emailVerified: true, requiredActions: ["UPDATE_PASSWORD"], credentials: [] });

    const passwordPage = await owner(confirmed.location ?? "");
    expect(passwordPage.html).toMatch(/id="password-new"/);
    const chosen = await owner(formAction(passwordPage.html), { "password-new": "Owner-chosen-1234", "password-confirm": "Owner-chosen-1234" });
    expect(chosen.status).toBe(200);
    expect(await account(name)).toMatchObject({ emailVerified: true, requiredActions: [], credentials: ["password"] });

    // The browser that signed up waited on the page that asks for the link: it gets neither a password page nor a code.
    const late = await stranger(waiting.url);
    expect(late.status).toBe(400);
    expect(late.location).toBeNull();
    expect(late.html).not.toMatch(/id="password-new"/);
  });
});

describe("a password reset", () => {
  const OLD = "Integration-test-1";
  const CHOSEN = "Chosen-after-reset-1"; // hooks:allow local test value

  /** A user of a test's own with a client to sign in to. */
  const someone = async (prefix: string) => {
    const username = `${prefix}-${randomUUID().slice(0, 8)}`;
    await createUser(await masterToken(), username);
    const clientId = `it-${username}`;
    await browserClient(clientId);
    return { username, clientId };
  };
  type Someone = Awaited<ReturnType<typeof someone>>;

  /** The refresh token of a sign-in with the old password in that browser. */
  const enter = async (open: Browser, { username, clientId }: Someone): Promise<string> =>
    (await redeem(clientId, (await signIn(open, authorizeUrl(clientId), username, OLD)).location))["refresh_token"] as string;

  /** Whether that browser still gets a code without any page. */
  const isIn = async (open: Browser, { clientId }: Someone): Promise<boolean> => (await open(authorizeUrl(clientId))).status === 302;

  /** "Forgot Password?" on the login page, up to the mail. */
  const askForReset = async (open: Browser, { username, clientId }: Someone): Promise<void> => {
    const login = await open(authorizeUrl(clientId));
    const forgot = /href="([^"]*\/login-actions\/reset-credentials[^"]*)"/.exec(login.html)?.[1]?.replaceAll("&amp;", "&") ?? "";
    const form = await open(new URL(forgot, BASE).href);
    await follow(open, await open(formAction(form.html), { username }));
  };

  /** The same and the mailed link, up to the page that asks for the new password. */
  const followResetLink = async (open: Browser, person: Someone): Promise<Page> => {
    await askForReset(open, person);
    const { link } = await mailedLink(`${person.username}@example.com`);
    const page = await follow(open, await open(link));
    expect(page.html).toMatch(/id="password-new"/);
    return page;
  };

  const boxOn = (page: Page): string => /<input[^>]*name="logout-sessions"[^>]*>/.exec(page.html)?.[0] ?? "";

  it("runs the realm's own flow", async () => {
    const admin = await masterToken();
    expect(((await api(admin, "GET", "")).json as Json)["resetCredentialsFlow"]).toBe("chance reset credentials");
    const steps = (await api(admin, "GET", `/authentication/flows/${encodeURIComponent("chance reset credentials")}/executions`)).json as Json[];
    expect(steps.map((step) => [step["level"], step["providerId"] ?? step["displayName"], step["requirement"]])).toEqual([
      [0, "reset-credentials-choose-user", "REQUIRED"],
      [0, "reset-credential-email", "REQUIRED"],
      [0, "user-session-limits", "REQUIRED"],
      [0, "reset-password", "REQUIRED"],
      [0, "chance reset credentials second factor", "CONDITIONAL"],
      [1, "conditional-user-configured", "REQUIRED"],
      [1, "reset-otp", "REQUIRED"],
    ]);
    const limits = steps.find((step) => step["providerId"] === "user-session-limits")?.["authenticationConfig"] as string;
    expect(((await api(admin, "GET", `/authentication/config/${limits}`)).json as Json)["config"]).toEqual({ userRealmLimit: "1", userClientLimit: "0", behavior: "Terminate oldest session" });
  });

  it("ends every session the account had, whatever the page of the new password sends", async () => {
    const person = await someone("reset");
    const [first, second, own] = [browser(), browser(), browser()];
    const refreshTokens = [await enter(first, person), await enter(second, person)];
    expect([await isIn(first, person), await isIn(second, person)]).toEqual([true, true]);

    const page = await followResetLink(own, person);
    // The box left out, as a browser sends it unticked.
    const back = await follow(own, await own(formAction(page.html), { "password-new": CHOSEN, "password-confirm": CHOSEN }));
    expect(back.location).toMatch(/^http:\/\/localhost:5173\/auth\/callback\?.*code=/);

    expect([await isIn(first, person), await isIn(second, person), await isIn(own, person)]).toEqual([false, false, true]);
    for (const refreshToken of refreshTokens) {
      await expect(tokensFor("chance", { grant_type: "refresh_token", client_id: person.clientId, refresh_token: refreshToken })).rejects.toThrow("invalid_grant");
    }
    const refused = await signIn(browser(), authorizeUrl(person.clientId), person.username, OLD);
    expect(refused.html).toContain("Invalid username or password.");
  });

  it.each([
    ["signs out whoever used the old password after the link was followed", true],
    ["leaves them signed in only when the person takes the tick away", false],
  ])("%s", async (_name, asServed) => {
    const person = await someone("late");
    const [late, own] = [browser(), browser()];
    const page = await followResetLink(own, person);
    await enter(late, person);
    expect(await isIn(late, person)).toBe(true);

    expect(boxOn(page)).toMatch(/\schecked\b/);
    const box: Record<string, string> = asServed ? { "logout-sessions": "on" } : {};
    await follow(own, await own(formAction(page.html), { "password-new": CHOSEN, "password-confirm": CHOSEN, ...box }));
    expect(await isIn(late, person)).toBe(!asServed);
    expect(await isIn(own, person)).toBe(true);
  });

  it("ends no session while nobody has followed the link", async () => {
    const person = await someone("asked");
    const signedIn = browser();
    await enter(signedIn, person);
    await askForReset(browser(), person);
    expect(await mailsTo(`${person.username}@example.com`)).toHaveLength(1);
    expect(await isIn(signedIn, person)).toBe(true);
  });
});

describe("a first login through an identity provider", () => {
  // Google cannot be driven from a test. A second realm of this Keycloak stands in for it, as an OpenID Connect
  // provider added to the realm afterwards: it names no first-login flow and so runs the realm's own, and it gets
  // the user name mapper Google has in the realm file.
  const id = randomUUID().slice(0, 8);
  const upstream = `upstream-${id}`;
  const alias = `stand-in-${id}`;
  const clientId = `it-provider-${id}`;
  const AT_PROVIDER = { clientSecret: "stand-in-local-secret", password: "Provider-login-1234" }; // hooks:allow local test values

  /** A person as the provider knows them, by default with an address it has verified; returns the provider's id of the person. */
  const providerUser = async (username: string, email: string, emailVerified = true): Promise<string> => {
    const created = await api(await masterToken(), "POST", `${BASE}/admin/realms/${upstream}/users`, {
      username,
      email,
      emailVerified,
      firstName: "Vera",
      lastName: "Novak",
      enabled: true,
      credentials: [{ type: "password", value: AT_PROVIDER.password, temporary: false }],
    });
    expect(created.status).toBe(201);
    return created.location?.split("/").at(-1) ?? "";
  };

  /** A provider login for an address that an account holds: up to the page that asks for that account's password. */
  const upToThePassword = async (open: Browser, name: string): Promise<Page> => {
    await providerUser(`provider-${name}`, `${name}@example.com`);
    const exists = await loginAtProvider(open, `provider-${name}`);
    expect(exists.html).toContain("Account already exists");
    return follow(open, await open(formAction(exists.html), { submitAction: "linkAccount" }));
  };

  /** Asks Keycloak for a login through the provider, signs in there and comes back as far as Keycloak goes by itself. */
  const loginAtProvider = async (open: Browser, username: string): Promise<Page> => {
    const providerPage = await follow(open, await open(authorizeUrl(clientId, { kc_idp_hint: alias })));
    return follow(open, await open(formAction(providerPage.html), { username, password: AT_PROVIDER.password }));
  };

  const linksOf = async (userId: string): Promise<unknown[]> =>
    ((await api(await masterToken(), "GET", `/users/${userId}/federated-identity`)).json as Json[]).map((link) => link["identityProvider"]);

  beforeAll(async () => {
    const admin = await masterToken();
    expect((await api(admin, "POST", `${BASE}/admin/realms`, { realm: upstream, enabled: true })).status).toBe(201);
    const broker = { clientId: "chance", publicClient: false, secret: AT_PROVIDER.clientSecret, standardFlowEnabled: true, redirectUris: [`${BASE}/realms/chance/broker/${alias}/endpoint`] };
    expect((await api(admin, "POST", `${BASE}/admin/realms/${upstream}/clients`, broker)).status).toBe(201);
    // The browser reaches the provider at the published port, Keycloak reaches it inside its own container.
    const inside = `http://localhost:8080/realms/${upstream}/protocol/openid-connect`;
    const provider = await api(admin, "POST", "/identity-provider/instances", {
      alias,
      providerId: "oidc",
      enabled: true,
      trustEmail: true,
      config: {
        clientId: broker.clientId,
        clientSecret: AT_PROVIDER.clientSecret,
        authorizationUrl: `${BASE}/realms/${upstream}/protocol/openid-connect/auth`,
        tokenUrl: `${inside}/token`,
        userInfoUrl: `${inside}/userinfo`,
        jwksUrl: `${inside}/certs`,
        issuer: `${BASE}/realms/${upstream}`,
        validateSignature: "true",
        useJwksUrl: "true",
        defaultScope: "openid email profile",
        syncMode: "IMPORT",
        ...VERIFIED_ADDRESS_ONLY,
      },
    });
    expect(provider.status).toBe(201);
    const names = { name: "user name", identityProviderAlias: alias, identityProviderMapper: "oidc-username-idp-mapper", config: { template: "${ALIAS}.${CLAIM.sub}", target: "LOCAL", syncMode: "IMPORT" } };
    expect((await api(admin, "POST", `/identity-provider/instances/${alias}/mappers`, names)).status).toBe(201);
    await browserClient(clientId);
  });

  it("offers Google with the client of compose.yaml, its secret masked, and names Google's users by Google's id of them", async () => {
    const admin = await masterToken();
    expect(((await api(admin, "GET", "")).json as Json)["resetPasswordAllowed"]).toBe(true);
    const google = (await api(admin, "GET", "/identity-provider/instances/google")).json as Json;
    expect(google).toMatchObject({ alias: "google", providerId: "google", enabled: true, trustEmail: true, storeToken: false });
    expect(google["hideOnLogin"]).not.toBe(true);
    expect(google["config"]).toMatchObject({ clientId: "chance-local-placeholder.apps.googleusercontent.com", defaultScope: "openid email profile", syncMode: "IMPORT", ...VERIFIED_ADDRESS_ONLY });
    expect(google["config"]["clientSecret"]).toBe("**********");
    const mappers = (await api(admin, "GET", "/identity-provider/instances/google/mappers")).json as Json[];
    expect(mappers.map((mapper) => [mapper["identityProviderMapper"], mapper["config"]])).toEqual([
      ["oidc-username-idp-mapper", { template: GOOGLE_USERNAME_TEMPLATE, target: "LOCAL", syncMode: "IMPORT" }],
    ]);
  });

  it("runs the realm's own flow, for Google and for a provider that names none", async () => {
    const admin = await masterToken();
    expect(((await api(admin, "GET", "")).json as Json)["firstBrokerLoginFlow"]).toBe("chance first broker login");
    expect(((await api(admin, "GET", "/identity-provider/instances/google")).json as Json)["firstBrokerLoginFlowAlias"]).toBe("chance first broker login");
    expect(((await api(admin, "GET", `/identity-provider/instances/${alias}`)).json as Json)["firstBrokerLoginFlowAlias"]).toBeUndefined();
    const steps = (await api(admin, "GET", `/authentication/flows/${encodeURIComponent("chance first broker login")}/executions`)).json as Json[];
    expect(steps.map((step) => [step["level"], step["providerId"] ?? step["displayName"], step["requirement"]])).toEqual([
      [0, "chance first broker login create or link", "REQUIRED"],
      [1, "idp-create-user-if-unique", "ALTERNATIVE"],
      [1, "chance first broker login link existing", "ALTERNATIVE"],
      [2, "idp-confirm-link", "REQUIRED"],
      [2, "idp-username-password-form", "REQUIRED"],
      [2, "chance first broker login second factor", "CONDITIONAL"],
      [3, "conditional-user-configured", "REQUIRED"],
      [3, "auth-otp-form", "REQUIRED"],
    ]);
  });

  it("creates an account for an address nobody holds, verified on the provider's word and named by the provider's id", async () => {
    const name = `vera-${randomUUID().slice(0, 8)}`;
    const address = `${name}@example.com`;
    const providerId = await providerUser(name, address);

    const back = await loginAtProvider(browser(), name);
    expect(back.status).toBe(302);
    expect(back.location).toMatch(/^http:\/\/localhost:5173\/auth\/callback\?.*code=/);

    const [user] = (await api(await masterToken(), "GET", `/users?email=${encodeURIComponent(address)}&exact=true`)).json as Json[];
    expect(user).toMatchObject({ username: `${alias}.${providerId}`, email: address, emailVerified: true, firstName: "Vera", lastName: "Novak" });
    expect(user?.["requiredActions"]).toEqual([]);
    expect(await linksOf(user?.["id"] as string)).toEqual([alias]);
  });

  it("refuses a login whose address the provider has not verified, before it makes an account, sends a mail or finds the owner's", async () => {
    const admin = await masterToken();
    const accountsOf = async (address: string): Promise<Json[]> => (await api(admin, "GET", `/users?email=${encodeURIComponent(address)}&exact=true`)).json as Json[];
    const free = `free-${randomUUID().slice(0, 8)}`;
    await providerUser(free, `${free}@example.com`, false);
    const taken = `taken-${randomUUID().slice(0, 8)}`;
    const owner = await createUser(admin, taken);
    await providerUser(`claims-${taken}`, `${taken}@example.com`, false);

    for (const name of [free, `claims-${taken}`]) {
      const open = browser();
      const refused = await loginAtProvider(open, name);
      expect(refused.status, name).toBe(502);
      expect(refused.html, name).toContain("The e-mail address of that account is not confirmed there");
      expect(refused.html, name).not.toContain("Account already exists");
      expect((await open(authorizeUrl(clientId))).status, name).toBe(200);
    }
    expect(await accountsOf(`${free}@example.com`)).toEqual([]);
    expect((await accountsOf(`${taken}@example.com`)).map((user) => user["id"])).toEqual([owner]);
    expect(await linksOf(owner)).toEqual([]);

    // The address is still free for the person it belongs to, and the only mail to it is about their own sign-up.
    await signUp(browser(), free);
    expect(await mailsTo(`${free}@example.com`)).toHaveLength(1);
  });

  it("gives a person their own account although somebody else holds the name the provider knows them by", async () => {
    // Without the mapper the new account would take the provider's name for the person, and the first login would
    // stop at "Account already exists" for the account of whoever signed up under that name.
    const name = `mojca-${randomUUID().slice(0, 8)}`;
    const squatter = await createUser(await masterToken(), name);
    const providerId = await providerUser(name, `real-${name}@example.com`);

    const back = await loginAtProvider(browser(), name);
    expect(back.status).toBe(302);
    expect(back.location).toMatch(/^http:\/\/localhost:5173\/auth\/callback\?.*code=/);
    const [user] = (await api(await masterToken(), "GET", `/users?email=${encodeURIComponent(`real-${name}@example.com`)}&exact=true`)).json as Json[];
    expect(user?.["username"]).toBe(`${alias}.${providerId}`);
    expect(user?.["id"]).not.toBe(squatter);
    expect(await linksOf(squatter)).toEqual([]);
  });

  it("links an account that exists only after that account's password, and never offers to edit the profile", async () => {
    const name = `lena-${randomUUID().slice(0, 8)}`;
    const userId = await createUser(await masterToken(), name);
    // The provider vouches for the same address under a name of its own.
    await providerUser(`provider-${name}`, `${name}@example.com`);

    const open = browser();
    const exists = await loginAtProvider(open, `provider-${name}`);
    expect(exists.status).toBe(200);
    expect(exists.html).toContain("Account already exists");
    // Keycloak's own flow has a second button here, which opens the profile with the address editable.
    expect([...exists.html.matchAll(/name="submitAction"[^>]*value="([^"]+)"/g)].map(([, value]) => value)).toEqual(["linkAccount"]);
    expect(await linksOf(userId)).toEqual([]);

    const passwordPage = await follow(open, await open(formAction(exists.html), { submitAction: "linkAccount" }));
    expect(passwordPage.html).toMatch(/name="password"/);
    expect(passwordPage.html).toContain("/login-actions/reset-credentials");
    const wrong = await open(formAction(passwordPage.html), { username: name, password: "Not-the-password-1" });
    expect(wrong.status).toBe(200);
    expect(wrong.html).toContain("Invalid username or password.");
    expect(await linksOf(userId)).toEqual([]);

    const back = await follow(open, await open(formAction(wrong.html), { username: name, password: "Integration-test-1" }));
    expect(back.status).toBe(302);
    expect(await linksOf(userId)).toEqual([alias]);
    // One account still, and the provider's login now opens it.
    expect((await api(await masterToken(), "GET", `/users?email=${encodeURIComponent(`${name}@example.com`)}&exact=true`)).json).toHaveLength(1);
    const code = new URL(back.location ?? REDIRECT_URI).searchParams.get("code") ?? "";
    const token = await tokenFor("chance", { grant_type: "authorization_code", client_id: clientId, code, redirect_uri: REDIRECT_URI });
    expect(claims(token)["sub"]).toBe(userId);
  });

  it("asks an account that has a one-time code for it after the password, and links only then", async () => {
    const name = `tina-${randomUUID().slice(0, 8)}`;
    const otpSecret = "integration-test-otp"; // hooks:allow local test value
    const userId = await createUser(await masterToken(), name, { otpSecret });

    const open = browser();
    const passwordPage = await upToThePassword(open, name);
    const codePage = await follow(open, await open(formAction(passwordPage.html), { username: name, password: "Integration-test-1" }));
    expect(codePage.status).toBe(200);
    expect(codePage.html).toMatch(/name="otp"/);
    expect(await linksOf(userId)).toEqual([]);
    const wrong = await open(formAction(codePage.html), { otp: "000000" });
    expect(wrong.html).toContain("Invalid authenticator code.");
    expect(await linksOf(userId)).toEqual([]);

    const back = await follow(open, await open(formAction(wrong.html), { otp: oneTimeCode(otpSecret) }));
    expect(back.status).toBe(302);
    expect(back.location).toMatch(/^http:\/\/localhost:5173\/auth\/callback\?.*code=/);
    expect(await linksOf(userId)).toEqual([alias]);
  });

  it("links the account whose password is given: another account typed on that page is linked, the one found is not", async () => {
    // The user name on the password page can be changed. Nobody gets into an account that way without its password.
    const admin = await masterToken();
    const found = `found-${randomUUID().slice(0, 8)}`;
    const foundId = await createUser(admin, found);
    const other = `other-${randomUUID().slice(0, 8)}`;
    const otherId = await createUser(admin, other, { password: "Another-account-12" });

    const open = browser();
    const passwordPage = await upToThePassword(open, found);
    expect(passwordPage.html).toMatch(new RegExp(`name="username"[^>]*value="${found}"`));
    const refused = await open(formAction(passwordPage.html), { username: found, password: "Another-account-12" });
    expect(refused.html).toContain("Invalid username or password.");
    const back = await follow(open, await open(formAction(refused.html), { username: other, password: "Another-account-12" }));
    expect(back.status).toBe(302);
    expect(await linksOf(foundId)).toEqual([]);
    expect(await linksOf(otherId)).toEqual([alias]);
  });
});

describe("a user's own e-mail address", () => {
  const PASSWORD = "Integration-test-1";
  const userOf = async (userId: string): Promise<Json> => (await api(await masterToken(), "GET", `/users/${userId}`)).json as Json;

  it("is not changed by mail: the new address gets a text without a link, and the link would live a second", async () => {
    const realm = (await api(await masterToken(), "GET", "")).json as Json;
    expect(realm["attributes"]).toMatchObject({ "actionTokenGeneratedByUserLifespan.update-email": "1" });
    expect(realm["internationalizationEnabled"]).toBe(false);

    const name = `mila-${randomUUID().slice(0, 8)}`;
    const userId = await createUser(await masterToken(), name);
    const clientId = `it-${name}`;
    await browserClient(clientId);

    // What the account console starts when a user wants another address.
    const open = browser();
    const form = await signIn(open, authorizeUrl(clientId, { kc_action: "UPDATE_EMAIL" }), name, PASSWORD);
    expect(form.html).toMatch(/<input[^>]*name="email"/);
    const wanted = `wanted-${name}@example.com`;
    expect((await follow(open, await open(formAction(form.html), { email: wanted }))).status).toBe(200);

    const { text, html } = await mailedText(wanted);
    for (const part of [text, html]) {
      expect(part).toContain(EMAIL_CHANGE_WARNING);
      expect(part).not.toContain("/login-actions/action-token");
    }
    expect(await userOf(userId)).toMatchObject({ email: `${name}@example.com`, emailVerified: true });
  });

  it("holds whoever asked for a change at the next login until they enter their current address", async () => {
    const name = `nika-${randomUUID().slice(0, 8)}`;
    const userId = await createUser(await masterToken(), name);
    const clientId = `it-${name}`;
    await browserClient(clientId);
    const asking = browser();
    const form = await signIn(asking, authorizeUrl(clientId, { kc_action: "UPDATE_EMAIL" }), name, PASSWORD);
    await follow(asking, await asking(formAction(form.html), { email: `wanted-${name}@example.com` }));
    // Keycloak remembers the address asked for and wants the change finished, which the mail without a link cannot do.
    expect((await userOf(userId))["attributes"]).toEqual({ "kc.email.pending": [`wanted-${name}@example.com`] });

    const later = browser();
    const held = await signIn(later, authorizeUrl(clientId), name, PASSWORD);
    expect(held.status).toBe(200);
    expect(held.html).toMatch(/<input[^>]*name="email"/);
    const through = await follow(later, await later(formAction(held.html), { email: `${name}@example.com` }));
    expect(through.status).toBe(302);
    expect(through.location).toMatch(/^http:\/\/localhost:5173\/auth\/callback\?.*code=/);
    const user = await userOf(userId);
    expect(user).toMatchObject({ email: `${name}@example.com`, emailVerified: true, requiredActions: [] });
    expect(user["attributes"] ?? {}).toEqual({});
  });
});

describe("the browser login", () => {
  const PASSWORD = "Integration-test-1";
  /** A user who is a member of the organizations of those tenants. */
  const memberOf = async (username: string, tenantIds: string[]): Promise<void> => {
    const userId = await createUser(await masterToken(), username);
    const tenants = await tenantsToken();
    for (const tenantId of tenantIds) {
      const organizationId = await createOrganization(tenants, tenantId);
      expect((await api(tenants, "POST", `/organizations/${organizationId}/members`, userId)).status).toBe(201);
    }
  };

  it("runs the realm's own flow and puts Google, the sign-up and the password reset on its one page", async () => {
    expect(((await api(await masterToken(), "GET", "")).json as Json)["browserFlow"]).toBe("chance browser");
    const login = await browser()(authorizeUrl("web", { code_challenge: "integration-test-challenge-0123456789-abcdefghij", code_challenge_method: "S256" }));
    expect(login.status).toBe(200);
    for (const field of ["username", "password"]) expect(login.html, field).toMatch(new RegExp(`<input[^>]*name="${field}"`));
    expect(login.html).toMatch(/<a[^>]*id="social-google"/);
    expect(login.html).toContain("/login-actions/registration");
    expect(login.html).toContain("/login-actions/reset-credentials");
  });

  it("asks for the password before it shows anything about the account", async () => {
    const username = `first-${randomUUID().slice(0, 8)}`;
    await memberOf(username, [randomUUID(), randomUUID()]);
    const clientId = `it-${username}`;
    await clientLikeWeb(clientId);

    // Keycloak's own flow asks for the user name alone and answers with that member's organizations, or tells by the
    // register link whether the account exists. A member of two organizations and a name nobody has must look alike.
    const pagesFor = async (name: string) => {
      const open = browser();
      const login = await open(authorizeUrl(clientId, { scope: SIGN_IN_SCOPE }));
      const alone = await open(formAction(login.html), { username: name, password: "" });
      const wrong = await open(formAction(alone.html), { username: name, password: "Not-the-password-1" });
      return [login, alone, wrong].map(({ status, html }) => ({
        status,
        password: html.includes('name="password"'),
        picker: html.includes('name="kc.org"'),
        register: html.includes("/login-actions/registration"),
        refused: html.includes("Invalid username or password."),
      }));
    };
    const member = await pagesFor(username);
    expect(member[0]).toEqual({ status: 200, password: true, picker: false, register: true, refused: false });
    expect(member.slice(1)).toEqual([1, 2].map(() => ({ status: 200, password: true, picker: false, register: true, refused: true })));
    expect(await pagesFor(`nobody-${randomUUID().slice(0, 8)}`)).toEqual(member);
  });

  it("gives a member of one organization that organization in the first token, without a picker", async () => {
    const tenantId = randomUUID();
    const username = `single-${tenantId.slice(0, 8)}`;
    await memberOf(username, [tenantId]);
    const clientId = `it-${username}`;
    await clientLikeWeb(clientId);

    const signedIn = await signIn(browser(), authorizeUrl(clientId, { scope: SIGN_IN_SCOPE }), username, PASSWORD);
    expect(signedIn.status).toBe(302);
    expect(organizationsIn(await redeem(clientId, signedIn.location))).toEqual([tenantId]);
  });

  it("leaves the organization out of the first token of a member of several, and lets the signed-in session pick it", async () => {
    const [first, second] = [randomUUID(), randomUUID()];
    const username = `picker-${first.slice(0, 8)}`;
    await memberOf(username, [first, second]);
    const clientId = `it-${username}`;
    await clientLikeWeb(clientId);

    // The password first. Keycloak 26.8.2 cannot ask for the organization in the same login, so the token names
    // none, which is what tells a client to ask once more.
    const open = browser();
    const login = await open(authorizeUrl(clientId, { scope: SIGN_IN_SCOPE }));
    expect(login.html).not.toContain(first);
    const signedIn = await open(formAction(login.html), { username, password: PASSWORD });
    expect(signedIn.status).toBe(302);
    expect(organizationsIn(await redeem(clientId, signedIn.location))).toEqual([]);

    // Asked once more in the signed-in session: the picker, and no password.
    const picker = await open(authorizeUrl(clientId, { scope: SIGN_IN_SCOPE }));
    expect(picker.status).toBe(200);
    expect(picker.html).not.toContain('name="password"');
    expect(Object.keys(pickerButtons(picker.html)).sort()).toEqual([first, second].sort());
    const picked = await open(formAction(picker.html), { "kc.org": second });
    expect(picked.status).toBe(302);
    const tokens = await redeem(clientId, picked.location);
    expect(organizationsIn(tokens)).toEqual([second]);
    const renewed = await tokensFor("chance", { grant_type: "refresh_token", client_id: clientId, refresh_token: tokens["refresh_token"] as string });
    expect(organizationsIn(renewed)).toEqual([second]);

    // A switch names the organization: the session answers with the code and no page.
    const switched = await open(authorizeUrl(clientId, { scope: `${SIGN_IN_SCOPE}:${first}` }));
    expect(switched.status).toBe(302);
    expect(organizationsIn(await redeem(clientId, switched.location))).toEqual([first]);
  });

  it("names the organizations in the picker, marks a suspended one and still signs in to it", async () => {
    expect(((await api(await masterToken(), "GET", "")).json as Json)["loginTheme"]).toBe("chance");
    const [active, suspended, unnamed] = [randomUUID(), randomUUID(), randomUUID()];
    const username = `names-${active.slice(0, 8)}`;
    const userId = await createUser(await masterToken(), username);
    const tenants = await tenantsToken();
    // The attributes as the tenants service writes them; an organization from before them has none. A suspended
    // organization stays enabled. A tenant's name is user input, so one of them needs escaping.
    for (const [tenantId, more] of [
      [active, { attributes: { displayName: ["Acme & <Sons>"], status: ["active"] } }],
      [suspended, { attributes: { displayName: ["Sleepy Ltd"], status: ["suspended"] } }],
      [unnamed, {}],
    ] as const) {
      const organizationId = await createOrganization(tenants, tenantId, more);
      expect((await api(tenants, "POST", `/organizations/${organizationId}/members`, userId)).status).toBe(201);
    }
    const clientId = `it-${username}`;
    await clientLikeWeb(clientId);

    const open = browser();
    expect((await signIn(open, authorizeUrl(clientId, { scope: SIGN_IN_SCOPE }), username, PASSWORD)).status).toBe(302);
    const picker = await open(authorizeUrl(clientId, { scope: SIGN_IN_SCOPE }));
    expect(picker.html).toContain("Choose an organization");
    expect(pickerButtons(picker.html)).toEqual({
      [active]: { label: "Acme &amp; &lt;Sons&gt;", disabled: false, marked: false },
      [suspended]: { label: "Sleepy Ltd (suspended)", disabled: false, marked: true },
      [unnamed]: { label: unnamed, disabled: false, marked: false },
    });
    const picked = await open(formAction(picker.html), { "kc.org": suspended });
    expect(picked.status).toBe(302);
    expect(organizationsIn(await redeem(clientId, picked.location))).toEqual([suspended]);
  });

  it("asks a user who has a one-time code for it after the password", async () => {
    const username = `code-${randomUUID().slice(0, 8)}`;
    const otpSecret = "integration-test-otp"; // hooks:allow local test value
    await createUser(await masterToken(), username, { otpSecret });
    const clientId = `it-${username}`;
    await browserClient(clientId);

    const open = browser();
    const codePage = await signIn(open, authorizeUrl(clientId), username, PASSWORD);
    expect(codePage.status).toBe(200);
    expect(codePage.html).toMatch(/name="otp"/);
    const wrong = await open(formAction(codePage.html), { otp: "000000" });
    expect(wrong.html).toContain("Invalid authenticator code.");
    const signedIn = await follow(open, await open(formAction(wrong.html), { otp: oneTimeCode(otpSecret) }));
    expect(signedIn.status).toBe(302);
    expect(signedIn.location).toMatch(/^http:\/\/localhost:5173\/auth\/callback\?.*code=/);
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

    expect(token).toMatchObject({ iss: `${BASE}/realms/chance`, azp: "payments", aud: "chance" });
    // No role at all: trading tells it apart from a user and from the tenants account.
    expect(token["realm_access"]).toBeUndefined();
    expect(token["resource_access"]).toBeUndefined();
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
  ])("%s gets a token with the audience chance and no role", async (clientId, secret) => {
    const raw = await tokenFor("chance", { grant_type: "client_credentials", client_id: clientId, client_secret: secret });
    const token = claims(raw);
    // The callee tells these apart by azp: trading admits markets and the market maker, markets admits tenants-markets.
    expect(token).toMatchObject({ azp: clientId, aud: "chance" });
    for (const claim of ["realm_access", "resource_access", "organization"]) expect(token[claim], claim).toBeUndefined();
    expect([401, 403]).toContain((await api(raw, "GET", "/organizations")).status);
  });

  it("leaves the audience chance out of the tenants token, so no service accepts it, and its admin roles in", async () => {
    const token = claims(await tenantsToken());
    expect([token["aud"]].flat()).not.toContain("chance");
    expect(token["realm_access"]).toBeUndefined();
    expect(Object.keys(token["resource_access"])).toEqual(["realm-management"]);
    expect([...token["resource_access"]["realm-management"]["roles"]].sort()).toEqual([...TENANTS_ADMIN_ROLES].sort());
  });
});

describe("the web app's access token", () => {
  const PASSWORD = "Integration-test-1"; // hooks:allow local test value
  const ACCOUNT_API = `${BASE}/realms/chance/account`;

  /** The access token of a sign-in with PKCE, for the web app or for Keycloak's account console. */
  const tokenThrough = async (open: Browser, clientId: string, redirectUri: string, scope: string, username: string): Promise<string> => {
    const verifier = randomUUID() + randomUUID();
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    const login = await open(authorizeUrl(clientId, { redirect_uri: redirectUri, scope, code_challenge: challenge, code_challenge_method: "S256" }));
    // Not followed: the console is a page of this Keycloak, and it would spend the code.
    const back = await open(formAction(login.html), { username, password: PASSWORD });
    const code = new URL(back.location ?? redirectUri).searchParams.get("code") ?? "";
    return tokenFor("chance", { grant_type: "authorization_code", client_id: clientId, code, redirect_uri: redirectUri, code_verifier: verifier });
  };
  const readAccount = async (token: string): Promise<number> => (await fetch(ACCOUNT_API, { headers: { authorization: `Bearer ${token}`, accept: "application/json" } })).status;

  it("is never one that outlives the session: nobody holds the right to an offline token, and no client offers one", async () => {
    const admin = await masterToken();
    const name = `offline-${randomUUID().slice(0, 8)}`;
    const id = await createUser(admin, name, { password: PASSWORD });
    const held = await api(admin, "GET", `/users/${id}/role-mappings/realm/composite`);
    expect((held.json as Json[]).map((role) => role["name"])).not.toContain("offline_access");
    const asked = tokensFor("chance", { grant_type: "password", client_id: "admin-cli", username: name, password: PASSWORD, scope: "openid offline_access" });
    await expect(asked).rejects.toThrow(/invalid_scope.*offline_access/);
  });

  it("carries platform-admin for a platform admin and no other role, and is no token for the account API", async () => {
    const admin = await masterToken();
    const plain = `plain-${randomUUID().slice(0, 8)}`;
    await createUser(admin, plain);
    const operator = `operator-${randomUUID().slice(0, 8)}`;
    const operatorId = await createUser(admin, operator);
    const role = (await api(admin, "GET", "/roles/platform-admin")).json;
    expect((await api(admin, "POST", `/users/${operatorId}/role-mappings/realm`, [role])).status).toBe(204);

    for (const [username, realmAccess] of [
      [plain, undefined],
      [operator, { roles: ["platform-admin"] }],
    ] as const) {
      const token = await tokenThrough(browser(), "web", REDIRECT_URI, SIGN_IN_SCOPE, username);
      const says = claims(token);
      expect(says, username).toMatchObject({ aud: "chance", azp: "web", email: `${username}@example.com`, email_verified: true, preferred_username: username });
      expect(says["realm_access"], username).toEqual(realmAccess);
      expect(says["resource_access"], username).toBeUndefined();
      expect(await readAccount(token), username).toBe(401);
    }
  });

  it("leaves the account console its own way in", async () => {
    const username = `console-${randomUUID().slice(0, 8)}`;
    await createUser(await masterToken(), username);
    expect(await readAccount(await tokenThrough(browser(), "account-console", `${ACCOUNT_API}/`, "openid", username))).toBe(200);
  });
});

describe("a refresh token", () => {
  it("works once more for whoever lost the answer, and then ends what the client got from the session", async () => {
    const username = `renew-${randomUUID().slice(0, 8)}`;
    await createUser(await masterToken(), username);
    const clientId = `it-${username}`;
    await clientLikeWeb(clientId);
    const renew = (tokens: Json): Promise<Json> => tokensFor("chance", { grant_type: "refresh_token", client_id: clientId, refresh_token: tokens["refresh_token"] as string });

    const open = browser();
    const first = await redeem(clientId, (await signIn(open, authorizeUrl(clientId, { scope: SIGN_IN_SCOPE }), username, "Integration-test-1")).location);
    await renew(first);
    // The answer above never arrived: the same token again, and the session goes on with what this one brings.
    const repeated = await renew(first);
    const next = await renew(repeated);

    await expect(renew(first)).rejects.toThrow("invalid_grant");
    await expect(renew(next)).rejects.toThrow("invalid_grant");
    // Keycloak's own session lives on, so the app gets new tokens without a password.
    expect((await open(authorizeUrl(clientId, { scope: SIGN_IN_SCOPE, prompt: "none" }))).location).toMatch(/[?&]code=/);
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

    // The web client allows the browser login only; a password login is the shorter way to a token.
    const clientId = `it-${tenantId.slice(0, 8)}`;
    await clientLikeWeb(clientId, { standardFlowEnabled: false, directAccessGrantsEnabled: true });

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
    expect(token["aud"]).toBe("chance");
    // The requested organization and no other, with the member's group there; the tenant role is no realm role.
    expect(token["organization"]).toEqual({ [tenantId]: { groups: ["/trader"] } });
    expect(token["realm_access"]).toBeUndefined();

    expect((await tokenIn(otherTenant))["organization"]).toEqual({ [otherTenant]: { groups: ["/tenant-admin"] } });
  });
});
