import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

// What the chart sets for the running server. A wrong number here still lints, renders and starts; it shows only when many
// people sign in at once.

const pathOf = (file: string): string => fileURLToPath(new URL(`../${file}`, import.meta.url));
const read = (file: string): string => readFileSync(pathOf(file), "utf8");
const values = read("helm/values.yaml");
/** A setting of the ConfigMap, as the default values have it. */
const setting = (name: string): string | undefined => new RegExp(`^ {2}${name}: "?([^"\\n]*)"?$`, "m").exec(values)?.[1];

/** connectionLimit of the role keycloak in the chart of the repository `database`. */
const ROLE_LIMIT = 20;
/** The access test of that chart logs in to every database, Keycloak's too. */
const ACCESS_TEST = 1;

describe("the Pod", () => {
  const deployment = read("helm/templates/deployment.yaml");

  it("stays in the Service while its threads are busy: readiness waits its turn behind the requests", () => {
    const readiness = /^ {2}readiness:\n((?: {4}.*\n)+)/m.exec(values)?.[1] ?? "";
    const seconds = (name: string): number => Number(new RegExp(`^ {4}${name}: (\\d+)$`, "m").exec(readiness)?.[1]);
    expect(seconds("timeoutSeconds")).toBeGreaterThanOrEqual(5);
    expect(seconds("timeoutSeconds")).toBeLessThanOrEqual(seconds("periodSeconds"));
    expect(/readinessProbe:\n(?: {12}.*\n)+/.exec(deployment)?.[0]).toContain("timeoutSeconds: {{ .Values.probes.readiness.timeoutSeconds");
  });

  it("is the only one, and ends before the next begins: two would not share their sessions", () => {
    expect(values).toMatch(/^replicaCount: 1$/m);
    expect(read("helm/values.schema.json")).toMatch(/"replicaCount": \{[^}]*"maximum": 1,/);
    expect(deployment).toMatch(/^ {2}strategy:\n {4}type: Recreate$/m);
  });

  it("runs the version of the image that the chart names", () => {
    const versions = [...read("Dockerfile").matchAll(/^FROM quay\.io\/keycloak\/keycloak:(\S+)@/gm)].map(([, version]) => version);
    expect(versions).toHaveLength(2);
    expect(new Set(versions)).toEqual(new Set([/^appVersion: "(.+)"$/m.exec(read("helm/Chart.yaml"))?.[1]]));
  });
});

describe("the NetworkPolicy", () => {
  const [incoming = "", outgoing = ""] = read("helm/templates/networkpolicy.yaml").split(/^ {2}egress:$/m);
  const section = /^networkPolicy:\n(?:(?: .*)?\n)*/m.exec(values)?.[0] ?? "";
  const internetPorts = /^ {4}internetPorts: \[([\d, ]+)\]$/m.exec(section)?.[1]?.split(", ") ?? [];

  it("limits both directions, and leaves out the smoke test, which asks the Service from outside", () => {
    expect(incoming).toMatch(/^ {2}policyTypes: \["Ingress", "Egress"\]$/m);
    expect(incoming).toContain("{ key: app.kubernetes.io/component, operator: NotIn, values: [smoke-test] }");
  });

  it("opens the way to the database of KC_DB_URL and to no other Pod", () => {
    const [, host = "", port = ""] = /^jdbc:postgresql:\/\/([a-z-]+):(\d+)\//.exec(setting("KC_DB_URL") ?? "") ?? [];
    expect([...section.matchAll(/^ {6}- \{ name: (\S+), ports: \[([\d, ]+)\] \}$/gm)].map(([, name, ports]) => `${name}:${ports}`)).toEqual([`${host}:${port}`]);
  });

  it("opens HTTPS for Google and the port of the mail relay, on public addresses alone", () => {
    expect(internetPorts).toEqual(["443", setting("SMTP_PORT")]);
    expect(outgoing).toContain("cidr: 0.0.0.0/0");
    expect(outgoing).toContain('except: ["10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16"]');
  });

  it("opens DNS, and no way for traces, which Keycloak does not send", () => {
    expect(outgoing).toContain("kubernetes.io/metadata.name: kube-system");
    expect(outgoing.match(/^ {4}- to:$/gm)).toHaveLength(3);
    for (const file of ["helm/values.yaml", "helm/values-prod.yaml", "Dockerfile"]) expect(read(file), file).not.toMatch(/KC_TRACING|OTEL_/);
  });

  it("is on in prod", () => {
    expect(read("helm/values-prod.yaml")).toMatch(/^networkPolicy:\n {2}enabled: true$/m);
  });
});

describe("Keycloak's connections to the database", () => {
  const pool = Number(setting("KC_DB_POOL_MAX_SIZE"));
  const threads = Number(setting("KC_HTTP_POOL_MAX_THREADS"));

  it("stay below what its role may open, with one left for the access test", () => {
    expect(pool).toBeGreaterThan(0);
    expect(pool).toBeLessThan(ROLE_LIMIT - ACCESS_TEST);
  });

  it("are enough for every request that runs, so none waits for a connection until it fails", () => {
    expect(threads).toBeGreaterThan(0);
    expect(threads).toBeLessThan(pool);
  });

  it("are the same in compose.yaml, which the integration tests run", () => {
    const compose = read("compose.yaml");
    for (const [name, value] of [["KC_DB_POOL_MAX_SIZE", pool], ["KC_HTTP_POOL_MAX_THREADS", threads]] as const) expect(compose).toContain(`${name}: "${value}"\n`);
  });

  it("are set by no other values file", () => {
    for (const file of ["helm/values-dev.yaml", "helm/values-prod.yaml"]) expect(read(file), file).not.toMatch(/KC_DB_POOL|KC_HTTP_POOL/);
  });

  const database = pathOf("../database/helm/values.yaml");
  it.skipIf(!existsSync(database))("are measured against the limit database really sets, when that repository is next to this one", () => {
    const role = /^ {2}- name: keycloak\n(?: {4}.*\n)*/m.exec(readFileSync(database, "utf8"))?.[0] ?? "";
    expect(/^ {4}connectionLimit: (\d+)$/m.exec(role)?.[1]).toBe(String(ROLE_LIMIT));
  });
});
