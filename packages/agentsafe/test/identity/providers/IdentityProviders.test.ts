import type { JWTPayload } from "jose";
import { describe, expect, it } from "vitest";
import { providerRules } from "../../../src/identity/providers/IdentityProviders.js";

/**
 * Tokens shaped as Okta and Auth0 document their access tokens, and as a
 * Keycloak 26.8.4 server issued them. Every name and id here is made up.
 */
const act = (...names: readonly string[]): object =>
  names.reduceRight<object>((inner, sub) => ({ act: { sub, ...inner } }), {});

describe("Okta's access tokens", () => {
  const okta = providerRules("okta");
  const read = (claims: JWTPayload) =>
    okta.caller({ iss: "https://acme.example/oauth2/default", ...claims }, "api://default");
  const own = { cid: "0oaAgent", sub: "0oaAgent", scp: ["payments.write"] };
  const person = {
    cid: "0oaApp",
    uid: "00uJordan",
    sub: "jordan@company.example",
    scp: ["a", "b"],
  };

  it("finds the keys of a custom authorization server, and of no other issuer", () => {
    expect(okta.keysUrl("https://acme.example/oauth2/default")).toBe(
      "https://acme.example/oauth2/default/v1/keys",
    );
    expect(okta.keysUrl("https://id.acme.example/oauth2/aus1b-2_c")).toBe(
      "https://id.acme.example/oauth2/aus1b-2_c/v1/keys",
    );
    for (const issuer of [
      "https://acme.example", // the organization's own server: for Okta alone to check
      "https://acme.example/oauth2/",
      "https://acme.example/oauth2/default/",
      "https://acme.example/oauth2/default/v1",
      "http://acme.example/oauth2/default",
      "https://acme.example@evil.example/oauth2/default",
      "x https://acme.example/oauth2/default",
      "https://ACME.example/oauth2/default",
      "https://acme.example/oauth2/default".replace(".example", ".example."),
      "https://acme..example/oauth2/default",
    ]) {
      expect(okta.keysUrl(issuer), issuer).toBeNull();
    }
  });

  it("reads an application's own token, a person's, and the chain behind one", () => {
    expect(read(own)).toEqual({
      application: "0oaAgent",
      person: null,
      before: [],
      grants: ["payments.write"],
    });
    expect(read(person)).toEqual({
      application: "0oaApp",
      person: "00uJordan",
      before: [],
      grants: ["a", "b"],
    });
    expect(read({ ...person, ...act("0oaApp", "0oaPlanner") })).toMatchObject({
      application: "0oaApp",
      person: "00uJordan",
      before: ["0oaPlanner"],
    });
  });

  it.each<[string, JWTPayload]>([
    ["no application", { ...person, cid: undefined }],
    ["an application that is not text", { ...person, cid: ["0oaApp"] }],
    ["no subject", { ...person, sub: undefined as unknown as string }],
    ["a person's that lost its uid, which would read as nobody's", { ...person, uid: undefined }],
    ["a uid that is not text", { ...person, uid: 7 }],
    ["an application's own with a person bound to it", { ...own, uid: "00uJordan" }],
    ["an application's own that someone acts for", { ...own, ...act("0oaAgent") }],
    [
      "an application that began a chain, and no person",
      { cid: "0oaApp", sub: "0oaPlanner", ...act("0oaApp") },
    ],
    ["another application acting than the one it is for", { ...person, ...act("0oaOther") }],
    ["a chain it cannot read", { ...person, act: { sub: "0oaApp", act: "0oaPlanner" } }],
    [
      "an actor of another issuer",
      { ...person, act: { sub: "0oaApp", iss: "https://other.example" } },
    ],
    ["a chain too long", { ...person, ...act("0oaApp", "b", "c", "d", "e") }],
  ])("refuses a token with %s", (_, claims) => {
    expect(read(claims)).toBeNull();
  });
});

describe("Auth0's access tokens", () => {
  const auth0 = providerRules("auth0");
  const read = (claims: JWTPayload) =>
    auth0.caller({ iss: "https://acme.example/", ...claims }, "https://gateway.example");
  const own = {
    azp: "client1",
    sub: "client1@clients",
    gty: "client-credentials",
    scope: "payments:write",
  };
  const person = { azp: "app1", sub: "auth0|jordan", scope: "openid mcp:tools" };

  it("finds a tenant's keys from its issuer, slash included", () => {
    expect(auth0.keysUrl("https://acme.example/")).toBe(
      "https://acme.example/.well-known/jwks.json",
    );
    for (const issuer of [
      "https://acme.example",
      "https://acme.example/x/",
      "http://acme.example/",
      "https://acme.example@evil.example/",
      "https://ACME.example/",
      "https://-acme.example/",
    ]) {
      expect(auth0.keysUrl(issuer), issuer).toBeNull();
    }
  });

  it("reads an application's own token in either profile, and an agent's", () => {
    const expected = {
      application: "client1",
      person: null,
      before: [],
      grants: ["payments:write"],
    };
    expect(read(own)).toEqual(expected);
    const { azp, ...rest } = own;
    expect(read({ ...rest, gty: undefined, client_id: azp })).toEqual(expected);
    const agent = {
      ...own,
      sub: "agt_1a2b3c",
      sub_profile: "ai_agent",
      client_profile: "service ai_agent",
    };
    expect(read(agent)).toEqual(expected);
    expect(read({ ...agent, gty: undefined })).toEqual(expected);
  });

  it("reads the tokens of an API that asks for agent claims", () => {
    const service = { azp: "client1", sub: "client1", sub_profile: "service" };
    expect(read(service)).toMatchObject({ application: "client1", person: null });
    const agent = { sub: "agt_1", client_id: "client1", sub_profile: "ai_agent" };
    const signedIn = { azp: "client1", sub: "auth0|jordan", sub_profile: "user" };
    expect(read({ ...signedIn, act: agent })).toMatchObject({
      application: "client1",
      person: "auth0|jordan",
      before: [],
    });
    const through = { ...agent, act: { sub: "agt_2", client_id: "planner", act: { sub: "spa" } } };
    expect(read({ ...signedIn, act: through })).toMatchObject({ before: ["planner", "spa"] });
    // Another application's account is not this one's agent, whatever the other claims say.
    const other = { ...agent, sub: "client2@clients", gty: "client-credentials" };
    expect(read(other)).toBeNull();
    for (const act of [
      { ...agent, client_id: "client2" },
      { ...agent, client_id: 7 },
      { ...agent, act: { sub: "agt_2", client_id: "" } },
    ]) {
      expect(read({ ...signedIn, act })).toBeNull();
    }
  });

  it("reads a person's token in either profile, and the chain behind one", () => {
    const expected = {
      application: "app1",
      person: "auth0|jordan",
      before: [],
      grants: ["openid", "mcp:tools"],
    };
    expect(read(person)).toEqual(expected);
    expect(read({ ...person, gty: "refresh_token", sub_profile: "user" })).toEqual(expected);
    const { azp, ...rest } = person;
    expect(read({ ...rest, client_id: azp })).toEqual(expected);
    expect(read({ ...person, ...act("app1", "planner", "spa") })).toMatchObject({
      application: "app1",
      person: "auth0|jordan",
      before: ["planner", "spa"],
    });
    const issued = {
      sub: "app1",
      iss: "https://acme.example/",
      act: { sub: "spa", iss: "https://acme.example/" },
    };
    expect(read({ ...person, act: issued })).toMatchObject({ before: ["spa"] });
  });

  it.each<[string, JWTPayload]>([
    ["no application", { ...person, azp: undefined }],
    ["two applications", { ...person, client_id: "app2" }],
    ["no subject", { ...person, sub: undefined as unknown as string }],
    ["another application's own subject", { ...own, sub: "client2@clients" }],
    ["a subject that is no person's id", { ...person, sub: "jordan" }],
    ["a person's id and the grant of an application", { ...person, gty: "client-credentials" }],
    ["an application's own got some other way", { ...own, gty: "password" }],
    ["an application's own that someone acts for", { ...own, ...act("client1") }],
    [
      "an agent's own that someone acts for",
      { ...own, sub: "agt_1", sub_profile: "ai_agent", ...act("client1") },
    ],
    [
      "a person's id marked as an agent",
      { ...person, sub_profile: "ai_agent", client_profile: "ai_agent" },
    ],
    [
      "an agent's id with that one sign alone",
      { azp: "app1", sub: "agt_1", sub_profile: "ai_agent" },
    ],
    ["its client's id as the subject, unmarked", { azp: "app1", sub: "app1" }],
    ["a person's id marked as a service", { ...person, sub_profile: "service" }],
    ["another application acting than the one it is for", { ...person, ...act("app2") }],
    [
      "an application that began a chain, and no person",
      { azp: "app1", sub: "planner@clients", ...act("app1") },
    ],
    [
      "an actor of another issuer",
      { ...person, act: { sub: "app1", iss: "https://other.example/" } },
    ],
    ["a chain too long", { ...person, ...act("app1", "b", "c", "d", "e") }],
  ])("refuses a token with %s", (_, claims) => {
    expect(read(claims)).toBeNull();
  });
});

describe("Keycloak's access tokens", () => {
  const keycloak = providerRules("keycloak");
  const read = (claims: JWTPayload) =>
    keycloak.caller(
      { iss: "https://id.acme.example/realms/agents", typ: "Bearer", ...claims },
      "g",
    );
  const own = {
    azp: "worker",
    client_id: "worker",
    sub: "3dd55a75-a753-456a-bbab-711cd1c1baf5",
    scope: "profile payments",
    preferred_username: "service-account-worker",
  };
  const person = {
    azp: "app",
    sub: "bace8582-278a-40e1-8f38-c09611e8ef00",
    sid: "8cELEf0Suu021EOOJhsO29-k",
    scope: "profile",
    preferred_username: "mira.vale",
  };
  const { sid: _sid, ...sessionless } = person;
  void _sid;
  /** What delegation issues: no session, and the agent's service account with its client beside it. */
  const delegated = {
    ...sessionless,
    azp: "planner",
    act: { sub: "b371be6f-1acb-4658-acaa-2ea588a7d3b4", client_id: "planner" },
  };

  it("finds a realm's keys, on any port and under any path", () => {
    for (const issuer of [
      "https://id.acme.example/realms/agents",
      "https://id.acme.example:8443/realms/agents",
      "https://id.acme.example/realms/agents".replace("id.acme.example", "keycloak"),
      "https://acme.example/auth/realms/agents_2",
      "https://acme.example/auth.v2/realms/agents.eu",
    ]) {
      expect(keycloak.keysUrl(issuer)).toBe(`${issuer}/protocol/openid-connect/certs`);
    }
    for (const issuer of [
      "https://id.acme.example",
      "https://id.acme.example/realms/agents/",
      "https://id.acme.example/realms/",
      "https://id.acme.example/realms/../admin",
      "https://id.acme.example/realms/..",
      "https://id.acme.example/../realms/agents",
      "https://id.acme.example/realms/agents".replace("id.", "id.."),
      "https://id.acme.example/realms/agents".replace("id.", "id-."),
      "https://id.acme.example:8443/realms/agents".replace("8443", "99999"),
      "http://id.acme.example/realms/agents",
      "https://ID.acme.example/realms/agents",
      "https://id.acme.example@evil.example/realms/agents",
      "https://id.acme.example/realms/agents?x=/realms/agents",
    ]) {
      expect(keycloak.keysUrl(issuer), issuer).toBeNull();
    }
  });

  it("reads an application's own token, a person's, and one a person delegated", () => {
    expect(read(own)).toEqual({
      application: "worker",
      person: null,
      before: [],
      grants: ["profile", "payments"],
    });
    expect(read(person)).toMatchObject({ application: "app", person: person.sub, before: [] });
    const allowed = { ...person, may_act: delegated.act };
    expect(read(allowed)).toMatchObject({ application: "app", person: person.sub });
    for (const jti of ["onrtac:1", "onrtdg:1", "onrtrt:1", "an-id-in-another-form"]) {
      expect(read({ ...person, jti }), jti).toMatchObject({ person: person.sub });
    }
    expect(read({ ...own, jti: "trrtcc:1" })).toMatchObject({ application: "worker" });
    expect(read({ ...delegated, jti: "trrtte:1" })).toMatchObject({
      application: "planner",
      person: person.sub,
      before: [],
    });
  });

  it.each<[string, JWTPayload]>([
    ["the kind of an ID token", { ...person, typ: "ID" }],
    ["the kind of a refresh token", { ...person, typ: "Refresh" }],
    ["no application", { ...person, azp: undefined }],
    ["no subject", { ...person, sub: undefined as unknown as string }],
    [
      "another application's account, which an exchange leaves where a person's would be",
      { ...sessionless, azp: "worker", preferred_username: "service-account-planner" },
    ],
    [
      "another application's account in a session, without its name",
      { ...person, azp: "worker", preferred_username: undefined },
    ],
    ["an application's own, in a session", { ...person, jti: "trrtcc:1" }],
    ["a person who was never there", { ...person, jti: "onrtna:1" }],
    ["work handed on by an application it does not name", { ...person, jti: "onrtte:1" }],
    [
      "an exchanged account without its name",
      { ...sessionless, azp: "worker", preferred_username: undefined },
    ],
    [
      "an application's account in a session",
      { ...person, preferred_username: "Service-Account-x" },
    ],
    ["an application's own claims and a person's session", { ...own, sid: "s" }],
    ["another client than the one it is for", { ...own, client_id: "planner" }],
    ["an application's own that someone acts for", { ...own, act: delegated.act }],
    ["an administrator acting for a person", { ...delegated, act: { sub: person.sub } }],
    ["another application acting", { ...delegated, azp: "worker" }],
  ])("refuses a token with %s", (_, claims) => {
    expect(read(claims)).toBeNull();
  });
});
