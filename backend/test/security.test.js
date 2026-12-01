"use strict";

require("./helpers/testDb");
const test = require("node:test");
const assert = require("node:assert/strict");
const request = require("supertest");
const express = require("express");
const config = require("../src/config");
const db = require("../src/db");
const users = require("../src/store/userStore");
const { createGoogleRouter } = require("../src/auth/google");
const { loadUser } = require("../src/auth/session");
const { createApp } = require("../src/app");

const originalConfig = { ...config };
test.after(() => Object.assign(config, originalConfig));

test("dashboard HTML and versioned code cannot retain a previous release's identity rendering", async () => {
  config.websiteDir = require("node:path").resolve(__dirname, "../../website");
  const app = createApp();
  for (const path of ["/dashboard/home.html", "/api.js?v=identity-regression", "/retro.css?v=identity-regression"]) {
    const response = await request(app).get(path);
    assert.equal(response.status, 200);
    assert.equal(response.headers["cache-control"], "private, no-store, no-transform, max-age=0");
    assert.equal(response.headers["cloudflare-cdn-cache-control"], "no-store");
  }
  Object.assign(config, originalConfig);
});

test("production requires authentication, same-origin POSTs, secure cookies, and an explicit proxy allowlist", async () => {
  Object.assign(config, { production: true, publicOrigin: "https://app.coinflipdefense.com", cookieSecure: true,
    requireAuthentication: true, localLoginEnabled: true, allowRegistration: true, trustedProxies: ["127.0.0.1/32"] });
  const app = createApp();
  assert.equal((await request(app).get("/api/samples")).status, 401);
  assert.equal((await request(app).post("/api/links").set("Origin", config.publicOrigin).send({ url: "https://example.org" })).status, 401);
  assert.equal((await request(app).post("/api/auth/register").send({ username: "secure-user", password: "test-password-123" })).status, 403);
  assert.equal((await request(app).post("/api/auth/register").set("Origin", "https://evil.example").send({ username: "secure-user", password: "test-password-123" })).status, 403);
  const created = await request(app).post("/api/auth/register").set("Origin", config.publicOrigin).send({ username: "secure-user", password: "test-password-123" });
  assert.equal(created.status, 201);
  assert.match(created.headers["set-cookie"][0], /Secure/);
  assert.match(created.headers["set-cookie"][0], /HttpOnly/);
  assert.equal(created.headers["cache-control"], "no-store");
  assert.equal(created.headers["x-content-type-options"], "nosniff");
  config.cookieSecure = false;
  assert.throws(createApp, /COOKIE_SECURE/);
  Object.assign(config, originalConfig);
});

test("SQLite rollback does not absorb an unrelated concurrent write", async () => {
  if (db.dialect !== "sqlite") return;
  let release;
  let entered;
  const started = new Promise((resolve) => { entered = resolve; });
  const gate = new Promise((resolve) => { release = resolve; });
  const rolledBack = db.transaction(async (tx) => {
    await tx.run("INSERT INTO users (username, password_hash) VALUES ('rollback-me', '!disabled')");
    entered();
    await gate;
    throw new Error("intentional rollback");
  });
  const caught = assert.rejects(rolledBack, /intentional rollback/);
  await started;
  const kept = db.run("INSERT INTO users (username, password_hash) VALUES ('keep-me', '!disabled')");
  release();
  await Promise.all([caught, kept]);
  assert.equal(await db.get("SELECT id FROM users WHERE username = 'rollback-me'"), null);
  assert.ok(await db.get("SELECT id FROM users WHERE username = 'keep-me'"));
});

test("OIDC state is browser-bound, expires, and is consumed exactly once", async () => {
  await users.saveOidcState({ state: "state-a", browser: "browser-a", nonce: "nonce", verifier: "verifier" });
  assert.equal(await users.consumeOidcState("state-a", "wrong-browser"), null);
  const claims = await Promise.all([users.consumeOidcState("state-a", "browser-a"), users.consumeOidcState("state-a", "browser-a")]);
  assert.equal(claims.filter(Boolean).length, 1);
  await users.saveOidcState({ state: "state-expired", browser: "browser", nonce: "nonce", verifier: "verifier" });
  await db.run("UPDATE oidc_states SET expires_at = '2000-01-01T00:00:00.000Z'");
  assert.equal(await users.consumeOidcState("state-expired", "browser"), null);
});

test("Google identity binds to issuer/subject and never links a same-name local account", async () => {
  const local = await users.createUser("google-subject", "!disabled");
  const first = await users.getOrCreateProviderUser("https://accounts.google.com", "google-subject");
  const again = await users.getOrCreateProviderUser("https://accounts.google.com", "google-subject");
  const other = await users.getOrCreateProviderUser("https://accounts.google.com", "different-subject");
  assert.equal(first.id, again.id);
  assert.notEqual(first.id, local.id);
  assert.notEqual(first.id, other.id);
  assert.equal(first.displayName, "Google account");
  assert.equal(first.username, null);
  assert.equal(local.displayName, "google-subject");
  await assert.rejects(users.getOrCreateProviderUser("https://evil.example", "google-subject"));
});

test("provider display names are bounded profile labels and persist across sessions without linking identities", async () => {
  const first = await users.getOrCreateProviderUser("https://accounts.google.com", "name-subject-a", "  Kyle\u0000 Example  ");
  const other = await users.getOrCreateProviderUser("https://accounts.google.com", "name-subject-b", "Kyle Example");
  assert.notEqual(first.id, other.id);
  assert.equal(first.displayName, "Kyle Example");
  const token = await users.createSession(first.id, 1);
  const renamed = await users.getOrCreateProviderUser("https://accounts.google.com", "name-subject-a", "Updated name");
  assert.equal(renamed.id, first.id);
  assert.equal(renamed.username, first.username);
  assert.equal((await users.getUserForToken(token)).displayName, "Updated name");
  assert.equal((await users.getUserForToken(token)).username, null);
  const localWithSimilarName = await users.createUser("google_1234567890abcdef12345678", "!disabled");
  assert.equal(localWithSimilarName.username, "google_1234567890abcdef12345678");
  const absent = await users.getOrCreateProviderUser("https://accounts.google.com", "name-subject-a", { name: "not a string" });
  assert.equal(absent.displayName, "Updated name");
  const bounded = await users.getOrCreateProviderUser("https://accounts.google.com", "name-subject-c", "é".repeat(200));
  assert.equal(Array.from(bounded.displayName).length, 100);
});

test("real OIDC library rejects invalid signatures, issuer, audience, nonce, expiry, and replay", async () => {
  Object.assign(config, { googleClientId: "test-client", googleClientSecret: "test-secret", publicOrigin: "https://app.coinflipdefense.com", cookieSecure: true });
  const oidc = await import("openid-client");
  const jose = await import("jose");
  const keys = await jose.generateKeyPair("RS256");
  const wrongKeys = await jose.generateKeyPair("RS256");
  const jwk = await jose.exportJWK(keys.publicKey);
  Object.assign(jwk, { kid: "test-key", alg: "RS256", use: "sig" });
  const client = new oidc.Configuration({ issuer: "https://accounts.google.com", authorization_endpoint: "https://accounts.google.com/auth",
    token_endpoint: "https://accounts.google.com/token", jwks_uri: "https://accounts.google.com/jwks", response_types_supported: ["code"] }, "test-client", "test-secret");
  client.timeout = 2;
  oidc.enableNonRepudiationChecks(client);
  let nonce;
  let mode = "valid";
  let tokenExchanges = 0;
  client[oidc.customFetch] = async (url, options) => {
    if (String(url).endsWith("/jwks")) return Response.json({ keys: [jwk] });
    assert.ok(String(url).endsWith("/token"));
    tokenExchanges += 1;
    const fields = new URLSearchParams(String(options.body));
    assert.ok(fields.get("code_verifier").length >= 43);
    assert.equal(fields.get("redirect_uri"), "https://app.coinflipdefense.com/api/auth/callback");
    const claims = { nonce: mode === "nonce" ? "wrong-nonce" : nonce, name: "Verified profile name" };
    const token = await new jose.SignJWT(claims).setProtectedHeader({ alg: "RS256", kid: "test-key" })
      .setSubject("verified-subject").setIssuer(mode === "issuer" ? "https://evil.example" : "https://accounts.google.com")
      .setAudience(mode === "audience" ? "wrong-client" : "test-client").setIssuedAt()
      .setExpirationTime(mode === "expiry" ? Math.floor(Date.now() / 1000) - 3600 : "5m")
      .sign(mode === "signature" ? wrongKeys.privateKey : keys.privateKey);
    return Response.json({ access_token: "test-access-token", token_type: "Bearer", id_token: token });
  };
  const app = express();
  app.use("/api", loadUser, createGoogleRouter(async () => ({ oidc, client })));
  const start = async () => {
    const res = await request(app).get("/api/auth/google");
    assert.equal(res.status, 302);
    const redirect = new URL(res.headers.location);
    assert.equal(redirect.searchParams.get("scope"), "openid profile");
    assert.equal(redirect.searchParams.get("code_challenge_method"), "S256");
    nonce = redirect.searchParams.get("nonce");
    return { cookie: res.headers["set-cookie"][0].split(";")[0], query: `?code=test-code&state=${encodeURIComponent(redirect.searchParams.get("state"))}` };
  };
  for (mode of ["signature", "issuer", "audience", "nonce", "expiry"]) {
    const flow = await start();
    const result = await request(app).get("/api/auth/callback" + flow.query).set("Cookie", flow.cookie);
    assert.equal(result.status, 400, mode);
    assert.equal(result.body.error, "google_login_failed", mode);
    assert.ok(!result.headers["set-cookie"].some((value) => value.startsWith("sentinel_session=")));
  }
  mode = "valid";
  const flow = await start();
  const valid = await request(app).get("/api/auth/callback" + flow.query).set("Cookie", flow.cookie);
  assert.equal(valid.status, 303);
  assert.equal(valid.headers.location, "/dashboard/home.html");
  assert.ok(valid.headers["set-cookie"].some((value) => value.startsWith("sentinel_session=") && value.includes("Secure")));
  const session = valid.headers["set-cookie"].find((value) => value.startsWith("sentinel_session=")).split(";")[0].slice("sentinel_session=".length);
  assert.equal((await users.getUserForToken(decodeURIComponent(session))).displayName, "Verified profile name");
  const exchanges = tokenExchanges;
  const replay = await request(app).get("/api/auth/callback" + flow.query).set("Cookie", flow.cookie);
  assert.equal(replay.status, 400);
  assert.equal(replay.body.error, "invalid_login_state");
  assert.equal(tokenExchanges, exchanges);
  Object.assign(config, originalConfig);
});
