"use strict";

const express = require("express");
const crypto = require("node:crypto");
const config = require("../config");
const users = require("../store/userStore");
const { readCookie, setSessionCookie, sessionToken } = require("./session");

const ISSUER = "https://accounts.google.com";
const BROWSER_COOKIE = "sentinel_oidc";
let clientPromise;

async function googleClient() {
  if (!clientPromise) {
    clientPromise = (async () => {
      const oidc = await import("openid-client");
      const client = await oidc.discovery(new URL(ISSUER), config.googleClientId, config.googleClientSecret, undefined,
        { timeout: 10, execute: [oidc.enableNonRepudiationChecks] });
      return { oidc, client };
    })().catch((err) => { clientPromise = null; throw err; });
  }
  return clientPromise;
}

function browserCookie(res, token, age = 600) {
  res.append("Set-Cookie", `${BROWSER_COOKIE}=${token}; Path=/api/auth; HttpOnly; SameSite=Lax; Max-Age=${age}${config.cookieSecure ? "; Secure" : ""}`);
}

function enabled() { return Boolean(config.googleClientId && config.googleClientSecret); }

function createGoogleRouter(getClient = googleClient) {
  const router = express.Router();
  router.get("/auth/google", async (req, res) => {
    if (!enabled()) return res.status(503).json({ error: "google_not_configured" });
    try {
      if (!await users.authAttempt(`google:${req.ip}`, 30)) return res.status(429).json({ error: "too_many_attempts" });
      const { oidc, client } = await getClient();
      const state = oidc.randomState();
      const nonce = oidc.randomNonce();
      const verifier = oidc.randomPKCECodeVerifier();
      const browser = crypto.randomBytes(32).toString("base64url");
      await users.saveOidcState({ state, browser, nonce, verifier });
      const url = oidc.buildAuthorizationUrl(client, {
        redirect_uri: new URL(config.googleCallbackPath, config.publicOrigin).href,
        scope: "openid profile", state, nonce,
        code_challenge: await oidc.calculatePKCECodeChallenge(verifier), code_challenge_method: "S256",
      });
      browserCookie(res, browser);
      return res.redirect(302, url.href);
    } catch (_) {
      return res.status(503).json({ error: "google_unavailable", message: "Google sign-in is temporarily unavailable." });
    }
  });

  router.get("/auth/callback", async (req, res) => {
    if (!enabled()) return res.status(503).json({ error: "google_not_configured" });
    browserCookie(res, "", 0);
    try {
      const state = await users.consumeOidcState(req.query.state, readCookie(req, BROWSER_COOKIE));
      if (!state) return res.status(400).json({ error: "invalid_login_state" });
      const { oidc, client } = await getClient();
      // A fixed registered origin avoids forged Host/X-Forwarded-Host redirects.
      const callback = new URL(config.googleCallbackPath, config.publicOrigin);
      for (const [key, value] of Object.entries(req.query)) {
        if (typeof value !== "string") return res.status(400).json({ error: "invalid_callback" });
        callback.searchParams.append(key, value);
      }
      const tokens = await oidc.authorizationCodeGrant(client, callback, {
        expectedState: req.query.state, expectedNonce: state.nonce,
        pkceCodeVerifier: state.verifier, idTokenExpected: true,
      });
      // Library validates issuer/audience/expiry/nonce AND JWS via Google's JWKS.
      const claims = tokens.claims();
      const user = await users.getOrCreateProviderUser(claims.iss, claims.sub, claims.name);
      await users.deleteSession(sessionToken(req));
      setSessionCookie(res, await users.createSession(user.id, config.sessionTtlHours));
      // Access and ID tokens are deliberately neither retained nor logged.
      return res.redirect(303, "/dashboard/home.html");
    } catch (_) {
      return res.status(400).json({ error: "google_login_failed", message: "Google sign-in could not be verified. Start sign-in again." });
    }
  });
  return router;
}

module.exports = { createGoogleRouter, enabled, googleClient };
