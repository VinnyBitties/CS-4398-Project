"use strict";

/**
 * Accounts and sessions.
 *
 *   POST /api/auth/register  { username, password }  -> 201 { user }  (and signs in)
 *   POST /api/auth/login     { username, password }  -> 200 { user }
 *   POST /api/auth/logout                            -> 204
 *   GET  /api/auth/me                                -> 200 { user } | 401
 *
 * A successful register or login sets the HttpOnly `sentinel_session`
 * cookie; the browser sends it back on every later request. The frontend
 * must call fetch() with `credentials: "include"` when it is served from a
 * different origin than the API.
 */

const express = require("express");
const config = require("../config");
const users = require("../store/userStore");
const { hashPassword, verifyPassword, verifyAgainstDummy } = require("../auth/passwords");
const { setSessionCookie, clearSessionCookie, sessionToken } = require("../auth/session");
const { enabled: googleEnabled } = require("../auth/google");

const router = express.Router();

const USERNAME_RE = /^[A-Za-z0-9_.-]{3,32}$/;
const MIN_PASSWORD = 8;
const MAX_PASSWORD = 128;

// ---- helpers ---------------------------------------------------------------

function readCredentials(req) {
  const body = req.body || {};
  return {
    username: typeof body.username === "string" ? body.username.trim() : "",
    password: typeof body.password === "string" ? body.password : "",
  };
}

async function signIn(req, res, user) {
  await users.deleteSession(sessionToken(req));
  setSessionCookie(res, await users.createSession(user.id, config.sessionTtlHours));
}

// ---- routes ----------------------------------------------------------------

router.post("/auth/register", async (req, res, next) => {
  if (!config.localLoginEnabled || !config.allowRegistration) {
    return res.status(403).json({ error: "registration_closed", message: "New accounts are not being accepted." });
  }
  const { username, password } = readCredentials(req);
  if (config.signatureReviewerUsernames.includes(username.toLowerCase())) {
    return res.status(403).json({ error: "reserved_username", message: "That username is reserved. Contact the application operator." });
  }
  if (!USERNAME_RE.test(username)) {
    return res.status(400).json({
      error: "invalid_username",
      message: "Usernames are 3 to 32 characters: letters, numbers, dot, dash or underscore.",
    });
  }
  if (password.length < MIN_PASSWORD || password.length > MAX_PASSWORD) {
    return res.status(400).json({
      error: "invalid_password",
      message: `Passwords must be ${MIN_PASSWORD} to ${MAX_PASSWORD} characters.`,
    });
  }
  try {
    if (!await users.authAttempt(`register:${req.ip}`, 30)) return res.status(429).json({ error: "too_many_attempts" });
    const user = await users.createUser(username, await hashPassword(password));
    if (!user) {
      return res.status(409).json({ error: "username_taken", message: "That username is already in use." });
    }
    await signIn(req, res, user);
    return res.status(201).json({ user });
  } catch (err) {
    return next(err);
  }
});

router.post("/auth/login", async (req, res, next) => {
  if (!config.localLoginEnabled) return res.status(403).json({ error: "local_login_disabled", message: "Use Google sign-in." });
  const { username, password } = readCredentials(req);
  if (!username || !password) {
    return res.status(400).json({ error: "missing_credentials", message: "Enter a username and password." });
  }
  try {
    if (!await users.authAttempt(`login-ip:${req.ip}`, 60) || !await users.authAttempt(`login:${req.ip}:${username.toLowerCase()}`, config.maxFailedLogins)) {
      return res.status(429).json({ error: "too_many_attempts", message: "Too many login attempts. Try again in 15 minutes." });
    }
    const row = await users.getUserByUsername(username);
    const ok = row ? await verifyPassword(password, row.password_hash) : await verifyAgainstDummy(password);
    if (!ok) {
      // Same message whether the username or the password was wrong.
      return res.status(401).json({ error: "invalid_credentials", message: "Incorrect username or password." });
    }
    await users.clearAuthAttempt(`login:${req.ip}:${username.toLowerCase()}`);
    const user = users.publicUser(row);
    await signIn(req, res, user);
    return res.json({ user });
  } catch (err) {
    return next(err);
  }
});

router.post("/auth/logout", async (req, res, next) => {
  try {
    await users.deleteSession(sessionToken(req));
    clearSessionCookie(res);
    return res.status(204).end();
  } catch (err) {
    return next(err);
  }
});

router.get("/auth/me", (req, res) => {
  if (!req.user) return res.status(401).json({ error: "not_authenticated" });
  return res.json({ user: req.user });
});

router.get("/auth/config", (req, res) => res.json({
  google: googleEnabled(), google_url: "/api/auth/google",
  local_login: config.localLoginEnabled, registration: config.localLoginEnabled && config.allowRegistration,
  require_authentication: config.requireAuthentication,
}));

// Exposed for tests.
router._resetThrottle = () => require("../db").run("DELETE FROM auth_attempts");

module.exports = router;
