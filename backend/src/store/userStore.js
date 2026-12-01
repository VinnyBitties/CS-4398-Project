"use strict";

/**
 * All SQL for users and sessions. Session tokens are generated here and only
 * their SHA-256 is written to the database.
 */

const crypto = require("node:crypto");
const db = require("../db");
const { canReviewSignatures } = require("../auth/reviewers");

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function publicUser(row) {
  if (!row) return null;
  const google = row.is_google === true || row.is_google === 1;
  return { id: row.id, username: google ? null : row.username,
    displayName: displayName(row.display_name) || (google ? "Google account" : row.username),
    can_review_signatures: !google && canReviewSignatures(row), created_at: row.created_at };
}

function displayName(value) {
  if (typeof value !== "string") return null;
  const name = value.normalize("NFC").replace(/[\u0000-\u001f\u007f-\u009f]/g, " ").replace(/\s+/g, " ").trim();
  return name ? Array.from(name).slice(0, 100).join("") : null;
}

/** Returns the new user, or null if the username is taken (case-insensitive). */
async function createUser(username, passwordHash) {
  try {
    const id = await db.insert("INSERT INTO users (username, password_hash) VALUES (?, ?)", [username, passwordHash]);
    return publicUser(await db.get("SELECT * FROM users WHERE id = ?", [id]));
  } catch (err) {
    if (db.isUniqueViolation(err)) return null;
    throw err;
  }
}

function getUserByUsername(username) {
  return db.get("SELECT * FROM users WHERE lower(username) = lower(?)", [username]);
}

/** Starts a session and returns the raw token for the cookie. */
async function createSession(userId, ttlHours) {
  const now = db.now();
  await db.run("DELETE FROM sessions WHERE expires_at <= ?", [now]);
  const token = crypto.randomBytes(32).toString("base64url");
  const expiresAt = new Date(Date.now() + ttlHours * 3600 * 1000).toISOString();
  await db.run("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)", [
    hashToken(token),
    userId,
    expiresAt,
  ]);
  await db.run("UPDATE users SET last_login_at = ? WHERE id = ?", [now, userId]);
  const old = await db.all("SELECT id FROM sessions WHERE user_id = ? ORDER BY id DESC LIMIT 100 OFFSET 10", [userId]);
  for (const row of old) await db.run("DELETE FROM sessions WHERE id = ?", [row.id]);
  return token;
}

async function getUserForToken(token) {
  if (!token) return null;
  const row = await db.get(
    `SELECT u.id, u.username, u.display_name, u.created_at,
            EXISTS(SELECT 1 FROM provider_identities p WHERE p.user_id = u.id AND p.issuer = 'https://accounts.google.com') AS is_google
     FROM sessions s JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ? AND s.expires_at > ?`,
    [hashToken(token), db.now()]
  );
  return publicUser(row);
}

async function deleteSession(token) {
  if (token) await db.run("DELETE FROM sessions WHERE token_hash = ?", [hashToken(token)]);
}

// A provider subject is the identity. Never link by email or a display name.
async function getOrCreateProviderUser(issuer, subject, name) {
  if (issuer !== "https://accounts.google.com" || typeof subject !== "string" || !subject || subject.length > 255) {
    throw new Error("Invalid provider identity");
  }
  return db.transaction(async (tx) => {
    if (db.dialect === "postgres") await tx.get("SELECT pg_advisory_xact_lock(439801)");
    const row = await tx.get("SELECT u.id, u.username, u.display_name, u.created_at FROM provider_identities p JOIN users u ON u.id = p.user_id WHERE p.issuer = ? AND p.subject = ?", [issuer, subject]);
    const profileName = displayName(name);
    if (row) {
      if (profileName && profileName !== row.display_name) {
        await tx.run("UPDATE users SET display_name = ? WHERE id = ?", [profileName, row.id]);
        row.display_name = profileName;
      }
      return publicUser({ ...row, is_google: true });
    }
    const username = `google_${crypto.randomBytes(12).toString("hex")}`;
    const id = await tx.insert("INSERT INTO users (username, password_hash, display_name) VALUES (?, ?, ?)", [username, "!oidc-only", profileName]);
    await tx.run("INSERT INTO provider_identities (issuer, subject, user_id) VALUES (?, ?, ?)", [issuer, subject, id]);
    return publicUser({ ...await tx.get("SELECT * FROM users WHERE id = ?", [id]), is_google: true });
  });
}

async function saveOidcState({ state, browser, nonce, verifier }) {
  return db.transaction(async (tx) => {
    if (db.dialect === "postgres") await tx.get("SELECT pg_advisory_xact_lock(439802)");
    await tx.run("DELETE FROM oidc_states WHERE expires_at <= ?", [db.now()]);
    const row = await tx.get("SELECT COUNT(*) AS n FROM oidc_states");
    if (Number(row.n) >= 1000) throw new Error("Login capacity reached");
    await tx.run("INSERT INTO oidc_states (state_hash, browser_hash, nonce, verifier, expires_at) VALUES (?, ?, ?, ?, ?)",
      [hashToken(state), hashToken(browser), nonce, verifier, new Date(Date.now() + 600000).toISOString()]);
  });
}

async function consumeOidcState(state, browser) {
  if (typeof state !== "string" || state.length > 256 || typeof browser !== "string" || browser.length > 256) return null;
  return db.transaction(async (tx) => {
    const row = await tx.get("SELECT * FROM oidc_states WHERE state_hash = ? AND browser_hash = ? AND expires_at > ?",
      [hashToken(state), hashToken(browser), db.now()]);
    if (!row) return null;
    // Atomic delete means concurrent callbacks cannot redeem the same state.
    const deleted = await tx.run("DELETE FROM oidc_states WHERE state_hash = ?", [row.state_hash]);
    return deleted.changes === 1 ? row : null;
  });
}

// Persistent rate limiter shared by all application processes, capped in size.
async function authAttempt(key, max, windowMs = 900000) {
  return db.transaction(async (tx) => {
    if (db.dialect === "postgres") await tx.get("SELECT pg_advisory_xact_lock(439803)");
    await tx.run("DELETE FROM auth_attempts WHERE expires_at <= ?", [db.now()]);
    const keyHash = hashToken(key);
    const row = await tx.get("SELECT count FROM auth_attempts WHERE key_hash = ?", [keyHash]);
    if (row) {
      if (Number(row.count) >= max) return false;
      await tx.run("UPDATE auth_attempts SET count = count + 1 WHERE key_hash = ?", [keyHash]);
    } else {
      const count = await tx.get("SELECT COUNT(*) AS n FROM auth_attempts");
      if (Number(count.n) >= 10000) return false;
      await tx.run("INSERT INTO auth_attempts (key_hash, count, expires_at) VALUES (?, 1, ?)", [keyHash, new Date(Date.now() + windowMs).toISOString()]);
    }
    return true;
  });
}

function clearAuthAttempt(key) { return db.run("DELETE FROM auth_attempts WHERE key_hash = ?", [hashToken(key)]); }

module.exports = { publicUser, createUser, getUserByUsername, createSession, getUserForToken, deleteSession, getOrCreateProviderUser, saveOidcState, consumeOidcState, authAttempt, clearAuthAttempt };
