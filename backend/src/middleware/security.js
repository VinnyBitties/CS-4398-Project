"use strict";

const config = require("../config");

function validateSecurityConfig() {
  const origin = new URL(config.publicOrigin);
  if (origin.origin !== config.publicOrigin || origin.username || origin.password) throw new Error("PUBLIC_ORIGIN must be an origin without a path or credentials");
  if (config.production && (origin.protocol !== "https:" || !config.cookieSecure)) throw new Error("Production requires HTTPS PUBLIC_ORIGIN and COOKIE_SECURE=true");
  if (process.env.TRUSTED_PROXIES && process.env.TRUST_PROXY && process.env.TRUSTED_PROXIES !== process.env.TRUST_PROXY) throw new Error("Conflicting proxy allowlists");
  if (config.trustedProxies.some((value) => ["true", "0.0.0.0/0", "::/0"].includes(value) || /^\d+$/.test(value))) throw new Error("TRUSTED_PROXIES must list only actual proxy IPs or CIDRs");
}

function securityHeaders(req, res, next) {
  res.set("X-Content-Type-Options", "nosniff");
  res.set("Referrer-Policy", "no-referrer");
  res.set("X-Frame-Options", "DENY");
  res.set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
  if (config.production) res.set("Strict-Transport-Security", "max-age=31536000");
  return next();
}

function protectApi(req, res, next) {
  res.set("Cache-Control", "no-store");
  if (!["GET", "HEAD", "OPTIONS"].includes(req.method)) {
    const origin = req.headers.origin;
    const allowed = origin === config.publicOrigin || (!config.production &&
      (config.corsOrigins.includes(origin) || origin === `${req.protocol}://${req.get("host")}`));
    // Browser POSTs carry Origin. Production API clients must send the exact
    // configured origin too. Never fall back to attacker-supplied Host headers.
    if ((origin && !allowed) || (config.production && (!origin || req.headers["sec-fetch-site"] === "cross-site"))) {
      return res.status(403).json({ error: "csrf_rejected", message: "Request origin is not allowed." });
    }
  }
  return next();
}

module.exports = { validateSecurityConfig, securityHeaders, protectApi };
