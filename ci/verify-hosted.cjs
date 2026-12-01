"use strict";

// Read-only acceptance checks, run against an explicitly selected staging or live origin.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const crypto = require("node:crypto");
const { chromium } = require("../backend/node_modules/playwright");

async function verify() {
  const [site, commit, manifestPath] = process.argv.slice(2);
  const origin = new URL(site).origin;
  assert(site === origin && origin.startsWith("https://") && /^[0-9a-f]{40}$/.test(commit),
    "Usage: node ci/verify-hosted.cjs HTTPS_ORIGIN FULL_COMMIT VERIFIED_MANIFEST");
  const manifest = JSON.parse(fs.readFileSync(manifestPath));
  assert.equal(manifest.commit, commit);
  const browser = await chromium.launch({ headless: true });
  try {
    const context = await browser.newContext({ serviceWorkers: "block" });
    const api = context.request;
    const version = await api.get(origin + "/version.json", { maxRedirects: 0 });
    assert.equal(version.status(), 200, "Origin must serve the candidate version");
    assert.equal((await version.json()).commit, commit);
    const ready = await (await api.get(origin + "/api/ready")).json();
    assert(ready.ready && ready.application_ready && ready.readiness?.valid, "Backend or sandbox lease unready");
    assert.equal(ready.release?.base_commit || ready.revision, commit, "Backend release differs from website");
    const auth = await (await api.get(origin + "/api/auth/config")).json();
    assert(auth.google && auth.require_authentication && !auth.local_login && !auth.registration);
    for (const endpoint of ["/api/auth/me", "/api/samples", "/api/samples/1"]) {
      assert.equal((await api.get(origin + endpoint, { maxRedirects: 0 })).status(), 401, endpoint);
    }

    const page = await context.newPage();
    const responses = [];
    page.on("response", r => responses.push(r));
    for (let visit = 0; visit < 2; visit++) {
      responses.length = 0;
      const home = visit === 0 ? await page.goto(origin + "/") : await page.reload();
      assert.equal(home.status(), 200);
      assert.equal(crypto.createHash("sha256").update(await home.body()).digest("hex"), manifest.sha256["website/index.html"]);
      assert(await page.getByRole("button", { name: "Sign in with Google" }).isVisible());
      assert(!await page.locator('input[type="password"]:visible').count());
      assert(await page.locator(".ad-banner:visible").count() > 0);
      for (const response of responses) {
        const u = new URL(response.url());
        if (u.origin !== origin) {
          assert(!u.pathname.startsWith("/api/"), "API call left the selected origin");
          continue;
        }
        if (u.pathname.startsWith("/api/") || u.pathname === "/") continue;
        const expected = manifest.sha256["website" + u.pathname];
        assert(expected, "Origin served an asset outside the release: " + u.pathname);
        assert.equal(crypto.createHash("sha256").update(await response.body()).digest("hex"), expected, u.pathname);
      }
    }
    const start = page.waitForResponse(r => r.url() === origin + "/api/auth/google");
    await page.getByRole("button", { name: "Sign in with Google" }).click({ noWaitAfter: true });
    const redirect = await start;
    assert([302, 303, 307].includes(redirect.status()));
    const provider = new URL((await redirect.allHeaders()).location);
    assert.equal(provider.origin, "https://accounts.google.com");
    assert.equal(provider.searchParams.get("redirect_uri"), origin + "/api/auth/callback");
    assert(provider.searchParams.has("state") && provider.searchParams.has("code_challenge"));
    console.log("Verified hosted candidate " + commit + " at " + origin);
  } finally {
    await browser.close();
  }
}
verify().catch(error => { console.error(error.message); process.exitCode = 1; });
