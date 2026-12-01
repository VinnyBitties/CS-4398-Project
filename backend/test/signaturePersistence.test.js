"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

test("confirmed signatures and immutable evidence survive a process restart", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sentinel-signature-persistence-"));
  const env = { ...process.env, DATABASE_URL: "", DATABASE_PATH: path.join(directory, "fixture.db") };
  const preamble = `const db = require('./src/db'); const store = require('./src/store/signatureStore');`;
  const write = `${preamble}
    (async () => {
      const user = await require('./src/store/userStore').createUser('fixtureReviewer', 'unused');
      const { sampleId } = await require('./src/store/sampleStore').createFileSample({ sha256: 'a'.repeat(64), originalFilename: 'inert-fixture.exe', fileSize: 4, storedPath: 'inert', userId: user.id });
      const id = await store.recordOccurrence({ id: sampleId, sha256: 'a'.repeat(64) }, { fixture: true });
      const candidate = await store.detail(id);
      await store.review(id, { action: 'confirm', reason: 'Persistence test fixture', expected_version: candidate.version }, user);
      await db.close();
    })().catch(error => { console.error(error); process.exitCode = 1; });`;
  const read = `${preamble}
    (async () => {
      const match = await store.matchHash('a'.repeat(64));
      const detail = await store.detail(match.candidate_id);
      console.log(JSON.stringify(detail)); await db.close();
    })().catch(error => { console.error(error); process.exitCode = 1; });`;
  try {
    const options = { env, cwd: path.resolve(__dirname, ".."), encoding: "utf8" };
    execFileSync(process.execPath, ["-e", write], options);
    const saved = JSON.parse(execFileSync(process.execPath, ["-e", read], options));
    assert.equal(saved.status, "confirmed"); assert.equal(saved.occurrence_count, 1);
    assert.deepEqual(saved.occurrences[0].evidence, { fixture: true });
    assert.equal(saved.reviews[0].reason, "Persistence test fixture");
  } finally {
    assert.equal(path.dirname(directory), path.resolve(os.tmpdir()));
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
