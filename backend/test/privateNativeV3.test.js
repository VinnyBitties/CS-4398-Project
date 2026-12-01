"use strict";
require("./helpers/testDb");
const test = require("node:test");
const assert = require("node:assert/strict");
const db = require("../src/db");
const users = require("../src/store/userStore");
const store = require("../src/store/sampleStore");
const {setPreview} = require("../scripts/native-v3-preview");
const {stages} = require("../src/pipeline/stages");

test("private v3 is bound at file admission to the enrolled Google subject", async () => {
  await db.ready;
  const issuer = "https://accounts.google.com";
  const owner = await users.getOrCreateProviderUser(issuer, "test-preview-owner", "Same name");
  const other = await users.getOrCreateProviderUser(issuer, "test-preview-other", "Same name");
  const local = await users.createUser("preview-local", "!test-only");
  const file = async userId => (await store.createFileSample({userId, sha256:"ab".repeat(32), originalFilename:"benign.exe", fileSize:1, storedPath:"unused", native_v3_preview:true})).sampleId;
  const original = await file(owner.id);
  await assert.rejects(setPreview("enable", local.id), /verified Google/);
  await setPreview("enable",owner.id);
  await assert.rejects(setPreview("enable",other.id), /already enrolled/);
  const selected = await file(owner.id), control = await file(other.id), guest = await file(null);
  const link = (await store.createLinkSample({userId:owner.id,sha256:"ef".repeat(32),url:"https://example.org"})).sampleId;
  await setPreview("disable",owner.id);
  const subsequent = await file(owner.id);
  const stage = stages.find(s => s.name === "unified_ml");
  for (const id of [original,selected,control,guest,link,subsequent]) {
    const sample=await store.getSampleRow(id), view=await store.getSampleView(id);
    assert.equal(Boolean(sample.native_v3_preview),id===selected);
    assert.equal(view.experimental_ml_display,id===selected?"native-v3":undefined);
    const ml=await stage.run(sample,{reports:{},stageStates:{}});
    assert.equal(ml.report.model_version,id===selected?"thcrull-native-v3-supplement02-rf-fixed":null);
    if (id===selected) {
      assert.equal(store.canView(sample,other.id),false);
      assert.deepEqual(ml.report.input_completeness.missing,["static_analysis","sandbox"]);
    }
  }
});
test.after(()=>db.close());
