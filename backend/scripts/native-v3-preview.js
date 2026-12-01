"use strict";
const db = require("../src/db");

async function setPreview(action, userId) {
  if (!["enable", "disable"].includes(action) || !Number.isSafeInteger(userId) || userId < 1)
    throw new Error("Usage: node scripts/native-v3-preview.js enable|disable USER_ID");
  return db.transaction(async tx => {
    if (action === "disable") {
      await tx.run("DELETE FROM native_v3_preview_accounts WHERE user_id = ?", [userId]);
      return;
    }
    const identities = await tx.all("SELECT issuer, subject FROM provider_identities WHERE user_id = ? AND issuer = ?", [userId, "https://accounts.google.com"]);
    if (identities.length !== 1 || !identities[0].subject) throw new Error("Exactly one verified Google identity is required.");
    const {issuer, subject} = identities[0];
    await tx.run(`INSERT INTO native_v3_preview_accounts (slot, user_id, issuer, subject) VALUES (1, ?, ?, ?)
      ON CONFLICT (slot) DO NOTHING`, [userId, issuer, subject]);
    const row = await tx.get("SELECT user_id, issuer, subject FROM native_v3_preview_accounts WHERE slot = 1");
    if (row?.user_id !== userId || row.issuer !== issuer || row.subject !== subject)
      throw new Error("Another Google identity is already enrolled.");
  });
}
if (require.main === module) {
  const [action, id] = process.argv.slice(2);
  db.ready.then(() => setPreview(action, Number(id)))
    .then(() => console.log("Preview " + (action === "enable" ? "enabled" : "disabled") + " for new files from user " + id))
    .catch(error => { console.error(error.message); process.exitCode = 1; })
    .finally(() => db.close());
}
module.exports = {setPreview};
