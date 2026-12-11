"use strict";

// Preloaded by `npm test` (node --import). The backend talks to the team's
// sandbox VM by default; tests must never send files to it, so the sandbox
// and behavioral ML stages are turned off here. dotenv does not override
// variables that are already set, so a developer's .env can't turn it back on.
// Tests of the sandbox stage itself build it with a fake detonate function.
process.env.SANDBOX_URL = "off";
