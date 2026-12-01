"use strict";

const { StageHttpError } = require("./httpStage");
const SHA256 = /^[a-f0-9]{64}$/;

function requireAcceptanceSettings({ acceptanceSha256, capacity } = {}) {
  if (typeof acceptanceSha256 !== "string" || !SHA256.test(acceptanceSha256) ||
      !Number.isSafeInteger(capacity) || capacity < 1 || capacity > 5) {
    throw new StageHttpError("Sandbox acceptance pin and bounded capacity are required", "SANDBOX_ACCEPTANCE_CONFIG_INVALID");
  }
}

function acceptedReadiness(state, options, now = Date.now()) {
  requireAcceptanceSettings(options);
  const receipt = state?.acceptance;
  const timestamp = value => typeof value === "string" &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/.test(value) ? Date.parse(value) : NaN;
  const accepted = timestamp(receipt?.accepted_at), expires = timestamp(receipt?.expires_at);
  // This is a pin to operator-reviewed evidence from the authenticated
  // controller, not a signature or remote hardware attestation.
  return state?.status === "ready" && state.ready === true && state.execution_enabled === true &&
    Number.isSafeInteger(state.capacity) && state.capacity === options.capacity &&
    receipt?.sha256 === options.acceptanceSha256 &&
    Number.isFinite(now) && Number.isFinite(accepted) && Number.isFinite(expires) &&
    accepted <= now && now < expires && expires - accepted <= 86400000;
}

module.exports = { requireAcceptanceSettings, acceptedReadiness };
