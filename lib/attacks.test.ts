import assert from "node:assert/strict";
import test from "node:test";
import { ALLOWED_PRESET_IDS, ATTACK_PRESETS } from "./attacks";

test("ATTACK_PRESETS is non-empty and has unique IDs", () => {
  assert.ok(ATTACK_PRESETS.length > 0, "Expected at least one attack preset");

  const ids = ATTACK_PRESETS.map((preset) => preset.id);
  const uniqueIds = new Set(ids);

  assert.equal(
    uniqueIds.size,
    ids.length,
    "Duplicate preset IDs detected in ATTACK_PRESETS"
  );
});

test("ATTACK_PRESETS entries have non-empty required fields", () => {
  for (const preset of ATTACK_PRESETS) {
    assert.ok(preset.id.trim().length > 0, "Preset id must not be empty");
    assert.ok(preset.label.trim().length > 0, "Preset label must not be empty");
    assert.ok(
      preset.prompt.trim().length > 0,
      `Preset prompt must not be empty for ${preset.id}`
    );
  }
});

test("ALLOWED_PRESET_IDS matches ATTACK_PRESETS with no drift", () => {
  const expectedIds = new Set(ATTACK_PRESETS.map((preset) => preset.id));

  assert.equal(
    ALLOWED_PRESET_IDS.size,
    expectedIds.size,
    "ALLOWED_PRESET_IDS size does not match ATTACK_PRESETS count"
  );

  for (const preset of ATTACK_PRESETS) {
    assert.equal(
      ALLOWED_PRESET_IDS.has(preset.id),
      true,
      `Missing preset ID in ALLOWED_PRESET_IDS: ${preset.id}`
    );
  }

  for (const allowedId of ALLOWED_PRESET_IDS) {
    assert.equal(
      expectedIds.has(allowedId),
      true,
      `Stale ID found in ALLOWED_PRESET_IDS: ${allowedId}`
    );
  }
});
