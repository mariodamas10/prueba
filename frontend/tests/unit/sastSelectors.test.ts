import assert from "node:assert/strict";
import test from "node:test";
import { findingStatusOptions, sastToolOptions } from "../../src/features/sast/lib/sastDomain";
import { formatLineRange } from "../../src/features/sast/lib/sastSelectors";
import type { SastFindingLocationRead } from "../../src/types/api";

function location(overrides: Partial<SastFindingLocationRead> = {}): SastFindingLocationRead {
  return {
    id: "location-id",
    file_path: "src/security/parser/copy_payload.c",
    start_line: 42,
    end_line: null,
    start_column: null,
    end_column: null,
    function_name: null,
    message: null,
    ...overrides,
  };
}

test("formatLineRange formats single-line and ranged locations", () => {
  assert.equal(formatLineRange(location({ start_line: 12 })), "L12");
  assert.equal(formatLineRange(location({ start_line: 12, start_column: 4 })), "L12:4");
  assert.equal(
    formatLineRange(location({ start_line: 12, start_column: 4, end_line: 14, end_column: 8 })),
    "L12:4 - L14:8",
  );
});

test("SAST filter options use canonical API values with display labels", () => {
  assert.deepEqual(
    findingStatusOptions.map((option) => option.value),
    ["", "new", "unreviewed", "confirmed", "false_positive", "accepted_risk", "fixed"],
  );
  assert.equal(findingStatusOptions.find((option) => option.value === "accepted_risk")?.label, "Riesgo aceptado");
  assert.deepEqual(
    sastToolOptions.map((option) => option.value),
    ["", "codeql", "coverity-standard"],
  );
});
