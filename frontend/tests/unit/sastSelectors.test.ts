import assert from "node:assert/strict";
import test from "node:test";
import { findingStatusOptions, sastToolOptions } from "../../src/features/sast/lib/sastDomain";
import { formatLineRange, getTopCwes, getTopFiles } from "../../src/features/sast/lib/sastSelectors";
import type { SastFindingLocationRead, SastFindingRead } from "../../src/types/api";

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

function finding(overrides: Partial<SastFindingRead> = {}): SastFindingRead {
  return {
    id: "finding-id",
    tool_name: "CodeQL",
    rule_id: "cpp/out-of-bounds-write",
    rule_name: "Out of bounds write",
    message: "Potential write outside buffer bounds",
    severity: "high",
    security_severity: 7.1,
    precision: "high",
    category: "security",
    cwe_ids: "CWE-787",
    status: "new",
    locations: [location()],
    ...overrides,
  };
}

test("getTopCwes normalizes CWE values and sorts by count", () => {
  const result = getTopCwes([
    finding({ cwe_ids: "EXTERNAL/CWE/CWE-787 CWE-120" }),
    finding({ cwe_ids: "CWE-787" }),
    finding({ cwe_ids: null }),
  ]);

  assert.deepEqual(result, [
    { label: "CWE-787", value: 2 },
    { label: "CWE-120", value: 1 },
    { label: "Sin CWE", value: 1 },
  ]);
});

test("getTopFiles groups locations by full path and displays compact labels", () => {
  const result = getTopFiles([
    finding({ locations: [location({ file_path: "src/net/parser_ikev2.c" })] }),
    finding({ locations: [location({ file_path: "src/net/parser_ikev2.c" })] }),
    finding({ locations: [location({ file_path: "src/crypto/aes.c" })] }),
  ]);

  assert.deepEqual(result, [
    { label: ".../net/parser_ikev2.c", value: 2, sub: "src/net/parser_ikev2.c" },
    { label: ".../crypto/aes.c", value: 1, sub: "src/crypto/aes.c" },
  ]);
});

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
    ["", "new", "confirmed", "false_positive", "accepted_risk", "mitigated", "fixed", "ignored"],
  );
  assert.equal(findingStatusOptions.find((option) => option.value === "accepted_risk")?.label, "Riesgo Aceptado");
  assert.deepEqual(
    sastToolOptions.map((option) => option.value),
    ["", "codeql", "coverity-standard"],
  );
});
