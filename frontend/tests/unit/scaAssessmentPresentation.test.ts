import assert from "node:assert/strict";
import test from "node:test";
import {
  formatScaAssessmentConfidence,
  formatScaAssessmentVerdict,
} from "../../src/features/sca/lib/scaAssessmentPresentation";


test("deterministic assessment presents the three supported verdicts", () => {
  assert.equal(
    formatScaAssessmentVerdict("probable_true_positive"),
    "Probable verdadero positivo",
  );
  assert.equal(
    formatScaAssessmentVerdict("probable_false_positive"),
    "Probable falso positivo",
  );
  assert.equal(formatScaAssessmentVerdict("needs_review"), "Requiere revisión manual");
});


test("deterministic assessment presents confidence labels", () => {
  assert.equal(formatScaAssessmentConfidence("high"), "alta");
  assert.equal(formatScaAssessmentConfidence("medium"), "media");
  assert.equal(formatScaAssessmentConfidence("low"), "baja");
});
