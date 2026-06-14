import { mkdir } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const outputDir = new URL("../.tmp/unit-tests/", import.meta.url);
const testFiles = [
  "tests/unit/sastSelectors.test.ts",
  "tests/unit/scaAssessmentPresentation.test.ts",
];
const outputFiles = testFiles.map((entry) => {
  const name = entry.split("/").at(-1).replace(/\.ts$/, ".mjs");
  return new URL(name, outputDir);
});

await mkdir(outputDir, { recursive: true });

for (const [index, entry] of testFiles.entries()) {
  await build({
    bundle: true,
    entryPoints: [entry],
    format: "esm",
    outfile: fileURLToPath(outputFiles[index]),
    platform: "node",
    sourcemap: "inline",
    target: "node20",
  });
}

const result = spawnSync(process.execPath, [
  "--test",
  ...outputFiles.map((file) => fileURLToPath(file)),
], {
  cwd: new URL("..", import.meta.url),
  stdio: "inherit",
});

process.exit(result.status ?? 1);
