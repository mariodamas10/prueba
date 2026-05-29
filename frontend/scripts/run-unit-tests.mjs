import { mkdir } from "node:fs/promises";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const outputDir = new URL("../.tmp/unit-tests/", import.meta.url);
const outputFile = new URL("sastSelectors.test.mjs", outputDir);

await mkdir(outputDir, { recursive: true });

await build({
  bundle: true,
  entryPoints: ["tests/unit/sastSelectors.test.ts"],
  format: "esm",
  outfile: fileURLToPath(outputFile),
  platform: "node",
  sourcemap: "inline",
  target: "node20",
});

const result = spawnSync(process.execPath, ["--test", fileURLToPath(outputFile)], {
  cwd: new URL("..", import.meta.url),
  stdio: "inherit",
});

process.exit(result.status ?? 1);
