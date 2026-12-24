// Compiles and executes every src/**/*.test.ts suite in isolation using local TypeScript (zero extra dependencies).
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const root = process.cwd();
const tscBin = resolve(root, "node_modules/.bin/tsc");
if (!existsSync(tscBin)) {
  console.error("Missing local TypeScript compiler at node_modules/.bin/tsc. Run `npm --prefix frontend ci`.");
  process.exit(1);
}

const suites = readdirSync(join(root, "src"), { recursive: true })
  .map((entry) => String(entry))
  .filter((file) => file.endsWith(".test.ts"))
  .sort();

if (!suites.length) {
  console.error("No frontend *.test.ts suites found.");
  process.exit(1);
}

const outDir = mkdtempSync(join(tmpdir(), "ctfforge-fe-tests-"));
let failed = 0;

try {
  const compile = spawnSync(
    tscBin,
    [
      "--ignoreConfig",
      "--outDir", outDir,
      "--rootDir", join(root, "src"),
      "--module", "CommonJS",
      "--moduleResolution", "bundler",
      "--target", "ES2022",
      "--esModuleInterop",
      "--strict",
      "--skipLibCheck",
      "--lib", "ES2022,DOM,DOM.Iterable",
      ...suites.map((s) => join(root, "src", s)),
    ],
    { stdio: "inherit" },
  );

  if (compile.status !== 0) {
    console.error("Failed to compile frontend test suites.");
    process.exit(1);
  }

  writeFileSync(join(outDir, "package.json"), JSON.stringify({ type: "commonjs" }));

  for (const suite of suites) {
    const jsPath = join(outDir, suite.replace(/\.ts$/, ".js"));
    const run = spawnSync(process.execPath, [jsPath], { stdio: "inherit" });
    if (run.status !== 0) {
      failed += 1;
      console.error(`FAILED ${suite}`);
    }
  }

  console.log(`${suites.length - failed}/${suites.length} suites passed`);
  if (failed > 0) {
    process.exitCode = 1;
  }
} finally {
  rmSync(outDir, { recursive: true, force: true });
}
