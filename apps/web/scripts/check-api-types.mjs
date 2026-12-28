// Fails when lib/api/schema.d.ts is not exactly what openapi-typescript generates from the
// committed openapi.json. scripts/export_openapi.py --check covers the other half of the drift
// (openapi.json against the API). Line endings are compared as LF.
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const committedPath = "lib/api/schema.d.ts";
const workDir = mkdtempSync(join(tmpdir(), "agentpay-api-types-"));
const freshPath = join(workDir, "schema.d.ts");

try {
  execFileSync(
    process.execPath,
    ["node_modules/openapi-typescript/bin/cli.js", "openapi.json", "--output", freshPath],
    { stdio: ["ignore", "ignore", "inherit"] },
  );
  const normalise = (text) => text.replace(/\r\n/g, "\n");
  const fresh = normalise(readFileSync(freshPath, "utf8"));
  const committed = normalise(readFileSync(committedPath, "utf8"));
  if (fresh !== committed) {
    process.stderr.write(`${committedPath} is out of date: run \`npm run api:types\`\n`);
    process.exitCode = 1;
  } else {
    process.stdout.write(`${committedPath} matches openapi.json\n`);
  }
} finally {
  rmSync(workDir, { recursive: true, force: true });
}
