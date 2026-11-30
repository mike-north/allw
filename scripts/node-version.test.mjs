import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
const pinned = read("../.node-version").trim();
const resolved = process.versions.node;
const versions = `pinned Node ${pinned}, resolved Node ${resolved}`;

test("each CI job that sets up Node uses the exact workspace pin", () => {
  assert.match(pinned, /^24\.\d+\.\d+$/, ".node-version must pin an exact Node 24 release");
  const workflow = read("../.github/workflows/ci.yml");
  const setups = workflow.match(/^      - uses: actions\/setup-node@[^\n]+\n(?:^ {8}[^\n]*\n)*/gm);
  assert.ok(setups?.length, "CI configures Node with setup-node");
  for (const setup of setups) {
    assert.match(setup, /^ {10}node-version-file: \.node-version$/m);
    assert.doesNotMatch(setup, /^\s+node-version:/m);
  }
});

test("the resolved Node matches the pin and its Unicode fits the core tables", () => {
  const tables = read("../crates/allw-core/src/display/unicode_tables.rs");
  const core = /pub const UNICODE_VERSION: &str = "(\d+\.\d+\.\d+)";/.exec(tables)?.[1];
  const runtime = process.versions.unicode;
  assert.ok(core, "unicode_tables.rs declares UNICODE_VERSION");
  assert.match(runtime, /^\d+\.\d+(?:\.\d+)?$/, "Node reports a Unicode version");

  const [coreMajor, coreMinor] = core.split(".").map(Number);
  const [runtimeMajor, runtimeMinor] = runtime.split(".").map(Number);
  assert.ok(
    runtimeMajor < coreMajor || (runtimeMajor === coreMajor && runtimeMinor <= coreMinor),
    `${versions}: Unicode ${runtime} exceeds the core tables (${core}). ` +
      `Regenerate with node scripts/gen-unicode-tables.mjs ${runtimeMajor}.${runtimeMinor}.0`,
  );
  assert.equal(
    resolved,
    pinned,
    process.env.ALLW_NODE_CANARY === "1"
      ? `${versions}: update .node-version to track the latest Node 24.x`
      : `${versions}: run this check on the version in .node-version`,
  );
});
