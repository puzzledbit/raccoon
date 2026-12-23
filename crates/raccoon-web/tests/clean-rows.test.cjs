const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const test = require("node:test");
const { runInNewContext } = require("node:vm");

function summaryFunction() {
  const source = readFileSync(join(__dirname, "../assets/app.js"), "utf8");
  return runInNewContext(source + "\noutcome", {
    URLSearchParams,
    location: { hash: "" },
    addEventListener() {},
    document: { getElementById: () => ({}), querySelectorAll: () => [] },
  });
}

test("cleanup summary separates Trash from observed disk change", () => {
  const summary = summaryFunction()({
    freed_bytes: 1024 ** 3,
    space: { deleted_bytes: 10, trashed_bytes: 20, available_before: 100, available_after: 90 },
    counts: { deleted: 1, trashed: 1 },
  });
  assert.match(summary, /Deleted 10 B/);
  assert.match(summary, /moved 20 B to Trash \(still uses space\)/);
  assert.match(summary, /available-space change: \u221210 B/);
  assert.doesNotMatch(summary, /Freed|1\.0 GiB/);
});

test("unknown free-space readings do not invent a measured change", () => {
  const summary = summaryFunction()({ space: { deleted_bytes: 0, trashed_bytes: 20, available_before: null, available_after: null } });
  assert.doesNotMatch(summary, /Observed|available-space change/);
});

test("cleanup rows sort by total bytes and preserve tie order", () => {
  const source = readFileSync(join(__dirname, "../assets/app.js"), "utf8");
  const cleanRows = runInNewContext(source + "\ncleanRows", {
    URLSearchParams,
    location: { hash: "" },
    addEventListener() {},
    document: {
      getElementById: () => ({}),
      querySelectorAll: () => [],
    },
  });
  const item = (id, bytes, group) => ({ item: { id, bytes, group } });
  const group = { id: "project" };
  const rows = cleanRows([
    item("single", 10),
    item("first", 6, group),
    item("tied", 10),
    item("second", 6, group),
  ]);
  assert.deepEqual(Array.from(rows, (row) => row.group?.id ?? row.item.item.id),
    ["project", "single", "tied"]);
  assert.equal(rows[0].members.length, 2);
});
