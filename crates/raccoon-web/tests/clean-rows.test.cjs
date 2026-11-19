const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const test = require("node:test");
const { runInNewContext } = require("node:vm");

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
