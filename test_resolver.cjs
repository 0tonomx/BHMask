/* Run with Node.js 18+ using node --test test_resolver.cjs. */
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { runInNewContext } = require("node:vm");

const html = readFileSync(join(__dirname, "BHMask-Resolver.html"), "utf8");
const script = html.match(
  /<script id="worker-source" type="text\/plain">([\s\S]*?)<\/script>/,
);
assert.ok(script, "The bundled offline worker is present.");
const context = {
  self: {},
  TextEncoder,
  TextDecoder,
  setTimeout,
  clearTimeout,
};
runInNewContext(script[1], context);

const maskedDomain = "D1234ABCD.TEST";
const shortUser = "USER-0123456789ABCD";
const user = {
  type: "User",
  test_name: shortUser + "@" + maskedDomain,
  test_id: "S-1-5-21-30-40-50-100123",
  original_name: 'MIRA "M"@CEDAR.EXAMPLE',
  original_id: "S-1-5-21-101-202-303-2004",
};
const otherUser = {
  type: "User",
  test_name: shortUser + "@D9876ABCD.TEST",
  test_id: "S-1-5-21-60-70-80-100333",
  original_name: "MIRA@OTHER.EXAMPLE",
  original_id: "S-1-5-21-121-222-323-1155",
};
const group = {
  type: "Group",
  test_name: "GROUP-ABCDEF01234567@" + maskedDomain,
  test_id: "S-1-5-21-30-40-50-100222",
  original_name: "DESIGN REVIEWERS@CEDAR.EXAMPLE",
  original_id: "S-1-5-21-101-202-303-2044",
};
const maskedGuid = "DEADBEEF-ABCD-1234-ABCD-123456789ABC";
const originalGuid = "{F0000000-0000-0000-0000-000000000001}";
const machine = {
  type: "Computer",
  test_name: "PC-FFFFFFAAAA1111." + maskedDomain,
  test_id: "{" + maskedGuid + "}",
  original_name: "DESK.CEDAR.EXAMPLE",
  original_id: originalGuid,
};
const externalId = "S-1-5-21-30-40-50-100777";
const historicalId = "S-1-5-21-30-40-50-100888";
const index = context.createIndex({
  objects: [user, otherUser, user, group, machine],
  references: {
    [externalId]: "S-1-5-21-101-202-303-2744",
    [historicalId]: "name/Group/HISTORICAL GROUP@CEDAR.EXAMPLE",
  },
});
const translate = (report) => context.translateFinding(index, report);

test("preserves order, repeated nodes and relationship direction in free text", () => {
  const report =
    user.test_id +
    "<-[MemberOf]-" +
    group.test_name.toLowerCase() +
    " -> " +
    user.test_id;
  const result = translate(report);
  assert.equal(
    result.output,
    user.original_name +
      "<-[MemberOf]-" +
      group.original_name +
      " -> " +
      user.original_name,
  );
  assert.equal(result.rows.length, 2);
  assert.equal(result.rows[0].occurrences, 2);
  assert.equal(result.rows[0].candidates[0].original_id, user.original_id);
});

test("resolves unique short aliases and retains ambiguous or abbreviated tokens", () => {
  const groupAlias = group.test_name.split("@")[0];
  const report = [
    groupAlias,
    "PC-FFFFFFAAAA1111",
    shortUser,
    "USER-A…",
    "USER-UNREAL",
    "GPO-...",
    "user-facing",
  ].join(" | ");
  const expected = [
    group.original_name,
    machine.original_name,
    shortUser,
    "USER-A…",
    "USER-UNREAL",
    "GPO-...",
    "user-facing",
  ].join(" | ");
  const result = translate(report);
  assert.equal(result.output, expected);
  assert.equal(result.rows.length, 6);
  assert.equal(result.rows[2].status, "Ambiguous");
  assert.equal(result.rows[2].candidateCount, 2);
  assert.equal(
    result.rows.slice(3).every((row) => row.status === "Unmatched"),
    true,
  );
});

test("does not replace a known token inside a longer or truncated name", () => {
  const wrong = [
    user.test_name + ".INVALID",
    user.test_name + "…",
    user.test_id + "-222",
    "X_" + user.test_id,
  ];
  const result = translate(wrong.join(" / "));
  assert.equal(result.output, wrong.join(" / "));
  assert.equal(
    result.rows.every((row) => row.status === "Unmatched"),
    true,
  );
});

test("valid JSON retains large numbers, arrays, quoting and endpoint IDs", () => {
  const before =
    '{\n  "source": "' +
    user.test_id +
    '", "target": "' +
    group.test_id +
    '", "label": "MemberOf", "name": ' +
    JSON.stringify(user.test_name) +
    ', "numbers": [9999999999999999999999, 5.0e-3], "unchanged": "\\u0041"\n}';
  const expected = before
    .replace(user.test_id, user.original_id)
    .replace(group.test_id, group.original_id)
    .replace(
      JSON.stringify(user.test_name),
      JSON.stringify(user.original_name),
    );
  const result = translate(before);
  assert.equal(result.format, "JSON");
  assert.equal(result.output, expected);
  assert.doesNotThrow(() => JSON.parse(result.output));
});

test("preserves code fences and maps name-only references according to context", () => {
  const report =
    "See " +
    historicalId +
    "\n\n~~~json\n" +
    JSON.stringify([externalId, historicalId]) +
    "\n~~~";
  const expected =
    "See HISTORICAL GROUP@CEDAR.EXAMPLE\n\n~~~json\n" +
    JSON.stringify(["S-1-5-21-101-202-303-2744", historicalId]) +
    "\n~~~";
  const result = translate(report);
  assert.equal(result.format, "Markdown");
  assert.equal(result.output, expected);
  assert.equal(result.rows[0].nameOnly, true);
});

test("both GUID spellings return the exact original ID from the map", () => {
  const result = translate(
    JSON.stringify([maskedGuid, "{" + maskedGuid + "}"]),
  );
  assert.equal(result.output, JSON.stringify([originalGuid, originalGuid]));
});

test("blocks collisions between translated JSON keys within one object", () => {
  const twoKeys = JSON.stringify({
    [user.test_id]: 1,
    [user.test_id.toLowerCase()]: 2,
  });
  assert.throws(() => translate(twoKeys), /Two JSON keys/);
  const differentScopes = JSON.stringify([
    { [user.test_id]: 1 },
    { [user.test_id.toLowerCase()]: 2 },
  ]);
  assert.equal(
    translate(differentScopes).output,
    JSON.stringify([{ [user.original_id]: 1 }, { [user.original_id]: 2 }]),
  );
});

test("identifies malformed JSON without presenting plain text as JSON", () => {
  const report = '{"broken":"' + user.test_name + '",}';
  const result = translate(report);
  assert.equal(result.malformed, true);
  assert.equal(result.format, "Text");
});

test("graph preserves forward and reverse directions and deduplicates identity aliases", () => {
  const source =
    user.test_id +
    " -[MemberOf]-> " +
    group.test_name +
    "\n" +
    user.test_name +
    " <-[Contains]- " +
    group.test_id;
  const result = translate(source);
  const graph = context.findingGraph(source, result.rows);
  assert.equal(graph.nodes.length, 2);
  assert.equal(
    JSON.stringify(graph.edges),
    JSON.stringify([
      { source: 0, target: 1, label: "MemberOf" },
      { source: 1, target: 0, label: "Contains" },
    ]),
  );
});
test("graph accepts explicit JSON endpoints and refuses to infer unlabeled edges", () => {
  const source = JSON.stringify({
    edges: [{ source: user.test_id, target: group.test_id, type: "MemberOf" }],
  });
  const graph = context.findingGraph(source, translate(source).rows);
  assert.equal(graph.edges.length, 1);
  assert.equal(graph.nodes[graph.edges[0].source].originalId, user.original_id);
  assert.equal(
    graph.nodes[graph.edges[0].target].originalId,
    group.original_id,
  );
  const prose = user.test_id + " is mentioned beside " + group.test_id;
  assert.equal(
    context.findingGraph(prose, translate(prose).rows).edges.length,
    0,
  );
});
