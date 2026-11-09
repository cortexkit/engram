// Run with `node engram-worker/tests/row_cost_sql.mjs` after installing the
// Worker's locked npm dependencies. Workerd's cursor counters include index
// writes; rusqlite's affected-row count cannot answer billing questions.
import assert from "node:assert/strict";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";

const mf = new Miniflare(convertV4MiniflareOptions({
  modules: true,
  compatibilityDate: "2025-09-01",
  durableObjects: { COST: { className: "Cost", useSQLite: true } },
  script: `
    export class Cost {
      constructor(ctx) { this.sql = ctx.storage.sql; }
      async fetch(req) {
        const statements = await req.json();
        return Response.json(statements.map(({label, sql}) => {
          const cursor = this.sql.exec(sql);
          const result = cursor.toArray();
          return {label, read:cursor.rowsRead, written:cursor.rowsWritten, result};
        }));
      }
    }
    export default { fetch(req, env) { return env.COST.get(env.COST.idFromName("cost")).fetch(req); } };
  `,
}));
try {
  const statements = [
    ["schema", "CREATE TABLE holds(pub BLOB NOT NULL,id BLOB NOT NULL,kind INTEGER NOT NULL,PRIMARY KEY(pub,id)); CREATE INDEX holds_object ON holds(id,pub)"],
    ["insert/two_indexes", "INSERT INTO holds VALUES(x'01',x'02',0)"],
    ["noop/nonindexed_update", "UPDATE holds SET kind=kind WHERE pub=x'01' AND id=x'02'"],
    ["replace/two_indexes", "INSERT OR REPLACE INTO holds VALUES(x'01',x'02',0)"],
    ["delete/two_indexes", "DELETE FROM holds WHERE pub=x'01' AND id=x'02'"],
    ["noop/missing_update", "UPDATE holds SET kind=kind WHERE pub=x'01' AND id=x'02'"],
    ["schema/indexed", "CREATE TABLE indexed(id BLOB PRIMARY KEY,state INTEGER NOT NULL); CREATE INDEX indexed_state ON indexed(state,id); INSERT INTO indexed VALUES(x'01',1)"],
    ["noop/indexed_update", "UPDATE indexed SET state=state WHERE id=x'01'"],
    ["changed/indexed_update", "UPDATE indexed SET state=2 WHERE id=x'01'"],
  ].map(([label, sql]) => ({ label, sql }));
  const response = await mf.dispatchFetch("https://cost.test/", {method:"POST",body:JSON.stringify(statements)});
  assert.equal(response.status, 200);
  const results = await response.json();
  for (const result of results) console.log("ROW_COST_SQL", JSON.stringify(result));
  const byLabel = Object.fromEntries(results.map(row => [row.label, row]));
  assert.equal(byLabel["insert/two_indexes"].written, 3);
  assert.equal(byLabel["noop/nonindexed_update"].written, 1);
  assert.equal(byLabel["delete/two_indexes"].written, 1);
  assert.equal(byLabel["noop/missing_update"].written, 0);
  console.log("ROW_COST_SQL 4 assertions passed");
} finally {
  await mf.dispose();
}
