// Demo: a real MCP client spawns the server over stdio, lists its tools, and
// calls audit_sql on the sample schema — the exact handshake Claude performs.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const sql = readFileSync(join(here, "..", "fixtures", "vulnerable-schema.sql"), "utf8");

const transport = new StdioClientTransport({
  command: process.execPath, // node
  args: [join(here, "..", "src", "server.js")],
});

const client = new Client({ name: "schema-guard-demo", version: "1.0.0" });
await client.connect(transport);

const bar = "─".repeat(60);
console.log(bar);
console.log("MCP handshake OK — connected to schema-guard");
console.log(bar);

const { tools } = await client.listTools();
console.log("\nTools exposed to the agent:");
for (const t of tools) console.log(`  • ${t.name} — ${t.title}`);

const res = await client.callTool({ name: "audit_sql", arguments: { sql } });
const report = JSON.parse(res.content[0].text);

console.log(`\n${bar}\naudit_sql(fixtures/vulnerable-schema.sql)\n${bar}`);
console.log("Verdict :", report.summary.verdict);
console.log("Tables  :", report.summary.tables, "| with RLS:", report.summary.tablesWithRls);
console.log("Findings:", report.summary.findings, JSON.stringify(report.summary.bySeverity));
console.log("");
for (const f of report.findings) {
  console.log(`  [${f.severity.toUpperCase().padEnd(8)}] ${f.rule}  L${f.line}  ${f.object}`);
  console.log(`             ${f.message}`);
  console.log(`             fix → ${f.fix}`);
}
console.log(`\n${bar}`);

await client.close();
