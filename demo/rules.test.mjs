// Minimal assertions for the audit engine (no test framework needed).
import { audit, rlsCoverage } from "../src/rules.js";
import assert from "node:assert/strict";

let pass = 0;
const ok = (cond, name) => { assert.ok(cond, name); console.log("  ✓", name); pass++; };

const bad = `
create table tickets (id uuid primary key, body text, stripe_customer_id text);
create table profiles (id uuid primary key);
alter table profiles enable row level security;
create policy dev on tickets for select using (true);
grant all on tickets to anon;
create function f() returns uuid language sql security definer as $$ select 1 $$;
`;
const r = audit(bad);
const ids = r.findings.map((f) => f.rule);

ok(ids.includes("RLS-001"), "flags table without RLS (tickets)");
ok(ids.includes("RLS-002"), "flags RLS-on-but-no-policy (profiles)");
ok(ids.includes("POL-001"), "flags USING (true) policy");
ok(ids.includes("GRANT-001"), "flags GRANT ALL to anon");
ok(ids.includes("SECDEF-001"), "flags SECURITY DEFINER without search_path");
ok(ids.includes("COL-001"), "flags sensitive column in client-readable table");
ok(r.summary.verdict.includes("NOT SAFE"), "verdict is NOT SAFE on criticals");

const good = `
create table t (id uuid primary key, workspace_id uuid);
alter table t enable row level security;
create policy t_sel on t for select using (workspace_id = auth.uid());
`;
const r2 = audit(good);
ok(!r2.findings.some((f) => f.rule === "RLS-001"), "clean table with RLS+policy passes RLS-001");

const cov = rlsCoverage(bad);
ok(cov.find((c) => c.table === "tickets").rls === false, "rlsCoverage marks tickets false");
ok(cov.find((c) => c.table === "profiles").rls === true, "rlsCoverage marks profiles true");

console.log(`\n${pass} checks passed`);
