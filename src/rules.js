// Schema Guard — audit engine (pure, no I/O).
// Heuristic static analysis of Postgres / Supabase SQL for the security issues
// that no-code exports and rushed migrations ship with. Not a full SQL parser —
// it's a linter tuned to the mistakes that actually cause breaches.

export const RULES = [
  { id: "RLS-001", severity: "critical", title: "Table has no Row-Level Security",
    detail: "A table holding user data with RLS disabled is fully readable/writable by the anon key." },
  { id: "RLS-002", severity: "high", title: "RLS enabled but no policies",
    detail: "With RLS on and zero policies, either everything is blocked or a permissive default is masking intent — usually a mistake." },
  { id: "POL-001", severity: "high", title: "Policy allows every row (USING true)",
    detail: "A policy with USING (true) / WITH CHECK (true) defeats the purpose of RLS — every caller matches." },
  { id: "GRANT-001", severity: "high", title: "Broad GRANT to anon/public",
    detail: "Granting ALL (or write) to anon/public exposes the table to unauthenticated callers regardless of RLS intent." },
  { id: "SECDEF-001", severity: "medium", title: "SECURITY DEFINER without fixed search_path",
    detail: "A SECURITY DEFINER function without `set search_path` is vulnerable to search_path hijacking (privilege escalation)." },
  { id: "COL-001", severity: "medium", title: "Sensitive column in a client-selectable table",
    detail: "Secrets/PII (stripe ids, tokens, secrets, SSN) should live in a table with no client policy, not alongside client-readable rows." },
];

const SENSITIVE = /\b(stripe_customer_id|stripe_secret|api_key|secret|password|token|ssn|social_security|private_key)\b/i;

// crude line lookup for a matched index
function lineOf(sql, index) {
  return sql.slice(0, index).split(/\r?\n/).length;
}

// pull `create table [if not exists] [schema.]name (...)` blocks
function findTables(sql) {
  const tables = [];
  const re = /create\s+table\s+(?:if\s+not\s+exists\s+)?"?(?:\w+\.)?(\w+)"?\s*\(([\s\S]*?)\)\s*;/gi;
  let m;
  while ((m = re.exec(sql))) {
    tables.push({ name: m[1].toLowerCase(), body: m[2], index: m.index, line: lineOf(sql, m.index) });
  }
  return tables;
}

function has(re, sql) { return re.test(sql); }

export function audit(sql) {
  const findings = [];
  const push = (rule, object, line, message, fix) => {
    const r = RULES.find((x) => x.id === rule);
    findings.push({ rule, severity: r.severity, title: r.title, object, line, message, fix });
  };

  const tables = findTables(sql);

  // which tables have RLS enabled?
  const rlsOn = new Set();
  const rlsRe = /alter\s+table\s+"?(?:\w+\.)?(\w+)"?\s+enable\s+row\s+level\s+security/gi;
  let r;
  while ((r = rlsRe.exec(sql))) rlsOn.add(r[1].toLowerCase());

  // which tables have at least one policy?
  const policyTables = new Set();
  const polRe = /create\s+policy\s+[\s\S]*?\son\s+"?(?:\w+\.)?(\w+)"?/gi;
  let p;
  while ((p = polRe.exec(sql))) policyTables.add(p[1].toLowerCase());

  for (const t of tables) {
    // RLS-001 / RLS-002
    if (!rlsOn.has(t.name)) {
      push("RLS-001", t.name, t.line,
        `Table "${t.name}" is created but RLS is never enabled.`,
        `alter table ${t.name} enable row level security;  -- then add per-role policies`);
    } else if (!policyTables.has(t.name)) {
      push("RLS-002", t.name, t.line,
        `Table "${t.name}" has RLS enabled but no CREATE POLICY was found.`,
        `Add explicit policies, e.g. create policy ${t.name}_select on ${t.name} for select using (is_member(workspace_id));`);
    }
    // COL-001 — sensitive columns in a table that clients can reach
    const colMatch = t.body.match(SENSITIVE);
    if (colMatch && !rlsOn.has(t.name)) {
      push("COL-001", t.name, t.line,
        `Sensitive column "${colMatch[1]}" sits in table "${t.name}", which is client-readable (no RLS).`,
        `Move ${colMatch[1]} to a dedicated table with no client policy (server/service_role access only).`);
    }
  }

  // POL-001 — permissive policies
  const permRe = /create\s+policy\s+([\s\S]*?);/gi;
  let pm;
  while ((pm = permRe.exec(sql))) {
    if (/using\s*\(\s*true\s*\)|with\s+check\s*\(\s*true\s*\)/i.test(pm[1])) {
      push("POL-001", "(policy)", lineOf(sql, pm.index),
        "A policy uses USING (true) / WITH CHECK (true) — it matches every row.",
        "Scope the policy to the caller, e.g. using (user_id = auth.uid()).");
    }
  }

  // GRANT-001 — broad grants to anon/public
  const grantRe = /grant\s+(all|insert|update|delete)[\s\S]*?\bto\s+(anon|public)\b/gi;
  let g;
  while ((g = grantRe.exec(sql))) {
    push("GRANT-001", g[2].toLowerCase(), lineOf(sql, g.index),
      `GRANT ${g[1].toUpperCase()} to ${g[2]} — write/full access for unauthenticated callers.`,
      "Grant only what RLS-protected roles need; never GRANT ALL to anon/public.");
  }

  // SECDEF-001 — security definer without search_path
  const fnRe = /create\s+(?:or\s+replace\s+)?function\s+"?(?:\w+\.)?(\w+)"?[\s\S]*?(?:\$\$|\blanguage\b)/gi;
  let f;
  while ((f = fnRe.exec(sql))) {
    const block = sql.slice(f.index, f.index + 600);
    if (/security\s+definer/i.test(block) && !/set\s+search_path/i.test(block)) {
      push("SECDEF-001", f[1].toLowerCase(), lineOf(sql, f.index),
        `Function "${f[1]}" is SECURITY DEFINER but does not pin search_path.`,
        "Add `set search_path = public` (or an empty path) to the function definition.");
    }
  }

  const order = { critical: 0, high: 1, medium: 2, low: 3 };
  findings.sort((a, b) => order[a.severity] - order[b.severity] || a.line - b.line);

  const counts = findings.reduce((acc, x) => ((acc[x.severity] = (acc[x.severity] || 0) + 1), acc), {});
  return {
    summary: {
      tables: tables.length,
      tablesWithRls: [...rlsOn].length,
      findings: findings.length,
      bySeverity: counts,
      verdict: findings.some((x) => x.severity === "critical")
        ? "NOT SAFE TO SHIP — critical issues present"
        : findings.length ? "needs hardening" : "no issues detected by these checks",
    },
    findings,
  };
}

export function rlsCoverage(sql) {
  const tables = [];
  const re = /create\s+table\s+(?:if\s+not\s+exists\s+)?"?(?:\w+\.)?(\w+)"?/gi;
  let m; while ((m = re.exec(sql))) tables.push(m[1].toLowerCase());
  const rlsOn = new Set();
  const rlsRe = /alter\s+table\s+"?(?:\w+\.)?(\w+)"?\s+enable\s+row\s+level\s+security/gi;
  let r; while ((r = rlsRe.exec(sql))) rlsOn.add(r[1].toLowerCase());
  return tables.map((t) => ({ table: t, rls: rlsOn.has(t) }));
}
