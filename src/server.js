#!/usr/bin/env node
// Schema Guard — MCP server (stdio transport).
// Exposes SQL security auditing as Claude-callable tools, so an agent can lint a
// user's Postgres/Supabase schema mid-conversation and get structured findings.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { audit, rlsCoverage, RULES } from "./rules.js";

const server = new McpServer({ name: "schema-guard", version: "1.0.0" });

server.registerTool(
  "audit_sql",
  {
    title: "Audit SQL schema",
    description:
      "Statically audit Postgres/Supabase SQL for security issues: tables missing RLS, " +
      "permissive policies, broad grants to anon/public, SECURITY DEFINER search_path gaps, " +
      "and sensitive columns in client-readable tables. Returns a summary + ranked findings.",
    inputSchema: { sql: z.string().min(1).describe("The SQL schema / migration text to audit.") },
  },
  async ({ sql }) => {
    const result = audit(sql);
    return { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] };
  }
);

server.registerTool(
  "rls_coverage",
  {
    title: "RLS coverage",
    description: "Quick per-table yes/no of whether Row-Level Security is enabled in the given SQL.",
    inputSchema: { sql: z.string().min(1).describe("The SQL schema / migration text.") },
  },
  async ({ sql }) => {
    const cov = rlsCoverage(sql);
    return { content: [{ type: "text", text: JSON.stringify(cov, null, 2) }] };
  }
);

server.registerTool(
  "list_rules",
  {
    title: "List audit rules",
    description: "Enumerate the security checks Schema Guard runs, with id, severity, and rationale.",
    inputSchema: {},
  },
  async () => ({ content: [{ type: "text", text: JSON.stringify(RULES, null, 2) }] })
);

const transport = new StdioServerTransport();
await server.connect(transport);
// stderr is fine for logs; stdout is the MCP channel.
console.error("schema-guard MCP server running on stdio");
