-- Sample export schema (the same class of SQL a Lovable/Bolt app ships).
-- Run: npm run demo  — Schema Guard flags every issue below.

create table workspaces (
  id uuid primary key default gen_random_uuid(),
  name text,
  stripe_customer_id text          -- billing secret in a client-readable table
);

create table profiles (
  id uuid primary key,
  role text default 'member'
);

create table tickets (
  id uuid primary key default gen_random_uuid(),
  workspace_id uuid,
  body text
);

-- RLS turned on for one table but no policy written:
alter table profiles enable row level security;

-- A "temporary" wide-open policy that never got tightened:
create policy dev_all on tickets for select using (true);

-- Broad grant to anonymous callers:
grant all on tickets to anon;

-- SECURITY DEFINER helper without a pinned search_path:
create or replace function current_workspace()
returns uuid
language sql
security definer
as $$ select workspace_id from profiles where id = auth.uid() $$;
