-- Little Sunroom: private two-person backend for Supabase.
-- Run this whole file in Supabase Dashboard -> SQL Editor.
-- No names, photos, phone numbers, or relationship details are stored in this schema.

create table if not exists public.spaces (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id) on delete cascade,
  invite_code text not null unique,
  created_at timestamptz not null default now()
);

create table if not exists public.space_members (
  space_id uuid not null references public.spaces(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  joined_at timestamptz not null default now(),
  primary key (space_id, user_id),
  unique (user_id)
);

create table if not exists public.space_items (
  id uuid primary key default gen_random_uuid(),
  space_id uuid not null references public.spaces(id) on delete cascade,
  author_id uuid not null references auth.users(id) on delete cascade,
  kind text not null check (kind in ('mood', 'good', 'say', 'remember', 'later', 'repair', 'ritual')),
  visibility text not null default 'shared' check (visibility in ('shared', 'private')),
  data jsonb not null default '{}'::jsonb check (jsonb_typeof(data) = 'object'),
  created_at timestamptz not null default now(),
  expires_at timestamptz
);

create index if not exists space_items_room_created_idx on public.space_items (space_id, created_at desc);
create index if not exists space_items_author_idx on public.space_items (author_id, created_at desc);

alter table public.spaces enable row level security;
alter table public.space_members enable row level security;
alter table public.space_items enable row level security;

grant usage on schema public to authenticated;
revoke all on table public.spaces, public.space_members, public.space_items from anon;
grant select on table public.spaces, public.space_members to authenticated;
grant select, insert, update, delete on table public.space_items to authenticated;

create or replace function public.is_space_member(p_space_id uuid)
returns boolean language sql stable security definer set search_path = public
as $$
  select exists (
    select 1 from public.space_members sm
    where sm.space_id = p_space_id and sm.user_id = auth.uid()
  );
$$;
revoke all on function public.is_space_member(uuid) from public;
grant execute on function public.is_space_member(uuid) to authenticated;

drop policy if exists "members can read their space" on public.spaces;
create policy "members can read their space" on public.spaces for select to authenticated
using (public.is_space_member(id));

drop policy if exists "members can read room members" on public.space_members;
create policy "members can read room members" on public.space_members for select to authenticated
using (public.is_space_member(space_id));

drop policy if exists "members can read permitted items" on public.space_items;
create policy "members can read permitted items" on public.space_items for select to authenticated
using (public.is_space_member(space_id) and (visibility = 'shared' or author_id = auth.uid()));

drop policy if exists "members can add their own items" on public.space_items;
create policy "members can add their own items" on public.space_items for insert to authenticated
with check (public.is_space_member(space_id) and author_id = auth.uid());

drop policy if exists "authors can update their own items" on public.space_items;
create policy "authors can update their own items" on public.space_items for update to authenticated
using (public.is_space_member(space_id) and author_id = auth.uid())
with check (public.is_space_member(space_id) and author_id = auth.uid());

drop policy if exists "authors can delete their own items" on public.space_items;
create policy "authors can delete their own items" on public.space_items for delete to authenticated
using (public.is_space_member(space_id) and author_id = auth.uid());

create or replace function public.my_space()
returns table (space_id uuid, invite_code text, member_count bigint)
language sql stable security definer set search_path = public
as $$
  select s.id, s.invite_code,
    (select count(*) from public.space_members sm2 where sm2.space_id = s.id)
  from public.spaces s
  join public.space_members sm on sm.space_id = s.id
  where sm.user_id = auth.uid()
  limit 1;
$$;

create or replace function public.create_space()
returns table (space_id uuid, invite_code text, member_count bigint)
language plpgsql security definer set search_path = public
as $$
declare
  v_space_id uuid;
  v_code text;
begin
  if auth.uid() is null then raise exception 'Please sign in first.'; end if;
  if exists (select 1 from public.space_members where user_id = auth.uid()) then
    raise exception 'This account already belongs to a Sunroom.';
  end if;
  loop
    v_code := upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 8));
    exit when not exists (select 1 from public.spaces where spaces.invite_code = v_code);
  end loop;
  insert into public.spaces (owner_id, invite_code) values (auth.uid(), v_code) returning id into v_space_id;
  insert into public.space_members (space_id, user_id) values (v_space_id, auth.uid());
  return query select v_space_id, v_code, 1::bigint;
end;
$$;

create or replace function public.join_space(p_invite_code text)
returns uuid language plpgsql security definer set search_path = public
as $$
declare
  v_space_id uuid;
  v_member_count bigint;
begin
  if auth.uid() is null then raise exception 'Please sign in first.'; end if;
  if exists (select 1 from public.space_members where user_id = auth.uid()) then
    raise exception 'This account already belongs to a Sunroom.';
  end if;
  select s.id into v_space_id from public.spaces s
  where s.invite_code = upper(trim(p_invite_code)) for update;
  if v_space_id is null then raise exception 'That invite code was not found.'; end if;
  select count(*) into v_member_count from public.space_members sm where sm.space_id = v_space_id;
  if v_member_count >= 2 then raise exception 'This Sunroom already has two members.'; end if;
  insert into public.space_members (space_id, user_id) values (v_space_id, auth.uid());
  return v_space_id;
end;
$$;

revoke all on function public.my_space() from public;
revoke all on function public.create_space() from public;
revoke all on function public.join_space(text) from public;
grant execute on function public.my_space() to authenticated;
grant execute on function public.create_space() to authenticated;
grant execute on function public.join_space(text) to authenticated;

do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime')
     and not exists (
       select 1 from pg_publication_tables
       where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'space_items'
     ) then
    alter publication supabase_realtime add table public.space_items;
  end if;
end;
$$;
