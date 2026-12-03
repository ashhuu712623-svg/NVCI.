-- NVCI starter database for Supabase
-- Run in Supabase Dashboard > SQL Editor.
-- Create the first administrator in Supabase Auth first, then add their UUID below.

create extension if not exists pgcrypto;

create table if not exists public.admin_users (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create table if not exists public.applications (
  id uuid primary key default gen_random_uuid(),
  full_name text not null check (char_length(full_name) between 2 and 80),
  guardian_name text not null check (char_length(guardian_name) between 2 and 80),
  phone text not null check (char_length(phone) between 10 and 16),
  email text,
  district text not null,
  interest text not null,
  area text,
  photo_path text,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  member_id text unique,
  created_at timestamptz not null default now()
);

-- SECURITY DEFINER avoids recursive RLS checks on admin_users.
create or replace function public.is_nvci_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (select 1 from public.admin_users where user_id = auth.uid());
$$;

revoke all on function public.is_nvci_admin() from public;
grant execute on function public.is_nvci_admin() to authenticated;

alter table public.admin_users enable row level security;
alter table public.applications enable row level security;

drop policy if exists "Admins can read admin list" on public.admin_users;
create policy "Admins can read admin list" on public.admin_users
for select to authenticated using (public.is_nvci_admin());

drop policy if exists "Public can submit applications" on public.applications;
create policy "Public can submit applications" on public.applications
for insert to anon, authenticated
with check (status = 'pending' and member_id is null);

drop policy if exists "Admins can read applications" on public.applications;
create policy "Admins can read applications" on public.applications
for select to authenticated using (public.is_nvci_admin());

drop policy if exists "Admins can update applications" on public.applications;
create policy "Admins can update applications" on public.applications
for update to authenticated
using (public.is_nvci_admin())
with check (public.is_nvci_admin());

-- Private bucket. Public applicants can upload only into a UUID-named folder.
-- For a production deployment, add server-side rate limiting / upload validation.
insert into storage.buckets (id,name,public,file_size_limit,allowed_mime_types)
values ('member-photos','member-photos',false,2097152,array['image/jpeg','image/png','image/webp'])
on conflict (id) do update set public=false,file_size_limit=2097152,allowed_mime_types=array['image/jpeg','image/png','image/webp'];

drop policy if exists "Applicants can upload application photos" on storage.objects;
create policy "Applicants can upload application photos" on storage.objects
for insert to anon, authenticated
with check (
  bucket_id='member-photos'
  and (storage.foldername(name))[1] ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
);

drop policy if exists "Admins can read member photos" on storage.objects;
create policy "Admins can read member photos" on storage.objects
for select to authenticated
using (bucket_id='member-photos' and public.is_nvci_admin());

create or replace function public.approve_nvci_application(application_id uuid)
returns table(member_id text)
language plpgsql
security definer
set search_path = public
as $$
declare new_member_id text;
begin
  if not public.is_nvci_admin() then
    raise exception 'Not authorised';
  end if;
  update public.applications
     set status='approved',
         member_id=coalesce(member_id, 'NVCI-' || to_char(now(),'YY') || '-' || upper(substr(replace(id::text,'-',''),1,8)))
   where id=application_id and status='pending'
   returning applications.member_id into new_member_id;
  if new_member_id is null then
    raise exception 'Application not found or not pending';
  end if;
  return query select new_member_id;
end;
$$;

revoke all on function public.approve_nvci_application(uuid) from public;
grant execute on function public.approve_nvci_application(uuid) to authenticated;

-- After creating the first admin user in Authentication > Users, replace UUID below:
-- insert into public.admin_users(user_id) values ('PASTE-AUTH-USER-UUID-HERE');
