-- =====================================================================
-- BENENG PLATAFORMA — Fase 0: segurança da tabela "profiles"
-- Rodar no Supabase: SQL Editor → New query → colar → Run.
-- Pode rodar mais de uma vez (idempotente).
--
-- O que faz:
--   1. Liga a RLS em profiles.
--   2. Apaga as políticas antigas de profiles (quaisquer nomes) e cria novas:
--        · usuário LÊ só o próprio perfil; admin lê todos;
--        · só admin ALTERA/INSERE/APAGA perfis (cliente não consegue
--          mudar role, status ou tools e virar admin).
--   3. Trava extra (trigger): mesmo que uma política errada seja criada no
--      futuro, um não-admin não muda role/status/tools/email.
--   4. Lista, no final, as tabelas do schema public SEM RLS.
--
-- Antes de rodar: confira que SEU usuário está com role = 'admin' e
-- status = 'active' (senão você perde o acesso ao painel):
--   select id, email, role, status from public.profiles where role = 'admin';
-- =====================================================================

-- 1) Função auxiliar: o usuário logado é admin ativo?
--    SECURITY DEFINER evita recursão de RLS ao consultar profiles.
create or replace function public.is_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'admin' and status = 'active'
  );
$$;

revoke all on function public.is_admin() from public;
grant execute on function public.is_admin() to authenticated;

-- 2) RLS e políticas
alter table public.profiles enable row level security;
alter table public.profiles force row level security;

do $$
declare p record;
begin
  for p in select policyname from pg_policies
           where schemaname = 'public' and tablename = 'profiles'
  loop
    execute format('drop policy %I on public.profiles', p.policyname);
  end loop;
end $$;

create policy "profiles_select_proprio_ou_admin"
  on public.profiles for select
  to authenticated
  using (id = auth.uid() or public.is_admin());

create policy "profiles_update_admin"
  on public.profiles for update
  to authenticated
  using (public.is_admin())
  with check (public.is_admin());

create policy "profiles_insert_admin"
  on public.profiles for insert
  to authenticated
  with check (public.is_admin());

create policy "profiles_delete_admin"
  on public.profiles for delete
  to authenticated
  using (public.is_admin());

-- Visitantes sem login (anon) não enxergam nada.
revoke all on public.profiles from anon;

-- 3) Trava extra contra escalada de privilégio
create or replace function public.profiles_protege_campos()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  -- service_role (Edge Functions) e o próprio banco passam direto
  if coalesce(auth.role(), 'service_role') = 'service_role' then
    return new;
  end if;
  if not public.is_admin() then
    if new.role   is distinct from old.role
    or new.status is distinct from old.status
    or new.tools  is distinct from old.tools
    or new.email  is distinct from old.email then
      raise exception 'Somente administradores podem alterar role, status, tools ou e-mail.';
    end if;
  end if;
  -- ninguém rebaixa o próprio admin por engano
  if old.id = auth.uid() and old.role = 'admin'
     and (new.role is distinct from 'admin' or new.status is distinct from 'active') then
    raise exception 'Você não pode remover o seu próprio acesso de administrador.';
  end if;
  return new;
end;
$$;

drop trigger if exists trg_profiles_protege_campos on public.profiles;
create trigger trg_profiles_protege_campos
  before update on public.profiles
  for each row execute function public.profiles_protege_campos();

-- 4) Conferência: tabelas do schema public SEM RLS (o ideal é nenhuma)
select c.relname as tabela_sem_rls
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public' and c.relkind = 'r' and not c.relrowsecurity;
