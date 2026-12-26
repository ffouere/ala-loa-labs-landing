-- Ala Loa Labs · esquema de Supabase (roles, empresas y correos autorizados)
-- Ejecutar completo, una sola vez, en Supabase → SQL Editor → New query → Run.

-- 1. Roles y tablas ---------------------------------------------------------

create type public.app_role as enum ('administrador', 'empresa');

create table public.empresas (
  id         uuid primary key default gen_random_uuid(),
  nombre     text not null unique,
  created_at timestamptz not null default now()
);

create table public.profiles (
  id         uuid primary key references auth.users (id) on delete cascade,
  email      text not null,
  role       public.app_role not null default 'empresa',
  empresa_id uuid references public.empresas (id) on delete set null,
  activo     boolean not null default true,
  created_at timestamptz not null default now()
);

create table public.invitaciones (
  email      text primary key check (email = lower(email)),
  empresa_id uuid references public.empresas (id) on delete cascade,
  role       public.app_role not null default 'empresa',
  created_at timestamptz not null default now(),
  check (role = 'administrador' or empresa_id is not null)
);

alter table public.empresas     enable row level security;
alter table public.profiles     enable row level security;
alter table public.invitaciones enable row level security;

-- 2. Funciones auxiliares (security definer para evitar recursión en RLS) -----

create function public.is_admin() returns boolean
language sql security definer set search_path = public stable as $$
  -- Un administrador cuenta como tal solo si su sesión pasó el segundo factor (aal2).
  select exists (select 1 from public.profiles
                 where id = auth.uid() and role = 'administrador' and activo)
     and coalesce(auth.jwt() ->> 'aal', 'aal1') = 'aal2';
$$;

create function public.current_empresa_id() returns uuid
language sql security definer set search_path = public stable as $$
  select empresa_id from public.profiles where id = auth.uid();
$$;

-- 3. Políticas de acceso -----------------------------------------------------
-- No existe política de INSERT/DELETE en profiles ni de UPDATE para el propio
-- usuario: nadie puede cambiarse el rol ni la empresa a sí mismo.

create policy "leer perfil propio"       on public.profiles for select using (auth.uid() = id);
create policy "admin lee perfiles"       on public.profiles for select using (public.is_admin());
create policy "admin edita perfiles"     on public.profiles for update using (public.is_admin()) with check (public.is_admin());

create policy "admin gestiona empresas"  on public.empresas for all using (public.is_admin()) with check (public.is_admin());
create policy "empresa ve la suya"       on public.empresas for select using (id = public.current_empresa_id());

create policy "admin gestiona invitaciones" on public.invitaciones for all using (public.is_admin()) with check (public.is_admin());

-- 3b. Permisos de la API de datos ------------------------------------------------
-- Supabase ya no concede acceso por defecto: sin estos GRANT la API devuelve 0 filas.
-- RLS sigue decidiendo qué filas ve cada usuario.
revoke all on public.empresas, public.profiles, public.invitaciones from anon, authenticated;
grant select, insert, update, delete on public.empresas, public.invitaciones to authenticated;
grant select, update on public.profiles to authenticated;

-- 3c. Gestión de usuarios desde la página de administración -----------------------

-- Nunca dejar el sistema sin un administrador activo (ni por cambio de rol,
-- ni por desactivación, ni por eliminación).
create function public.proteger_ultimo_admin() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if old.role = 'administrador' and old.activo
     and (tg_op = 'DELETE' or new.role <> 'administrador' or not new.activo)
     and not exists (select 1 from public.profiles
                     where role = 'administrador' and activo and id <> old.id) then
    raise exception 'Debe quedar al menos un administrador activo';
  end if;
  return case when tg_op = 'DELETE' then old else new end;
end; $$;

create trigger proteger_ultimo_admin
  before update or delete on public.profiles
  for each row execute function public.proteger_ultimo_admin();

-- Eliminar un usuario (borra cuenta y autorización). Solo administradores y nunca a
-- uno mismo; auth.users no es accesible desde el navegador, por eso va en una función.
create function public.admin_eliminar_usuario(p_id uuid) returns void
language plpgsql security definer set search_path = public, auth as $$
declare v_email text;
begin
  if not public.is_admin() then raise exception 'No autorizado'; end if;
  if p_id = auth.uid() then raise exception 'No puedes eliminar tu propia cuenta'; end if;
  select email into v_email from public.profiles where id = p_id;
  delete from auth.users where id = p_id;
  delete from public.invitaciones where email = v_email;
end; $$;

revoke all on function public.admin_eliminar_usuario(uuid) from public, anon;
grant execute on function public.admin_eliminar_usuario(uuid) to authenticated;

-- 3e. Bitácora de acciones (solo la leen los administradores) -----------------------
-- Los triggers escriben con security definer; nadie puede insertar ni borrar desde la API.
create table public.auditoria (
  id bigint generated always as identity primary key,
  creado timestamptz not null default now(),
  actor_id uuid, actor_email text,
  accion text not null, tabla text not null, detalle jsonb
);
alter table public.auditoria enable row level security;
create policy "admin lee auditoria" on public.auditoria for select using (public.is_admin());
revoke all on public.auditoria from anon, authenticated;
grant select on public.auditoria to authenticated;

create function public.registrar_auditoria() returns trigger
language plpgsql security definer set search_path = public as $$
declare v_email text;
begin
  select email into v_email from public.profiles where id = auth.uid();
  insert into public.auditoria (actor_id, actor_email, accion, tabla, detalle)
  values (auth.uid(), v_email, tg_op, tg_table_name,
    case when tg_op = 'UPDATE' then jsonb_build_object('antes', to_jsonb(old), 'despues', to_jsonb(new))
         when tg_op = 'DELETE' then to_jsonb(old) else to_jsonb(new) end);
  return coalesce(new, old);
end; $$;
revoke execute on function public.registrar_auditoria() from public, anon, authenticated;

create trigger aud_empresas      after insert or update or delete on public.empresas      for each row execute function public.registrar_auditoria();
create trigger aud_invitaciones  after insert or update or delete on public.invitaciones  for each row execute function public.registrar_auditoria();
create trigger aud_profiles      after insert or update or delete on public.profiles      for each row execute function public.registrar_auditoria();

-- 3d. Permisos de ejecución de las funciones --------------------------------------
-- Las funciones SECURITY DEFINER no deben ser llamables por anon. Las dos de apoyo a
-- RLS y la de eliminar usuarios las usa un usuario con sesión; los triggers, nadie.
revoke execute on function public.is_admin(), public.current_empresa_id(),
  public.proteger_ultimo_admin(), public.admin_eliminar_usuario(uuid)
  from public, anon, authenticated;
grant execute on function public.is_admin(), public.current_empresa_id(),
  public.admin_eliminar_usuario(uuid) to authenticated;
-- (handle_new_user se crea en la sección 4: allí se le quitan los permisos.)

-- 4. Alta de usuarios: solo correos autorizados -------------------------------
-- Al crearse una cuenta se busca el correo en invitaciones; si no está, el registro
-- se rechaza. El rol y la empresa salen de la invitación, nunca del usuario.

create function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
declare inv public.invitaciones;
begin
  select * into inv from public.invitaciones where email = lower(new.email);
  if not found then
    raise exception 'Correo no autorizado';
  end if;
  insert into public.profiles (id, email, role, empresa_id)
  values (new.id, lower(new.email), inv.role, inv.empresa_id);
  return new;
end;
$$;

revoke execute on function public.handle_new_user() from public, anon, authenticated;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- 5. Primer administrador -----------------------------------------------------
-- Autoriza tu correo como administrador y luego crea la cuenta desde "Crear cuenta"
-- en la página (descomenta y cambia el correo):
--
-- insert into public.invitaciones (email, role) values ('tu@correo.cl', 'administrador');
