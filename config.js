// Configuración pública de Supabase. La anon key es pública por diseño: la seguridad real
// la dan las políticas RLS de la base de datos (ver supabase/schema.sql).
// NUNCA pegar aquí la service_role key.
const SUPABASE_URL = 'https://alctchhpiticfplecsbx.supabase.co';
const SUPABASE_ANON_KEY = 'sb_publishable_MczRggNtBWNbqLtndZwqmQ_Q3y6aW59';

const sb = window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY);

const ROLES = { administrador: 'Administrador', empresa: 'Empresa' };
