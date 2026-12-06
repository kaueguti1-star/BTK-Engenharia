// =====================================================================
// BENENG PLATAFORMA — Edge Function "admin-create-user"
// Cria usuário + perfil pelo servidor. Só um admin ativo consegue chamar.
// Assim o cadastro público (signup) pode ficar DESLIGADO no Supabase.
//
// Deploy (Supabase CLI):
//   supabase functions deploy admin-create-user --project-ref uybgtupjkswtkqisipom
// As variáveis SUPABASE_URL, SUPABASE_ANON_KEY e SUPABASE_SERVICE_ROLE_KEY
// já existem automaticamente nas Edge Functions. A service role NUNCA vai
// para o navegador.
// =====================================================================
import { createClient } from "npm:@supabase/supabase-js@2.119.0";

const ALLOWED_ORIGINS = [
  // Coloque aqui o(s) domínio(s) onde a plataforma está publicada:
  // "https://plataforma.seudominio.com.br",
];
const TOOLS = ["pmo", "dcma", "praticavel"];

function cors(origin: string | null) {
  const allow = ALLOWED_ORIGINS.length === 0
    ? "*"
    : (origin && ALLOWED_ORIGINS.includes(origin) ? origin : ALLOWED_ORIGINS[0]);
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin",
  };
}

function json(body: unknown, status: number, origin: string | null) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...cors(origin), "Content-Type": "application/json" },
  });
}

Deno.serve(async (req) => {
  const origin = req.headers.get("Origin");
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors(origin) });
  if (req.method !== "POST") return json({ error: "Método não permitido" }, 405, origin);

  const url = Deno.env.get("SUPABASE_URL")!;
  const anon = Deno.env.get("SUPABASE_ANON_KEY")!;
  const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;

  // 1) Quem está chamando?
  const authHeader = req.headers.get("Authorization") ?? "";
  const caller = createClient(url, anon, { global: { headers: { Authorization: authHeader } } });
  const { data: who, error: whoErr } = await caller.auth.getUser();
  if (whoErr || !who?.user) return json({ error: "Sessão inválida" }, 401, origin);

  const admin = createClient(url, service, { auth: { persistSession: false } });
  const { data: me } = await admin.from("profiles")
    .select("role, status").eq("id", who.user.id).single();
  if (!me || me.role !== "admin" || me.status !== "active") {
    return json({ error: "Apenas administradores" }, 403, origin);
  }

  // 2) Validação da entrada
  let body: { email?: string; password?: string; name?: string; tools?: string[] };
  try { body = await req.json(); } catch { return json({ error: "JSON inválido" }, 400, origin); }

  const email = String(body.email ?? "").trim().toLowerCase();
  const password = String(body.password ?? "");
  const name = String(body.name ?? "").trim().slice(0, 120);
  const tools = Array.isArray(body.tools) ? [...new Set(body.tools.filter((t) => TOOLS.includes(t)))] : [];

  if (!/^[^\s@<>"']+@[^\s@<>"']+\.[^\s@<>"']+$/.test(email) || email.length > 254) {
    return json({ error: "E-mail inválido" }, 400, origin);
  }
  if (password.length < 10) return json({ error: "Senha mínima de 10 caracteres" }, 400, origin);
  if (!tools.length) return json({ error: "Selecione ao menos uma ferramenta" }, 400, origin);
  if (/[<>]/.test(name)) return json({ error: "Nome com caracteres inválidos" }, 400, origin);

  // 3) Cria o usuário (já confirmado) e o perfil
  const { data: created, error: cErr } = await admin.auth.admin.createUser({
    email, password, email_confirm: true, user_metadata: { name },
  });
  if (cErr || !created?.user) return json({ error: cErr?.message ?? "Falha ao criar usuário" }, 400, origin);

  const { error: pErr } = await admin.from("profiles").upsert({
    id: created.user.id, email, name, role: "client", tools, status: "active",
  });
  if (pErr) {
    // desfaz para não deixar usuário sem perfil
    await admin.auth.admin.deleteUser(created.user.id);
    return json({ error: "Falha ao salvar perfil: " + pErr.message }, 500, origin);
  }

  console.log("[admin-create-user] admin=" + who.user.id + " criou user=" + created.user.id);
  return json({ id: created.user.id }, 200, origin);
});
