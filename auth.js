/* =====================================================================
   BENENG PLATAFORMA — verificação de acesso (compartilhada)
   Uso em cada ferramenta, logo após <head>:

   <style>html.auth-pending body{visibility:hidden}</style>
   <script>if(location.protocol!=='file:')document.documentElement.classList.add('auth-pending')</script>
   <script src="https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2.119.0/dist/umd/supabase.js"
           integrity="sha256-qGftvPsCk3Cu7HIj3WGAtWC2IfvjvGTGWE+wNp0be84=" crossorigin="anonymous"></script>
   <script src="auth.js" data-tool="pmo"></script>

   Regras (negar por padrão):
   · Sem sessão, perfil inexistente, bloqueado, ou ferramenta não liberada → login.
   · Admin sempre tem acesso.
   · SDK não carregou → tela de erro (não libera mais a ferramenta).
   · Aberto direto do disco (file://) → modo local, sem nuvem.
   IMPORTANTE: isto só controla a tela. A proteção real dos DADOS é a RLS
   do Supabase (ver supabase/001_seguranca_profiles.sql).
   ===================================================================== */
(function () {
  'use strict';
  var SUPABASE_URL = 'https://uybgtupjkswtkqisipom.supabase.co';
  var SUPABASE_KEY = 'sb_publishable__GlW2nbjJfGmYoBM27KqYg_oCZ6pjpQ'; // chave pública (segura só com RLS ativa)

  var me = document.currentScript;
  var TOOL_ID = (me && me.getAttribute('data-tool')) || '';
  var root = document.documentElement;

  window.PLAT_CONFIG = { url: SUPABASE_URL, key: SUPABASE_KEY };

  if (location.protocol === 'file:') {
    console.info('[auth] file:// — modo local, sem verificação de sessão.');
    root.classList.remove('auth-pending');
    return;
  }

  function release() { root.classList.remove('auth-pending'); }
  function go(url) { window.location.replace(url); }
  function fail(msg) {
    // Mantém a ferramenta escondida e mostra só a mensagem.
    function show() {
      document.body.innerHTML = '';
      var box = document.createElement('div');
      box.setAttribute('style', 'visibility:visible;font:16px/1.5 system-ui,sans-serif;max-width:480px;margin:15vh auto;padding:24px;border:1px solid #ccc;border-radius:12px;background:#fff;color:#111');
      var h = document.createElement('h2'); h.textContent = 'Não foi possível verificar seu acesso';
      var p = document.createElement('p'); p.textContent = msg;
      var a = document.createElement('a'); a.href = 'login.html'; a.textContent = 'Voltar ao login';
      box.appendChild(h); box.appendChild(p); box.appendChild(a);
      document.body.appendChild(box);
      document.body.style.visibility = 'visible';
    }
    if (document.body) show(); else document.addEventListener('DOMContentLoaded', show);
  }

  if (!window.supabase || typeof window.supabase.createClient !== 'function') {
    fail('A biblioteca de login não carregou (sem internet ou bloqueada pela rede). Tente de novo.');
    return;
  }

  var sb = window.supabase.createClient(SUPABASE_URL, SUPABASE_KEY);
  window._platSupabase = sb;
  // nomes antigos usados pelas ferramentas
  window._kgSupabase = sb; window._rnSupabase = sb;

  sb.auth.getSession().then(function (res) {
    var session = res && res.data && res.data.session;
    if (!session) { go('login.html'); return; }
    return sb.from('profiles').select('status, name, tools, role').eq('id', session.user.id).single()
      .then(function (r) {
        var profile = r.data;
        if (r.error || !profile || profile.status !== 'active') {
          return sb.auth.signOut().then(function () { go('login.html?msg=acesso_bloqueado'); });
        }
        var tools = Array.isArray(profile.tools) ? profile.tools : [];
        if (profile.role !== 'admin' && (!TOOL_ID || tools.indexOf(TOOL_ID) === -1)) {
          go('login.html?msg=ferramenta_nao_liberada');
          return;
        }
        var user = { id: session.user.id, email: session.user.email, name: profile.name, tools: tools, role: profile.role };
        window._platUser = user; window._kgUser = user; window._rnUser = user;
        release();
      });
  }).catch(function (e) {
    console.error('[auth]', e);
    fail('Erro ao consultar o servidor. Verifique a conexão e tente de novo.');
  });

  sb.auth.onAuthStateChange(function (event) {
    if (event === 'SIGNED_OUT') go('login.html');
  });
})();
