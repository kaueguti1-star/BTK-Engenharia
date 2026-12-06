# Fase 0 — passos no Supabase (faça nesta ordem)

O código das páginas já foi corrigido. Estes passos são no painel do Supabase e só você pode fazer.

## 1. Conferir seu admin
No **SQL Editor**, rode:
```sql
select id, email, role, status from public.profiles where role = 'admin';
```
Seu usuário precisa aparecer com `role = admin` e `status = active`.

## 2. Aplicar a segurança da tabela `profiles`
No **SQL Editor**, cole e rode o arquivo `001_seguranca_profiles.sql`.

No final, ele lista as tabelas **sem RLS**. O ideal é que a lista venha vazia. Se aparecer alguma tabela, me avise.

## 3. Publicar a Edge Function de criar usuários
Com a Supabase CLI instalada (`npm i -g supabase`), dentro da pasta `BENENG - PMO`:
```
supabase login
supabase functions deploy admin-create-user --project-ref uybgtupjkswtkqisipom
```
Quando souber o domínio do site, coloque-o em `ALLOWED_ORIGINS` no `index.ts` e publique de novo.

## 4. Desligar o cadastro público
Vá em **Authentication → Sign In / Providers → Email** e **desative "Allow new users to sign up"**.

A partir daí, só o painel admin (pela Edge Function) cria contas.

## 5. Senhas e proteção de login
- **Authentication → Policies / Passwords:** mínimo de 10 caracteres e "leaked password protection" ligado (se o seu plano tiver).
- **Authentication → MFA:** ative e ligue o MFA no seu usuário admin.

## 6. Testar
- Entrar como admin e criar um usuário de teste com acesso só ao **PMO**.
- Entrar como esse usuário. O PMO deve abrir. O DCMA e o Praticável devem voltar ao login com o aviso "ferramenta não liberada".
- Bloquear o usuário no admin. Ele não deve conseguir abrir mais nada.

## Observações
- As chaves `sb_publishable_...` nas páginas são públicas por natureza. Elas só ficam seguras **com a RLS ligada** (passo 2).
- A chave `service_role` **nunca** vai no HTML. Ela existe só dentro da Edge Function.
- Abrir as ferramentas direto do disco (`file://`) continua funcionando em "modo local", sem login e sem nuvem.
