-- Holerite MK/REP v2 — executar no Supabase (SQL Editor).
-- Idempotente: pode rodar na instalação nova ou sobre a v1 já executada.
-- Privacidade: tabelas sem acesso direto anon/authenticated; somente RPCs
-- SECURITY DEFINER validadas por login+hash devolvem dados.
create extension if not exists pgcrypto;

create table if not exists public.holerite_funcionarios (
  id uuid primary key default gen_random_uuid(),
  nome text not null,
  cpf text,
  login text not null unique,
  senha_hash text not null,
  ativo boolean not null default true,
  senha_alterada_em timestamptz,
  senha_alteracao_metodo text,
  criado_em timestamptz not null default now(),
  atualizado_em timestamptz not null default now()
);
-- Migração v1 -> v2 (segura para rodar de novo).
alter table public.holerite_funcionarios
  add column if not exists senha_alterada_em timestamptz,
  add column if not exists senha_alteracao_metodo text;
create unique index if not exists holerite_funcionarios_cpf_uidx
  on public.holerite_funcionarios(cpf) where cpf is not null and cpf <> '';

create table if not exists public.holerites (
  id uuid primary key default gen_random_uuid(),
  funcionario_id uuid not null references public.holerite_funcionarios(id) on delete cascade,
  competencia text not null,
  tipo text not null default 'Mensal',
  titulo text,
  pdf_base64 text not null,
  pdf_nome text,
  paginas int not null default 1,
  assinatura_base64 text,
  assinado_em timestamptz,
  criado_em timestamptz not null default now(),
  atualizado_em timestamptz not null default now(),
  unique(funcionario_id, competencia, tipo)
);

-- Auditoria de toda definição/troca de senha do funcionário.
create table if not exists public.holerite_senha_eventos (
  id uuid primary key default gen_random_uuid(),
  funcionario_id uuid not null references public.holerite_funcionarios(id) on delete cascade,
  login text not null,
  metodo text not null check (metodo in (
    'criacao_admin','admin_direta','funcionario_senha_antiga','recuperacao_cpf')),
  alterado_por text,
  criado_em timestamptz not null default now()
);
create index if not exists holerite_senha_eventos_funcionario_idx
  on public.holerite_senha_eventos(funcionario_id, criado_em desc);

alter table public.holerite_funcionarios enable row level security;
alter table public.holerites enable row level security;
alter table public.holerite_senha_eventos enable row level security;
revoke all on public.holerite_funcionarios from anon, authenticated;
revoke all on public.holerites from anon, authenticated;
revoke all on public.holerite_senha_eventos from anon, authenticated;

create or replace function public.holerite_registrar_troca_senha(
  p_funcionario_id uuid,p_login text,p_metodo text,p_alterado_por text)
returns void language sql security definer set search_path=public as $$
  insert into public.holerite_senha_eventos(funcionario_id,login,metodo,alterado_por)
  values(p_funcionario_id,lower(p_login),p_metodo,lower(coalesce(p_alterado_por,p_login)));
$$;
revoke all on function public.holerite_registrar_troca_senha(uuid,text,text,text) from public;

create or replace function public.holerite_admin_ok(p_login text, p_hash text)
returns boolean language sql security definer set search_path=public as $$
  select exists(
    select 1 from public.logins l
    where lower(l.login)=lower(p_login) and l.ativo=true and l.senha_hash=p_hash
      and (l.admin=true or lower(l.login)='claudinho'
           or 'holerite' = any(string_to_array(replace(coalesce(l.sistemas,''),' ',''),',')))
  );
$$;

create or replace function public.holerite_validar(p_login text, p_hash text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare l record; f record;
begin
  select * into l from public.logins
   where lower(login)=lower(p_login) and ativo=true and senha_hash=p_hash
     and (admin=true or lower(login)='claudinho'
          or 'holerite' = any(string_to_array(replace(coalesce(sistemas,''),' ',''),',')));
  if found then
    return jsonb_build_object('ok',true,'tipo','admin','nome',l.nome,'login',lower(l.login),
      'admin',(l.admin=true or lower(l.login)='claudinho'),
      'abas',case when l.abas is not null and l.abas ? 'holerite' then l.abas->'holerite' else null end);
  end if;
  select * into f from public.holerite_funcionarios
   where lower(login)=lower(p_login) and ativo=true and senha_hash=p_hash;
  if found then
    return jsonb_build_object('ok',true,'tipo','funcionario','nome',f.nome,
      'login',lower(f.login),'funcionario_id',f.id,'abas',jsonb_build_array('meus'));
  end if;
  return jsonb_build_object('ok',false);
end $$;

create or replace function public.holerite_admin_funcionarios(p_login text, p_hash text)
returns jsonb language plpgsql security definer set search_path=public as $$
begin
  if not public.holerite_admin_ok(p_login,p_hash) then raise exception 'Sem permissão'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id',id,'nome',nome,'cpf',cpf,
    'login',login,'ativo',ativo,'senha_alterada_em',senha_alterada_em,
    'senha_alteracao_metodo',senha_alteracao_metodo) order by nome)
    from public.holerite_funcionarios),'[]'::jsonb);
end $$;

-- Stephanie/admin cria funcionário e altera a senha dele direto (sem senha antiga).
create or replace function public.holerite_admin_salvar_funcionario(
  p_login text,p_hash text,p_id uuid,p_nome text,p_cpf text,
  p_login_func text,p_senha_hash text,p_ativo boolean)
returns jsonb language plpgsql security definer set search_path=public as $$
declare f record; v_cpf text := nullif(regexp_replace(coalesce(p_cpf,''),'\D','','g'),'');
begin
  if not public.holerite_admin_ok(p_login,p_hash) then raise exception 'Sem permissão'; end if;
  if p_id is null then
    if coalesce(p_senha_hash,'')='' then raise exception 'Informe a senha inicial'; end if;
    if v_cpf is null or length(v_cpf)<>11 then
      raise exception 'Informe o CPF com 11 números para o funcionário poder recuperar a senha';
    end if;
    insert into public.holerite_funcionarios(
      nome,cpf,login,senha_hash,ativo,senha_alterada_em,senha_alteracao_metodo)
    values(p_nome,v_cpf,lower(p_login_func),p_senha_hash,coalesce(p_ativo,true),
      now(),'criacao_admin')
    returning * into f;
    perform public.holerite_registrar_troca_senha(f.id,f.login,'criacao_admin',p_login);
  else
    select * into f from public.holerite_funcionarios where id=p_id;
    if not found then raise exception 'Funcionário não encontrado'; end if;
    -- CPF novo/alterado precisa ter 11 números (é a chave da recuperação).
    if v_cpf is distinct from nullif(regexp_replace(coalesce(f.cpf,''),'\D','','g'),'')
       and (v_cpf is null or length(v_cpf)<>11) then
      raise exception 'Informe o CPF com 11 números para o funcionário poder recuperar a senha';
    end if;
    update public.holerite_funcionarios set nome=p_nome,cpf=v_cpf,
      login=lower(p_login_func),ativo=coalesce(p_ativo,true),atualizado_em=now(),
      senha_hash=case when coalesce(p_senha_hash,'')<>'' then p_senha_hash else senha_hash end,
      senha_alterada_em=case when coalesce(p_senha_hash,'')<>'' then now() else senha_alterada_em end,
      senha_alteracao_metodo=case when coalesce(p_senha_hash,'')<>'' then 'admin_direta' else senha_alteracao_metodo end
    where id=p_id returning * into f;
    if coalesce(p_senha_hash,'')<>'' then
      perform public.holerite_registrar_troca_senha(f.id,f.login,'admin_direta',p_login);
    end if;
  end if;
  return jsonb_build_object('ok',true,'id',f.id);
end $$;

create or replace function public.holerite_admin_publicar(
  p_login text,p_hash text,p_funcionario_id uuid,p_competencia text,p_tipo text,
  p_titulo text,p_pdf_base64 text,p_pdf_nome text,p_paginas int)
returns jsonb language plpgsql security definer set search_path=public as $$
declare h record;
begin
  if not public.holerite_admin_ok(p_login,p_hash) then raise exception 'Sem permissão'; end if;
  insert into public.holerites(funcionario_id,competencia,tipo,titulo,pdf_base64,pdf_nome,paginas)
  values(p_funcionario_id,p_competencia,p_tipo,p_titulo,p_pdf_base64,p_pdf_nome,coalesce(p_paginas,1))
  on conflict(funcionario_id,competencia,tipo) do update
    set titulo=excluded.titulo,pdf_base64=excluded.pdf_base64,pdf_nome=excluded.pdf_nome,
        paginas=excluded.paginas,atualizado_em=now(),
        assinatura_base64=case when public.holerites.assinado_em is null then null else public.holerites.assinatura_base64 end,
        assinado_em=case when public.holerites.assinado_em is null then null else public.holerites.assinado_em end
  returning * into h;
  return jsonb_build_object('ok',true,'id',h.id);
end $$;

create or replace function public.holerite_admin_listar(p_login text,p_hash text)
returns jsonb language plpgsql security definer set search_path=public as $$
begin
  if not public.holerite_admin_ok(p_login,p_hash) then raise exception 'Sem permissão'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object(
    'id',h.id,'funcionario_id',h.funcionario_id,'funcionario_nome',f.nome,
    'funcionario_login',f.login,'competencia',h.competencia,'tipo',h.tipo,'titulo',h.titulo,
    'paginas',h.paginas,'assinatura_base64',h.assinatura_base64,'assinado_em',h.assinado_em)
    order by h.competencia desc,f.nome)
    from public.holerites h join public.holerite_funcionarios f on f.id=h.funcionario_id),'[]'::jsonb);
end $$;

create or replace function public.holerite_meus(p_login text,p_hash text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare f record;
begin
  select * into f from public.holerite_funcionarios
   where lower(login)=lower(p_login) and ativo=true and senha_hash=p_hash;
  if not found then return '[]'::jsonb; end if;
  return coalesce((select jsonb_agg(jsonb_build_object(
    'id',id,'competencia',competencia,'tipo',tipo,'titulo',titulo,'paginas',paginas,
    'assinado_em',assinado_em) order by competencia desc)
    from public.holerites where funcionario_id=f.id),'[]'::jsonb);
end $$;

-- Baixar: funcionário só o próprio; Stephanie/admin qualquer um (PDF já assinado
-- é montado no aparelho com a página de assinatura quando assinado_em existe).
create or replace function public.holerite_baixar(p_login text,p_hash text,p_id uuid)
returns jsonb language plpgsql security definer set search_path=public as $$
declare r record;
begin
  select h.*,f.nome as funcionario_nome into r
    from public.holerites h join public.holerite_funcionarios f on f.id=h.funcionario_id
   where h.id=p_id and (
     public.holerite_admin_ok(p_login,p_hash)
     or exists(select 1 from public.holerite_funcionarios me
               where me.id=h.funcionario_id and lower(me.login)=lower(p_login)
                 and me.ativo=true and me.senha_hash=p_hash));
  if not found then raise exception 'Holerite não encontrado ou sem permissão'; end if;
  return jsonb_build_object('id',r.id,'competencia',r.competencia,'tipo',r.tipo,
    'funcionario_nome',r.funcionario_nome,'pdf_base64',r.pdf_base64,
    'assinatura_base64',r.assinatura_base64,'assinado_em',r.assinado_em);
end $$;

create or replace function public.holerite_assinar(
  p_login text,p_hash text,p_id uuid,p_assinatura_base64 text)
returns jsonb language plpgsql security definer set search_path=public as $$
begin
  update public.holerites h set assinatura_base64=p_assinatura_base64,
    assinado_em=now(),atualizado_em=now()
   where h.id=p_id and h.assinado_em is null
     and exists(select 1 from public.holerite_funcionarios me
                where me.id=h.funcionario_id and lower(me.login)=lower(p_login)
                  and me.ativo=true and me.senha_hash=p_hash);
  if not found then raise exception 'Não foi possível assinar (já assinado ou sem permissão)'; end if;
  return jsonb_build_object('ok',true);
end $$;

-- Funcionário troca a própria senha: exige senha antiga + nova. Registra a troca.
create or replace function public.holerite_trocar_senha(
  p_login text,p_hash_antigo text,p_hash_novo text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare f record;
begin
  if coalesce(p_hash_novo,'')='' then raise exception 'Informe a nova senha'; end if;
  update public.holerite_funcionarios
     set senha_hash=p_hash_novo,atualizado_em=now(),senha_alterada_em=now(),
         senha_alteracao_metodo='funcionario_senha_antiga'
   where lower(login)=lower(p_login) and ativo=true and senha_hash=p_hash_antigo
   returning * into f;
  if not found then raise exception 'Senha antiga incorreta'; end if;
  perform public.holerite_registrar_troca_senha(
    f.id,f.login,'funcionario_senha_antiga',f.login);
  return jsonb_build_object('ok',true,'senha_alterada_em',f.senha_alterada_em,
    'metodo','funcionario_senha_antiga');
end $$;

-- Esqueceu completamente: login + CPF cadastrado liberam definir nova senha,
-- sem a senha antiga. Só funcionário ativo; erro genérico se não conferir.
-- A troca fica registrada (auditoria + última troca visível p/ Stephanie).
create or replace function public.holerite_recuperar_senha_cpf(
  p_login text,p_cpf text,p_hash_novo text)
returns jsonb language plpgsql security definer set search_path=public as $$
declare f record; v_cpf text := regexp_replace(coalesce(p_cpf,''),'\D','','g');
begin
  if coalesce(p_hash_novo,'')='' then raise exception 'Informe a nova senha'; end if;
  if length(v_cpf)<>11 then
    raise exception 'Login ou CPF não conferem. Confira os dados ou peça para a Stephanie trocar sua senha.';
  end if;
  update public.holerite_funcionarios
     set senha_hash=p_hash_novo,atualizado_em=now(),senha_alterada_em=now(),
         senha_alteracao_metodo='recuperacao_cpf'
   where lower(login)=lower(trim(coalesce(p_login,''))) and ativo=true
     and regexp_replace(coalesce(cpf,''),'\D','','g')=v_cpf
   returning * into f;
  if not found then
    raise exception 'Login ou CPF não conferem. Confira os dados ou peça para a Stephanie trocar sua senha.';
  end if;
  perform public.holerite_registrar_troca_senha(
    f.id,f.login,'recuperacao_cpf',f.login);
  return jsonb_build_object('ok',true,'login',lower(f.login),
    'senha_alterada_em',f.senha_alterada_em,'metodo','recuperacao_cpf');
end $$;

create or replace function public.holerite_admin_excluir(p_login text,p_hash text,p_id uuid)
returns jsonb language plpgsql security definer set search_path=public as $$
begin
  if not public.holerite_admin_ok(p_login,p_hash) then raise exception 'Sem permissão'; end if;
  delete from public.holerites where id=p_id;
  return jsonb_build_object('ok',true);
end $$;

revoke all on function public.holerite_admin_ok(text,text) from public;
grant execute on function
  public.holerite_validar(text,text),
  public.holerite_admin_funcionarios(text,text),
  public.holerite_admin_salvar_funcionario(text,text,uuid,text,text,text,text,boolean),
  public.holerite_admin_publicar(text,text,uuid,text,text,text,text,text,int),
  public.holerite_admin_listar(text,text),
  public.holerite_meus(text,text),
  public.holerite_baixar(text,text,uuid),
  public.holerite_assinar(text,text,uuid,text),
  public.holerite_trocar_senha(text,text,text),
  public.holerite_recuperar_senha_cpf(text,text,text),
  public.holerite_admin_excluir(text,text,uuid)
to anon, authenticated;
