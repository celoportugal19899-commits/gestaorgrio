// ═════════════════════════════════════════════════════════════════════════
// worker-identidade.js — VÍNCULO DE IDENTIDADE (auth_links) + login ponte.
//
// PROBLEMA QUE RESOLVE
//   O login real do sistema é por e-mail+senha (Firestore) e, em modo híbrido, cria
//   contas no Firebase Auth cujo UID é ALEATÓRIO (não é o id do doc em `users`) e que
//   NÃO têm claims. Regras que assumem "uid == users.id" ou "claim origem" nunca casam.
//
// SOLUÇÃO
//   Tabela servidor-controlada  auth_links/{firebaseUid} = { origem, docId, email, ativo, ... }
//   • Só ESTE Worker (conta de serviço) escreve nela. Cliente: leitura do próprio vínculo, nunca escrita.
//   • As regras do Firestore e o Worker resolvem "quem é" lendo o vínculo — nunca por coincidência de ID.
//   • Um mesmo colaborador pode ter vários UIDs (conta e-mail/senha do híbrido + conta ponte); todos
//     apontam ao MESMO doc de `users`. Nada é renomeado/migrado em users/postos.
//
// COMO UM VÍNCULO NASCE (migração progressiva, sem cadastro manual em massa, sem senha padrão)
//   1. POST /api/auth/sessao  (cliente já logou no Firebase Auth com e-mail+senha → Bearer ID token + senha):
//      o Worker confere a SENHA LEGADA do doc de `users`/`postos` com o mesmo e-mail e só então grava o vínculo.
//      (Provar a senha impede que alguém que "pré-registrou" o e-mail da vítima no Firebase Auth herde o acesso.)
//   2. POST /api/auth/login   (e-mail+senha): confere a senha legada (hash em `credenciais` OU texto ainda
//      existente), grava o vínculo do UID determinístico `lg_<origem>_<docId>` e devolve um CUSTOM TOKEN.
//   Nada acontece para quem não faz login: nenhum usuário real é alterado automaticamente.
//
// REVOGAÇÃO
//   Trocar/redefinir senha marca os vínculos do colaborador como ativo:false (motivo senha_alterada) → as regras
//   param de aceitar essas sessões na hora; basta logar de novo (prova a senha nova). Revogação administrativa
//   (motivo admin) só é desfeita pelo ADM.
// ═════════════════════════════════════════════════════════════════════════
import {
  fsGet, fsMerge, fsCriar, fsListar, CAMPOS_ADMIN, fsConsultaIgual, criarCustomToken, conferirSenha, hashSenha,
  validarSenhaForte, verificarIdToken, autorizarModulo, temCapacidadeServidor
} from './worker-auth.js';

const ENC = new TextEncoder();
const MAX_FALHAS = 5;
const BLOQUEIO_MS = 15 * 60 * 1000;

function igual(a, b) {
  const x = ENC.encode(String(a)), y = ENC.encode(String(b));
  let r = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) r |= (x[i] || 0) ^ (y[i] || 0);
  return r === 0;
}
function ms(v) { if (v == null) return null; if (typeof v === 'number') return v; const t = Date.parse(v); return isNaN(t) ? null : t; }
function resp(request, status, body, base) {
  const h = new Headers({ 'Content-Type': 'application/json; charset=UTF-8', 'Cache-Control': 'no-store' });
  const origin = request.headers.get('Origin');
  if (origin && base && base.origem && origin === base.origem) { h.set('Access-Control-Allow-Origin', origin); h.set('Vary', 'Origin'); }
  return new Response(JSON.stringify(body), { status, headers: h });
}
async function lerJson(request) { try { const t = await request.text(); if (t.length > 20000) return null; return JSON.parse(t); } catch (e) { return null; } }
function b64urlTxt(s) { let b = ''; for (const c of ENC.encode(s)) b += String.fromCharCode(c); return btoa(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
export function uidPonte(origem, docId) { return 'lg_' + origem + '_' + docId; }
function uidCred(origem, docId) { return origem === 'postos' ? 'posto_' + docId : docId; } // chave de `credenciais` (mesmo padrão do worker-auth)
const ID_OK = /^[A-Za-z0-9_-]{1,128}$/;
// Login por Worker liga com LOGIN_WORKER_ATIVO=1. LOGIN_WORKER_PILOTO="a@x.com,b@y.com" restringe a ativação a esses e-mails
// (os demais recebem 503 'disabled' e seguem no login legado) — usado na fase piloto. Vazio/ausente = todos.
export function senhasLegadasRemovidas(env) { return env.SENHAS_LEGADAS_REMOVIDAS === '1'; }
// Enquanto as senhas legadas NÃO foram removidas (fase de transição), toda senha definida pelo Worker é ESPELHADA no texto legado do cadastro,
// para que quem ainda usa o login antigo (fora do piloto) nunca fique sem acesso. Sem `senhaAlteradaEm`, o texto legado continua valendo no Worker.
const espelharLegado = env => !senhasLegadasRemovidas(env);
// Troca obrigatória: marca do cadastro/credencial OU prazo agendado para quem ainda usa senha padrão (credenciais.trocaPadraoAte).
const trocaObrigatoria = (doc, cred) => !!(doc && doc.mustChangePassword === true) || !!(cred && (cred.mustChange === true || (cred.trocaPadraoAte && Date.now() >= (Date.parse(cred.trocaPadraoAte) || Infinity))));
const marcaTroca = env => (espelharLegado(env) ? {} : { senhaAlteradaEm: new Date().toISOString() });
export function loginWorkerPermitido(env, email) {
  if (env.LOGIN_WORKER_ATIVO !== '1') return false;
  if (senhasLegadasRemovidas(env)) return true;      // sem senha legada não existe "login legado": o piloto deixa de valer
  const lista = String(env.LOGIN_WORKER_PILOTO || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
  return !lista.length || lista.includes(String(email || '').trim().toLowerCase());
}

// Remove tudo que é segredo antes de devolver o doc ao navegador.
export function perfilPublico(origem, doc) {
  const o = Object.assign({}, doc);
  delete o.password; delete o.__id;
  o.id = doc.__id;
  return o;
}

// ───────────── busca e conferência da senha LEGADA ─────────────
export async function buscarCandidatos(env, email) {
  const out = [], vistos = new Set();
  for (const col of ['users', 'postos']) {            // mesma ordem do login legado: users primeiro, depois postos
    for (const t of [email, email.toLowerCase()]) {
      const r = await fsConsultaIgual(env, col, 'email', t, 5);
      for (const d of r) { const k = col + '/' + d.__id; if (!vistos.has(k)) { vistos.add(k); out.push({ origem: col, doc: d }); } }
    }
  }
  return out;
}
// Senha vale se bater com o hash em `credenciais` OU (enquanto não foi trocada pelo Worker) com o texto legado.
export async function senhaLegadaConfere(env, cand, senha) {
  const cred = await fsGet(env, 'credenciais/' + uidCred(cand.origem, cand.doc.__id));
  if (cred && cred.algo && await conferirSenha(senha, cred)) return { ok: true, cred };
  const plano = cand.doc.password;
  const trocadaPeloWorker = !!(cred && cred.senhaAlteradaEm);
  if (!trocadaPeloWorker && typeof plano === 'string' && plano && igual(plano, senha)) return { ok: true, cred };
  return { ok: false, cred };
}
async function achar(env, email, senha) {
  for (const c of await buscarCandidatos(env, email)) {
    const r = await senhaLegadaConfere(env, c, senha);
    if (r.ok) return Object.assign({ cred: r.cred }, c);
  }
  return null;
}

// ───────────── bloqueio por tentativas (por e-mail; coleção só do Worker) ─────────────
async function bloqueado(env, email) {
  const t = await fsGet(env, 'auth_tentativas/' + b64urlTxt(email.toLowerCase()));
  return !!(t && t.bloqueadoAte && ms(t.bloqueadoAte) > Date.now());
}
async function registrarFalha(env, email) {
  const id = 'auth_tentativas/' + b64urlTxt(email.toLowerCase());
  const t = await fsGet(env, id);
  const falhas = ((t && t.falhas) || 0) + 1;
  await fsMerge(env, id, falhas >= MAX_FALHAS ? { falhas: 0, bloqueadoAte: new Date(Date.now() + BLOQUEIO_MS).toISOString() } : { falhas });
}
async function limparFalhas(env, email) {
  const id = 'auth_tentativas/' + b64urlTxt(email.toLowerCase());
  const t = await fsGet(env, id);
  if (t && (t.falhas || t.bloqueadoAte)) await fsMerge(env, id, { falhas: 0, bloqueadoAte: null });
}

// ───────────── vínculos ─────────────
async function gravarVinculo(env, authUid, cand, via) {
  const atual = await fsGet(env, 'auth_links/' + authUid);
  if (atual && atual.ativo === false && atual.revogadoMotivo === 'admin') return { revogado: true };
  const agora = new Date().toISOString();
  const campos = { origem: cand.origem, docId: cand.doc.__id, email: String(cand.doc.email || '').toLowerCase(), ativo: true, via, ultimoLoginEm: agora, revogadoMotivo: null };
  if (!atual) campos.criadoEm = agora;
  await fsMerge(env, 'auth_links/' + authUid, campos);
  return { revogado: false, novo: !atual };
}
// Revoga (ativo:false) todos os vínculos de um colaborador, exceto `manterAuthUid`.
export async function revogarVinculos(env, docId, motivo, manterAuthUid) {
  const ls = await fsConsultaIgual(env, 'auth_links', 'docId', docId, 100);
  let n = 0;
  for (const l of ls) {
    if (l.__id === manterAuthUid || l.ativo === false) continue;
    await fsMerge(env, 'auth_links/' + l.__id, { ativo: false, revogadoMotivo: motivo, revogadoEm: new Date().toISOString() });
    n++;
  }
  return n;
}

// ───────────── identidade da requisição (substitui worker-auth.identidadeDaRequisicao) ─────────────
// Devolve { ok, uid (= id do doc em users/postos, compatível com autorizarModulo), authUid, origem, usuario, email }.
// Sem vínculo, vale o comportamento IDÊNTICO ao do Worker em produção: uid do token == id do doc em users ("posto_<id>" p/ postos).
// Isso só ocorre com custom token emitido pelo próprio Worker — o Firebase Auth atribui UIDs aleatórios a contas e-mail/senha,
// então ninguém consegue "escolher" um uid igual ao id de um cadastro. NÃO existe resolução por e-mail (descartada: permitiria
// a quem pré-registra o e-mail da vítima herdar o acesso).
export async function identidadeDaRequisicao(request, env) {
  const m = (request.headers.get('Authorization') || '').match(/^Bearer\s+(.+)$/i);
  if (!m) return { ok: false, status: 401 };
  const v = await verificarIdToken(m[1].trim(), env);
  if (!v) return { ok: false, status: 401 };
  const link = await fsGet(env, 'auth_links/' + v.uid);
  let origem, docId, semVinculo = false;
  if (link) {
    if (link.ativo === false) return { ok: false, status: 401 };
    origem = link.origem; docId = link.docId;
  } else {                                   // comportamento de produção (uid == id do cadastro)
    if (v.uid.startsWith('posto_')) { origem = 'postos'; docId = v.uid.slice(6); } else { origem = 'users'; docId = v.uid; }
    semVinculo = true;
  }
  if (!ID_OK.test(String(docId || ''))) return { ok: false, status: 401 };
  const doc = await fsGet(env, origem + '/' + docId);
  if (!doc) return { ok: false, status: 401 };
  if (origem === 'users' && doc.ativo === false) return { ok: false, status: 401 };
  return { ok: true, uid: docId, authUid: v.uid, origem, usuario: doc, email: doc.email || null, semVinculo };
}

// ───────────── endpoints ─────────────
async function login(request, env, base) {
  const b = await lerJson(request);
  const email = String((b && b.email) || '').trim(), senha = b && b.senha;
  if (!loginWorkerPermitido(env, email)) return resp(request, 503, { ok: false, error: 'disabled' }, base); // cliente cai no login legado
  if (!email || email.length > 200 || typeof senha !== 'string' || !senha || senha.length > 200) return resp(request, 400, { ok: false, error: 'invalid_request' }, base);
  if (await bloqueado(env, email)) return resp(request, 429, { ok: false, error: 'locked' }, base);
  const ach = await achar(env, email, senha);
  if (!ach) { await registrarFalha(env, email); return resp(request, 401, { ok: false, error: 'invalid_credentials' }, base); }
  if (ach.origem === 'users' && ach.doc.ativo === false) return resp(request, 403, { ok: false, error: 'account_disabled' }, base);
  await limparFalhas(env, email);
  const authUid = uidPonte(ach.origem, ach.doc.__id);
  const v = await gravarVinculo(env, authUid, ach, 'ponte');
  if (v.revogado) return resp(request, 403, { ok: false, error: 'link_revoked' }, base);
  const customToken = await criarCustomToken(env, authUid, { origem: ach.origem, docId: ach.doc.__id });
  return resp(request, 200, { ok: true, customToken, authUid, origem: ach.origem, docId: ach.doc.__id,
    mustChangePassword: ach.origem === 'users' && trocaObrigatoria(ach.doc, ach.cred),
    user: perfilPublico(ach.origem, ach.doc) }, base);
}

async function sessao(request, env, base) {
  const m = (request.headers.get('Authorization') || '').match(/^Bearer\s+(.+)$/i);
  const v = m ? await verificarIdToken(m[1].trim(), env) : null;
  if (!v) return resp(request, 401, { ok: false, error: 'unauthorized' }, base);
  if (!loginWorkerPermitido(env, v.payload.email)) return resp(request, 503, { ok: false, error: 'disabled' }, base);
  const b = (await lerJson(request)) || {};
  const link = await fsGet(env, 'auth_links/' + v.uid);
  const email = String(v.payload.email || '').trim();
  const provider = v.payload.firebase && v.payload.firebase.sign_in_provider;
  // 1) vínculo ativo → só devolve o perfil
  if (link && link.ativo !== false && ID_OK.test(String(link.docId || ''))) {
    const doc = await fsGet(env, link.origem + '/' + link.docId);
    if (!doc || (link.origem === 'users' && doc.ativo === false)) return resp(request, 403, { ok: false, error: 'account_disabled' }, base);
    await fsMerge(env, 'auth_links/' + v.uid, { ultimoLoginEm: new Date().toISOString() });
    const credL = link.origem === 'users' ? await fsGet(env, 'credenciais/' + uidCred('users', link.docId)) : null;
    return resp(request, 200, { ok: true, authUid: v.uid, origem: link.origem, docId: link.docId, mustChangePassword: link.origem === 'users' && trocaObrigatoria(doc, credL), user: perfilPublico(link.origem, doc) }, base);
  }
  if (link && link.ativo === false && link.revogadoMotivo === 'admin') return resp(request, 403, { ok: false, error: 'link_revoked' }, base);
  // 2) sem vínculo (ou vínculo invalidado por troca de senha) → exige conta e-mail/senha E prova da senha legada
  if (provider !== 'password' || !email) return resp(request, 401, { ok: false, error: 'unauthorized' }, base);
  if (typeof b.senha !== 'string' || !b.senha) return resp(request, 400, { ok: false, error: 'senha_obrigatoria' }, base);
  if (await bloqueado(env, email)) return resp(request, 429, { ok: false, error: 'locked' }, base);
  const ach = await achar(env, email, b.senha);
  if (!ach) { await registrarFalha(env, email); return resp(request, 401, { ok: false, error: 'invalid_credentials' }, base); }
  if (ach.origem === 'users' && ach.doc.ativo === false) return resp(request, 403, { ok: false, error: 'account_disabled' }, base);
  await limparFalhas(env, email);
  const g = await gravarVinculo(env, v.uid, ach, 'sessao');
  if (g.revogado) return resp(request, 403, { ok: false, error: 'link_revoked' }, base);
  return resp(request, 200, { ok: true, authUid: v.uid, origem: ach.origem, docId: ach.doc.__id,
    mustChangePassword: ach.origem === 'users' && trocaObrigatoria(ach.doc, ach.cred),
    user: perfilPublico(ach.origem, ach.doc), vinculoNovo: g.novo }, base);
}

async function trocarSenha(request, env, base) {
  const ident = await identidadeDaRequisicao(request, env);
  if (!ident.ok) return resp(request, ident.status, { ok: false, error: 'unauthorized' }, base);
  const b = await lerJson(request);
  if (!b || typeof b.senhaAtual !== 'string' || typeof b.senhaNova !== 'string') return resp(request, 400, { ok: false, error: 'invalid_request' }, base);
  const erro = validarSenhaForte(b.senhaNova);
  if (erro) return resp(request, 400, { ok: false, error: 'weak_password', message: erro }, base);
  const cand = { origem: ident.origem, doc: Object.assign({}, ident.usuario, { __id: ident.uid }) };
  const r = await senhaLegadaConfere(env, cand, b.senhaAtual);
  if (!r.ok) return resp(request, 401, { ok: false, error: 'invalid_credentials' }, base);
  const novo = await hashSenha(env, b.senhaNova);
  await fsMerge(env, 'credenciais/' + uidCred(ident.origem, ident.uid), Object.assign({ origem: ident.origem, email: ident.email || '' }, novo, { mustChange: false, falhas: 0, bloqueadoAte: null, trocaPadraoAte: null }, marcaTroca(env)));
  if (espelharLegado(env)) await fsMerge(env, (ident.origem === 'postos' ? 'postos/' : 'users/') + ident.uid, { password: b.senhaNova });
  if (ident.origem === 'users') await fsMerge(env, 'users/' + ident.uid, { mustChangePassword: false });
  const revogados = await revogarVinculos(env, ident.uid, 'senha_alterada', ident.authUid); // derruba as OUTRAS sessões
  return resp(request, 200, { ok: true, sessoesEncerradas: revogados }, base);
}

function senhaTemporaria() {
  const alfabeto = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
  const r = crypto.getRandomValues(new Uint8Array(14));
  let s = ''; for (const x of r) s += alfabeto[x % alfabeto.length];
  return s + '7a';
}

async function adminReset(request, env, base) {
  const ident = await identidadeDaRequisicao(request, env);
  if (!ident.ok) return resp(request, ident.status, { ok: false, error: 'unauthorized' }, base);
  if (ident.origem !== 'users') return resp(request, 403, { ok: false, error: 'forbidden' }, base);
  const b = await lerJson(request);
  if (!b || typeof b.userId !== 'string' || !ID_OK.test(b.userId)) return resp(request, 400, { ok: false, error: 'invalid_request' }, base);
  const politica = await fsGet(env, 'controle_acessos_config/politica'), aclDoc = await fsGet(env, 'controle_acessos/' + ident.uid);
  if (!temCapacidadeServidor(politica, aclDoc, ident.uid, ident.usuario, 'reset_senha')) return resp(request, 403, { ok: false, error: 'forbidden' }, base);
  const alvoPosto = b.origem === 'postos';
  const alvo = await fsGet(env, (alvoPosto ? 'postos/' : 'users/') + b.userId);
  if (!alvo) return resp(request, 404, { ok: false, error: 'user_not_found' }, base);
  if (!alvoPosto && politica && (politica.principais || []).includes(b.userId) && b.userId !== ident.uid) return resp(request, 403, { ok: false, error: 'protected_user' }, base);
  let senha = typeof b.senha === 'string' && b.senha ? b.senha : null, gerada = false;
  if (senha) { const e = validarSenhaForte(senha); if (e) return resp(request, 400, { ok: false, error: 'weak_password', message: e }, base); }
  else { senha = senhaTemporaria(); gerada = true; }
  const novo = await hashSenha(env, senha);
  await fsMerge(env, 'credenciais/' + uidCred(alvoPosto ? 'postos' : 'users', b.userId), Object.assign({ origem: alvoPosto ? 'postos' : 'users', email: alvo.email || '' }, novo, { mustChange: !alvoPosto, falhas: 0, bloqueadoAte: null, trocaPadraoAte: null }, marcaTroca(env)));
  if (espelharLegado(env)) await fsMerge(env, (alvoPosto ? 'postos/' : 'users/') + b.userId, { password: senha });
  if (!alvoPosto) await fsMerge(env, 'users/' + b.userId, { mustChangePassword: true });
  const encerradas = await revogarVinculos(env, b.userId, 'senha_alterada', null);
  const agora = new Date().toISOString();
  if (typeof b.requestId === 'string' && ID_OK.test(b.requestId)) { try { await fsMerge(env, 'reset_requests/' + b.requestId, { status: 'concluido', resolvedAt: agora, resolvedBy: ident.uid }); } catch (e) { /* não bloqueia */ } }
  await fsCriar(env, 'redefinicoes_senha', { userId: b.userId, userName: alvo.name || alvo.nome || '', alvoOrigem: alvoPosto ? 'postos' : 'users', redefinidoPorId: ident.uid, redefinidoPorEmail: ident.email || '', redefinidoPorNome: ident.usuario.name || '', data: agora, senhaGerada: gerada });
  return resp(request, 200, Object.assign({ ok: true, sessoesEncerradas: encerradas }, gerada ? { senhaTemporaria: senha } : {}), base);
}

// Cria colaborador SEM gravar senha no doc (hash em `credenciais`, troca obrigatória no 1º acesso).
async function criarUsuario(request, env, base) {
  if (env.LOGIN_WORKER_ATIVO !== '1') return resp(request, 503, { ok: false, error: 'disabled' }, base);
  const ident = await identidadeDaRequisicao(request, env);
  if (!ident.ok) return resp(request, ident.status, { ok: false, error: 'unauthorized' }, base);
  if (ident.origem !== 'users') return resp(request, 403, { ok: false, error: 'forbidden' }, base);
  const permitido = await autorizarModulo(env, { uid: ident.uid }, 'time', 2, ident.usuario.role === 'admin');
  if (!permitido) return resp(request, 403, { ok: false, error: 'forbidden' }, base);
  const b = await lerJson(request);
  const nome = String((b && b.name) || '').trim(), email = String((b && b.email) || '').trim();
  if (!nome || !email || nome.length > 120 || email.length > 200 || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return resp(request, 400, { ok: false, error: 'invalid_request' }, base);
  if ((await buscarCandidatos(env, email)).length) return resp(request, 409, { ok: false, error: 'email_exists' }, base);
  let senha = typeof b.senha === 'string' && b.senha ? b.senha : null, gerada = false;
  if (senha) { const e = validarSenhaForte(senha); if (e) return resp(request, 400, { ok: false, error: 'weak_password', message: e }, base); }
  else { senha = senhaTemporaria(); gerada = true; }
  const campos = { name: nome, email, role: 'collaborator', cargo: String(b.cargo || '').slice(0, 80), horarioInicio: String(b.horarioInicio || '08:00'), horarioFim: String(b.horarioFim || '17:00'),
    matriculaBR: String(b.matriculaBR || '').slice(0, 40), emCurso: false, ativo: true, mustChangePassword: true, createdAt: new Date().toISOString() };
  const criado = await fsCriar(env, 'users', campos);
  await fsMerge(env, 'users/' + criado.__id, Object.assign({ id: criado.__id }, espelharLegado(env) ? { password: senha } : {}));
  const novo = await hashSenha(env, senha);
  await fsMerge(env, 'credenciais/' + criado.__id, Object.assign({ origem: 'users', email }, novo, { mustChange: true, falhas: 0 }, marcaTroca(env)));
  return resp(request, 200, Object.assign({ ok: true, id: criado.__id }, gerada ? { senhaTemporaria: senha } : {}), base);
}

// /api/auth/modo — público, sem dados: diz ao navegador se deve usar o login do Worker.
function modo(request, env, base) {
  return resp(request, 200, { ok: true, modo: env.LOGIN_WORKER_ATIVO === '1' ? 'worker' : 'legado', legado: !senhasLegadasRemovidas(env) }, base);
}

// ───────────── /api/setup/vinculos* (SETUP_TOKEN) — monitoramento e revogação ─────────────
function setupAutorizado(request, env) {
  const t = request.headers.get('X-Setup-Token') || '';
  return !!env.SETUP_TOKEN && env.SETUP_TOKEN.length >= 24 && igual(t, env.SETUP_TOKEN);
}
async function setupVinculos(request, env, base, rota) {
  if (!setupAutorizado(request, env)) {
    // Diagnóstico SOMENTE em homologação: diz o motivo e os tamanhos (nunca o valor). Em produção a resposta continua genérica.
    const hml = env.AMBIENTE_HML === '1' && env.PROJETO_HML_ESPERADO && env.PROJETO_HML_ESPERADO !== PROJETO_PRODUCAO;
    if (!hml) return resp(request, 401, { ok: false, error: 'unauthorized' }, base);
    const rec = request.headers.get('X-Setup-Token') || '', cfg = env.SETUP_TOKEN || '';
    const motivo = !cfg ? 'segredo_nao_configurado_neste_worker' : cfg.length < 24 ? 'segredo_com_menos_de_24_caracteres' : !rec ? 'cabecalho_X-Setup-Token_ausente' : 'token_enviado_diferente_do_segredo';
    return resp(request, 401, { ok: false, error: 'unauthorized', motivo, tamanhoSegredo: cfg.length, tamanhoEnviado: rec.length }, base);
  }
  if (rota === 'vinculos') {
    const [users, postos, links] = await Promise.all([fsListar(env, 'users', CAMPOS_ADMIN), fsListar(env, 'postos', CAMPOS_ADMIN), fsListar(env, 'auth_links')]);
    const ativos = links.filter(l => l.ativo !== false);
    const comVinculo = new Set(ativos.map(l => l.origem + '/' + l.docId));
    const semVinculo = [...users.map(d => ({ o: 'users', d })), ...postos.map(d => ({ o: 'postos', d }))].filter(x => !comVinculo.has(x.o + '/' + x.d.__id));
    return resp(request, 200, { ok: true, usuarios: users.length, postos: postos.length, vinculosAtivos: ativos.length, vinculosRevogados: links.length - ativos.length,
      colaboradoresComVinculo: users.filter(u => comVinculo.has('users/' + u.__id)).length, postosComVinculo: postos.filter(p => comVinculo.has('postos/' + p.__id)).length,
      semVinculo: semVinculo.map(x => ({ origem: x.o, id: x.d.__id, nome: x.d.name || x.d.nome || '' })),
      comSenhaEmTexto: [...users, ...postos].filter(d => typeof d.password === 'string' && d.password).length }, base);
  }
  if (rota === 'semear-hml') return semearHml(request, env, base);
  if (rota === 'verificar') return verificarContas(request, env, base);
  if (rota === 'vinculos-revogar') {
    const b = (await lerJson(request)) || {};
    if (!ID_OK.test(String(b.authUid || ''))) return resp(request, 400, { ok: false, error: 'invalid_request' }, base);
    const l = await fsGet(env, 'auth_links/' + b.authUid);
    if (!l) return resp(request, 404, { ok: false, error: 'not_found' }, base);
    await fsMerge(env, 'auth_links/' + b.authUid, { ativo: false, revogadoMotivo: 'admin', revogadoEm: new Date().toISOString() });
    return resp(request, 200, { ok: true }, base);
  }
  return resp(request, 404, { ok: false, error: 'not_found' }, base);
}


// ───────────── /api/setup/verificar (SOMENTE LEITURA) — verificação prévia + "teste de login" antes de remover as senhas ─────────────
// Para cada cadastro (users/postos): e-mail presente/duplicado, hash existente e, quando ainda há senha em texto, se o HASH CONFERE com ela
// (é exatamente o teste que o login fará). Nunca devolve senha/hash. Paginado (PBKDF2 consome CPU): ?offset=0&limite=15.
async function verificarContas(request, env, base) {
  if (request.method !== 'GET') return resp(request, 405, { ok: false, error: 'method_not_allowed' }, base);
  const u = new URL(request.url);
  const offset = Math.max(parseInt(u.searchParams.get('offset'), 10) || 0, 0), limite = Math.min(Math.max(parseInt(u.searchParams.get('limite'), 10) || 15, 1), 25);
  const [users, postos, creds] = await Promise.all([fsListar(env, 'users', CAMPOS_ADMIN), fsListar(env, 'postos', CAMPOS_ADMIN), fsListar(env, 'credenciais')]);
  const todos = [...users.map(d => ({ origem: 'users', d })), ...postos.map(d => ({ origem: 'postos', d }))].sort((a, b) => (a.origem + a.d.__id).localeCompare(b.origem + b.d.__id));
  const credPor = new Map(creds.map(c => [c.__id, c]));
  const contagemEmail = {}; todos.forEach(x => { const e = String(x.d.email || '').trim().toLowerCase(); if (e) contagemEmail[e] = (contagemEmail[e] || 0) + 1; });
  const fatia = todos.slice(offset, offset + limite);
  const problemas = []; let ok = 0, hashConfere = 0, semTextoComHash = 0;
  for (const x of fatia) {
    const id = x.origem + '/' + x.d.__id, nome = x.d.name || x.d.nome || '';
    const ativo = x.origem === 'postos' ? true : x.d.ativo !== false;
    const email = String(x.d.email || '').trim().toLowerCase();
    const cred = credPor.get(uidCred(x.origem, x.d.__id));
    const temTexto = typeof x.d.password === 'string' && !!x.d.password;
    const p = [];
    if (!email || !/^[^@\s]+@[^@\s]+$/.test(email)) p.push('sem_email_valido');
    else if (contagemEmail[email] > 1 && x.origem === 'users') p.push('email_repetido');
    if (!cred && temTexto) p.push('sem_hash_ainda');                       // normal ANTES da migração
    if (!cred && !temTexto && ativo) p.push('SEM_ACESSO_nem_hash_nem_senha'); // ninguém consegue entrar → bloqueia
    if (cred && temTexto) { if (await conferirSenha(x.d.password, cred)) hashConfere++; else p.push('HASH_NAO_CONFERE_COM_A_SENHA'); }
    if (cred && !temTexto) semTextoComHash++;
    if (p.length) problemas.push({ id, nome, ativo, problemas: p }); else ok++;
  }
  const fim = offset + limite >= todos.length;
  return resp(request, 200, { ok: true, total: todos.length, offset, limite, proximoOffset: fim ? null : offset + limite, verificadosNestaPagina: fatia.length, semProblema: ok, hashConfereComSenhaAtual: hashConfere, jaSemTextoComHash: semTextoComHash,
    problemas, observacao: 'Bloqueiam o finalizar: SEM_ACESSO_nem_hash_nem_senha, HASH_NAO_CONFERE_COM_A_SENHA, sem_hash_ainda. Os demais (e-mail) pedem correção cadastral mas não impedem a remoção.' }, base);
}

// ───────────── /api/setup/semear-hml — SOMENTE no ambiente de homologação ─────────────
// Cria usuários de TESTE (senhas aleatórias mostradas uma única vez). Trava tripla: AMBIENTE_HML="1", PROJETO_HML_ESPERADO == projeto
// da conta de serviço, e recusa o id de projeto de produção. Nunca roda em produção.
const PROJETO_PRODUCAO = 'gestao-rg-rio';
async function semearHml(request, env, base) {
  if (request.method !== 'POST') return resp(request, 405, { ok: false, error: 'method_not_allowed' }, base);
  let projeto = '';
  try { projeto = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT).project_id || env.FIREBASE_PROJECT_ID || ''; } catch (e) { /* segue vazio */ }
  projeto = env.FIREBASE_PROJECT_ID || projeto;
  if (env.AMBIENTE_HML !== '1' || !env.PROJETO_HML_ESPERADO || env.PROJETO_HML_ESPERADO !== projeto || projeto === PROJETO_PRODUCAO || !projeto)
    return resp(request, 403, { ok: false, error: 'somente_homologacao' }, base);
  const b = (await lerJson(request)) || {};
  if (b.confirmar !== 'SEMEAR_DADOS_DE_TESTE') return resp(request, 400, { ok: false, error: 'confirmacao_necessaria' }, base);
  // b.lote (opcional, ex.: "12011720"): semeia um conjunto NOVO e isolado (ids ens<lote>_*, e-mails ens<lote>.*@teste.local) sem tocar nas contas
  // já existentes nem na política — permite repetir o ensaio da migração em HML sem apagar nada.
  const lote = (typeof b.lote === 'string' && /^[a-z0-9]{1,10}$/.test(b.lote)) ? b.lote : '';
  if (b.lote !== undefined && !lote) return resp(request, 400, { ok: false, error: 'lote_invalido' }, base);
  if (lote) { if (await fsGet(env, 'users/ens' + lote + '_admin')) return resp(request, 409, { ok: false, error: 'lote_ja_semeado' }, base); }
  else { const existentes = await fsListar(env, 'users');
    if (existentes.length && b.forcar !== true) return resp(request, 409, { ok: false, error: 'ja_semeado', usuarios: existentes.length }, base); }
  let contas = [
    { id: 'hml_admin', col: 'users', email: 'hml.admin@teste.local', name: 'HML Admin (principal)', role: 'admin', cargo: 'Administrador', senha: 'hash' },
    { id: 'hml_sup', col: 'users', email: 'supervisor.teste@gruporgbrasil.com', name: 'HML Supervisor', role: 'collaborator', cargo: 'Supervisor', senha: 'texto' },
    { id: 'hml_rh', col: 'users', email: 'plicila.silva@gruporgbrasil.com', name: 'HML RH (usa o e-mail da regra rh())', role: 'collaborator', cargo: 'Assistente de Qualidade', senha: 'texto' },
    { id: 'hml_colab1', col: 'users', email: 'hml.colab1@teste.local', name: 'HML Colaborador 1', role: 'collaborator', cargo: 'Atendente', senha: 'texto', padrao: true },
    { id: 'hml_colab2', col: 'users', email: 'hml.colab2@teste.local', name: 'HML Colaborador 2', role: 'collaborator', cargo: 'Atendente', senha: 'texto', padrao: true },
    { id: 'hml_ja', col: 'users', email: 'hml.jovem@teste.local', name: 'HML Jovem Aprendiz', role: 'collaborator', cargo: 'Jovem Aprendiz', senha: 'texto', padrao: true },
    { id: 'hml_off', col: 'users', email: 'hml.desativado@teste.local', name: 'HML Desativado', role: 'collaborator', cargo: 'Atendente', senha: 'texto', ativo: false, padrao: true },
    { id: 'hml_posto', col: 'postos', email: 'hml.posto@teste.local', name: 'HML Posto', nome: 'HML Posto A', role: 'posto', senha: 'texto' }
  ];
  if (lote) contas = contas.map(c => Object.assign({}, c, { id: c.id.replace(/^hml_/, 'ens' + lote + '_'), email: (c.id === 'hml_sup' || c.id === 'hml_rh') ? 'ens' + lote + '.' + c.id.slice(4) + '@teste.local' : c.email.replace(/^hml\./, 'ens' + lote + '.'), name: c.name.replace(/^HML/, 'ENS ' + lote) }));
  const entregues = [];
  for (const c of contas) {
    const senha = (b.senhaPadrao === true && c.senha === 'texto' && c.col === 'users' && c.padrao === true) ? 'rg@2026' : senhaTemporaria(); // senhaPadrao:true → colaboradores de teste com a senha padrão (ensaio das ~104 contas)
    const doc = { id: c.id, name: c.name, email: c.email, role: c.role, cargo: c.cargo || '', ativo: c.ativo !== false, createdAt: new Date().toISOString() };
    if (c.nome) doc.nome = c.nome;
    if (c.senha === 'texto') doc.password = senha;       // estado LEGADO (senha em texto) p/ testar a migração progressiva
    await fsMerge(env, c.col + '/' + c.id, doc);
    if (c.senha === 'hash') { const h = await hashSenha(env, senha); await fsMerge(env, 'credenciais/' + uidCred(c.col, c.id), Object.assign({ origem: c.col, email: c.email }, h, { mustChange: false, falhas: 0 })); }
    entregues.push({ email: c.email, perfil: c.name, estado: c.senha === 'texto' ? 'senha legada (texto)' : 'senha já em hash', senha });
  }
  if (!lote) await fsMerge(env, 'controle_acessos_config/politica', { ativa: false, principais: ['hml_admin'], delegados: [], versao: 1, criadoEm: new Date().toISOString(), criadoPor: 'semear-hml' });
  return resp(request, 200, { ok: true, projeto, aviso: 'Anote as senhas AGORA: não serão exibidas de novo.', contas: entregues }, base);
}

// ───────────── roteador: devolve null se a rota não for daqui (cai em tratarRotasAuth) ─────────────
export async function tratarRotasIdentidade(request, env, base) {
  const p = new URL(request.url).pathname;
  const minhas = ['/api/auth/login', '/api/auth/sessao', '/api/auth/change-password', '/api/auth/admin-reset', '/api/auth/criar-usuario', '/api/auth/modo'];
  const setup = p === '/api/setup/vinculos' || p === '/api/setup/vinculos-revogar' || p === '/api/setup/semear-hml' || p === '/api/setup/verificar';
  if (!minhas.includes(p) && !setup) return null;
  if (env.LOGIN_WORKER_ATIVO !== '1' && ['/api/auth/login', '/api/auth/change-password', '/api/auth/admin-reset'].includes(p)) return null; // flag desligada = rotas de produção intactas
  if (request.method === 'OPTIONS') return resp(request, 204, {}, base);
  try {
    if (setup) return await setupVinculos(request, env, base, p.slice('/api/setup/'.length));
    if (p === '/api/auth/modo') return modo(request, env, base);
    if (request.method !== 'POST') return resp(request, 405, { ok: false, error: 'method_not_allowed' }, base);
    if (p === '/api/auth/login') return await login(request, env, base);
    if (p === '/api/auth/sessao') return await sessao(request, env, base);
    if (p === '/api/auth/change-password') return await trocarSenha(request, env, base);
    if (p === '/api/auth/admin-reset') return await adminReset(request, env, base);
    if (p === '/api/auth/criar-usuario') return await criarUsuario(request, env, base);
  } catch (e) {
    console.error('[identidade] erro interno:', e && e.message);
    return resp(request, 500, { ok: false, error: 'internal_error' }, base);
  }
  return null;
}
