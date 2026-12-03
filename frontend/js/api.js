// Camada de acesso aos dados.
// Modo simulado: abre via file:// ou com ?mock=1 na URL. Com a API real (FastAPI),
// o front é servido na mesma origem e BASE fica vazio. Só esta constante muda.
const BASE = '';
const MOCK = location.protocol === 'file:' || new URLSearchParams(location.search).has('mock');

async function api(method, path, body) {
  if (MOCK) return structuredClone(await mock(method, path, body));
  const r = await fetch(BASE + path, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!r.ok) throw new Error('Erro ' + r.status + ' em ' + path);
  return r.json();
}

// ---------- Simulação (substitui P1/P2/P4 até a integração) ----------
const PRIO = { critica: 'P1', alta: 'P2', media: 'P3', baixa: 'P4' };
const CHECK = [
  { id: 'a1', categoria: 'Autenticação', pergunta: 'As senhas são guardadas com hash forte (bcrypt ou argon2)?', referencia: 'OWASP A02 · CWE-916', severidade_base: 'alta', recomendacao: 'Troque o hash atual por argon2id ou bcrypt com custo adequado e migre as senhas no próximo login.' },
  { id: 'a2', categoria: 'Autenticação', pergunta: 'Existe limite de tentativas de login?', referencia: 'OWASP A07 · CWE-307', severidade_base: 'media', recomendacao: 'Limite tentativas por conta e por IP e aplique bloqueio temporário progressivo.' },
  { id: 'z1', categoria: 'Autorização', pergunta: 'Toda rota sensível confere a permissão no servidor?', referencia: 'OWASP A01 · CWE-862', severidade_base: 'critica', recomendacao: 'Centralize a checagem de permissão em um middleware e negue por padrão.' },
  { id: 's1', categoria: 'Segredos', pergunta: 'Nenhum segredo ou chave está no repositório?', referencia: 'OWASP A02 · CWE-798', severidade_base: 'critica', recomendacao: 'Revogue as chaves expostas, use variáveis de ambiente e instale gitleaks no pre-commit.' },
  { id: 'v1', categoria: 'Validação de entrada', pergunta: 'As entradas são validadas e as consultas ao banco são parametrizadas?', referencia: 'OWASP A03 · CWE-89', severidade_base: 'critica', recomendacao: 'Valide com esquema (ex.: pydantic) e use consultas parametrizadas em todo acesso ao banco.' },
  { id: 'h1', categoria: 'Headers', pergunta: 'A Content-Security-Policy está configurada?', referencia: 'OWASP A05 · CWE-693', severidade_base: 'media', recomendacao: "Defina uma CSP restritiva, começando por default-src 'self'." },
  { id: 'h2', categoria: 'Headers', pergunta: 'O HSTS está ativo?', referencia: 'OWASP A05 · CWE-319', severidade_base: 'media', recomendacao: 'Envie Strict-Transport-Security com max-age de pelo menos 6 meses.' },
  { id: 'x1', categoria: 'Exposição de endpoints', pergunta: '/.git e /.env estão inacessíveis pela web?', referencia: 'OWASP A05 · CWE-538', severidade_base: 'alta', recomendacao: 'Bloqueie esses caminhos no servidor web e não publique arquivos de configuração.' },
  { id: 'e1', categoria: 'Mensagens de erro', pergunta: 'Os erros mostrados ao usuário omitem detalhes internos?', referencia: 'OWASP A05 · CWE-209', severidade_base: 'baixa', recomendacao: 'Mostre mensagens genéricas ao usuário e registre o detalhe só no log do servidor.' },
];
const db = {
  apps: [{ id: 1, nome: 'Loja Demo (vulnerável)', url: 'http://127.0.0.1:5000', descricao: 'Aplicação-alvo propositalmente fraca', stack: 'Flask + SQLite', criada_em: '2026-11-20' }],
  answers: {}, findings: {}, seq: 1,
};

function setAnswers(appId, list) {
  const a = (db.answers[appId] ??= {});
  const f = (db.findings[appId] ??= []);
  for (const r of list) {
    a[r.item_id] = r;
    const it = CHECK.find(c => c.id === r.item_id);
    const ex = f.find(x => x.item_id === r.item_id);
    if (r.resposta === 'falha' && it && !ex) {
      f.push({ id: ++db.seq, app_id: appId, item_id: it.id, titulo: it.pergunta, descricao: r.evidencia || '', severidade: it.severidade_base, prioridade: PRIO[it.severidade_base], status: 'aberto', recomendacao: it.recomendacao });
    }
    if (r.resposta === 'ok' && ex) ex.status = 'corrigido';
  }
  return f;
}
setAnswers(1, [
  { app_id: 1, item_id: 'a1', resposta: 'falha', origem: 'manual', evidencia: 'Senhas em MD5' },
  { app_id: 1, item_id: 's1', resposta: 'falha', origem: 'manual', evidencia: 'Chave no config.py' },
  { app_id: 1, item_id: 'h1', resposta: 'falha', origem: 'scanner', evidencia: 'CSP ausente' },
  { app_id: 1, item_id: 'z1', resposta: 'ok', origem: 'manual', evidencia: '' },
  { app_id: 1, item_id: 'e1', resposta: 'ok', origem: 'manual', evidencia: '' },
]);

function summary(id) {
  const f = db.findings[id] || [];
  const a = Object.values(db.answers[id] || {}).filter(x => x.resposta === 'ok' || x.resposta === 'falha');
  const count = (arr, fn) => arr.reduce((m, x) => { const k = fn(x); m[k] = (m[k] || 0) + 1; return m; }, {});
  return {
    total_achados: f.length,
    por_severidade: count(f, x => x.severidade),
    por_status: count(f, x => x.status),
    por_categoria: count(f, x => CHECK.find(c => c.id === x.item_id)?.categoria),
    percentual_atendido: a.length ? Math.round(100 * a.filter(x => x.resposta === 'ok').length / a.length) : 0,
  };
}

async function mock(method, path, body) {
  if (path === '/api/apps') {
    if (method === 'POST') { const a = { ...body, id: ++db.seq, criada_em: new Date().toISOString().slice(0, 10) }; db.apps.push(a); return a; }
    return db.apps;
  }
  if (path === '/api/checklist') return CHECK;
  const m = path.match(/^\/api\/apps\/(\d+)\/(\w+)$/);
  if (m) {
    const id = +m[1], r = m[2];
    if (r === 'answers') return method === 'PUT' ? setAnswers(id, body) : Object.values(db.answers[id] || {});
    if (r === 'findings') {
      if (method === 'PATCH') { const f = (db.findings[id] || []).find(x => x.id === body.id); if (f) f.status = body.status; return f; }
      return db.findings[id] || [];
    }
    if (r === 'summary') return summary(id);
    if (r === 'scan') return [
      { app_id: id, item_id: 'h1', resposta: 'falha', origem: 'scanner', evidencia: 'Cabeçalho Content-Security-Policy ausente' },
      { app_id: id, item_id: 'h2', resposta: 'falha', origem: 'scanner', evidencia: 'Strict-Transport-Security ausente' },
      { app_id: id, item_id: 'x1', resposta: 'ok', origem: 'scanner', evidencia: '/.git e /.env retornam 404' },
    ];
  }
  throw new Error('Rota não simulada: ' + path);
}
