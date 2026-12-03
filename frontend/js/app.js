// Telas do AppHardener. Todo dado externo entra via textContent (nunca innerHTML),
// e nada usa script ou estilo inline, então funciona com uma CSP restritiva.
const $ = s => document.querySelector(s);
const SEV = ['critica', 'alta', 'media', 'baixa'];
const SEVL = { critica: 'Crítica', alta: 'Alta', media: 'Média', baixa: 'Baixa' };
const STAT = ['aberto', 'em_correcao', 'corrigido'];
const STATL = { aberto: 'Aberto', em_correcao: 'Em correção', corrigido: 'Corrigido' };
const ANS = { ok: 'Atendido', falha: 'Falha', nao_se_aplica: 'Não se aplica', nao_verificado: 'Não verificado' };

function h(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'class') e.className = v;
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const c of kids.flat()) e.append(c instanceof Node ? c : document.createTextNode(c ?? ''));
  return e;
}
const main = $('#main');
const show = (...n) => { main.replaceChildren(...n.flat()); main.focus({ preventScroll: true }); };
const ordered = (obj, keys) => Object.fromEntries(keys.map(k => [k, (obj || {})[k] || 0]));
const badge = s => h('span', { class: 'badge' + (SEV.includes(s) ? ' s-' + s : '') }, SEVL[s] || s);

function sel(opts, labels, val, label, onch) {
  const s = h('select', { 'aria-label': label, onchange: onch });
  for (const o of opts) s.append(h('option', { value: o }, labels[o] || o));
  s.value = val;
  return s;
}

function head(app, tab) {
  const t = [['dashboard', 'Painel'], ['checklist', 'Checklist'], ['findings', 'Achados'], ['report', 'Relatório']];
  return h('div', { class: 'apphead' },
    h('div', {}, h('h1', {}, app.nome), h('p', { class: 'muted' }, app.url)),
    h('nav', { class: 'tabs', 'aria-label': 'Seções da aplicação' },
      t.map(([k, l]) => h('a', { href: `#/apps/${app.id}/${k}`, 'aria-current': k === tab ? 'page' : false }, l))));
}

function bars(title, data, labels, colored) {
  const entries = Object.entries(data);
  const max = Math.max(1, ...entries.map(e => e[1]));
  return h('section', { class: 'card' }, h('h3', {}, title),
    entries.length ? entries.map(([k, v]) => {
      const i = h('i', { class: colored ? 's-' + k : '' });
      i.style.width = (100 * v / max) + '%';
      return h('div', { class: 'bar' }, h('span', { class: 'bl' }, labels[k] || k), h('span', { class: 'bt' }, i), h('b', {}, v));
    }) : h('p', { class: 'muted' }, 'Sem dados ainda.'));
}

// ---------- Aplicações ----------
function field(label, name, attrs = {}) {
  return h('label', {}, label, h('input', { name, ...attrs }));
}

async function viewApps() {
  const apps = await api('GET', '/api/apps');
  const msg = h('p', { class: 'muted', role: 'status' });
  const f = h('form', {
    class: 'card form',
    onsubmit: async e => {
      e.preventDefault();
      const d = Object.fromEntries(new FormData(f));
      try { if (!/^https?:$/.test(new URL(d.url).protocol)) throw 0; }
      catch { msg.textContent = 'Informe uma URL válida, começando com http:// ou https://.'; return; }
      try { const a = await api('POST', '/api/apps', d); location.hash = `#/apps/${a.id}/checklist`; }
      catch (x) { msg.textContent = 'Não foi possível cadastrar: ' + x.message; }
    },
  },
    h('h2', {}, 'Cadastrar aplicação'),
    field('Nome', 'nome', { required: true, maxlength: 80 }),
    field('URL', 'url', { required: true, placeholder: 'http://127.0.0.1:5000' }),
    field('Stack', 'stack', { maxlength: 80 }),
    field('Descrição', 'descricao', { maxlength: 300 }),
    h('p', { class: 'notice' }, 'Teste apenas sistemas seus ou com autorização expressa.'),
    h('button', { class: 'btn', type: 'submit' }, 'Cadastrar e iniciar checklist'), msg);
  show(h('h1', {}, 'Aplicações'),
    h('div', { class: 'grid' },
      h('div', {}, apps.length
        ? apps.map(a => h('a', { class: 'card app', href: `#/apps/${a.id}/dashboard` }, h('strong', {}, a.nome), h('span', { class: 'muted' }, a.url), h('span', { class: 'muted' }, a.stack || '')))
        : h('p', { class: 'muted' }, 'Nenhuma aplicação cadastrada. Use o formulário para começar.')),
      f));
}

// ---------- Checklist ----------
async function viewChecklist(app) {
  const [items, saved] = await Promise.all([api('GET', '/api/checklist'), api('GET', `/api/apps/${app.id}/answers`).catch(() => [])]);
  const cur = Object.fromEntries(saved.map(a => [a.item_id, a]));
  const S = {}, E = {}, O = {}, B = {};
  const status = h('p', { role: 'status', class: 'muted' });
  const groups = {};
  for (const i of items) (groups[i.categoria] ??= []).push(i);
  const sections = Object.entries(groups).map(([cat, list]) => h('section', { class: 'card' }, h('h3', {}, cat),
    list.map(i => {
      const a = cur[i.id] || {};
      O[i.id] = a.origem || 'manual';
      S[i.id] = sel(Object.keys(ANS), ANS, a.resposta || 'nao_verificado', 'Resposta: ' + i.pergunta, () => { O[i.id] = 'manual'; B[i.id].hidden = true; });
      E[i.id] = h('input', { placeholder: 'Evidência (opcional)', value: a.evidencia || '', 'aria-label': 'Evidência: ' + i.pergunta, maxlength: 300 });
      B[i.id] = h('span', { class: 'tag' }, 'scanner');
      B[i.id].hidden = O[i.id] !== 'scanner';
      return h('div', { class: 'q' }, h('div', {}, h('p', {}, i.pergunta), h('small', { class: 'muted' }, i.referencia || '')), S[i.id], E[i.id], B[i.id]);
    })));
  const scan = async () => {
    status.textContent = 'Verificando a URL cadastrada…';
    try {
      const r = await api('POST', `/api/apps/${app.id}/scan`);
      let n = 0;
      for (const x of r) {
        if (!S[x.item_id]) continue;
        S[x.item_id].value = x.resposta; E[x.item_id].value = x.evidencia || '';
        O[x.item_id] = 'scanner'; B[x.item_id].hidden = false; n++;
      }
      status.textContent = n + ' itens preenchidos pelo scanner. Revise e salve.';
    } catch (e) { status.textContent = 'A verificação falhou: ' + e.message; }
  };
  const save = async () => {
    try {
      const body = items.map(i => ({ app_id: app.id, item_id: i.id, resposta: S[i.id].value, origem: O[i.id], evidencia: E[i.id].value }));
      await api('PUT', `/api/apps/${app.id}/answers`, body);
      location.hash = `#/apps/${app.id}/findings`;
    } catch (e) { status.textContent = 'Não foi possível salvar: ' + e.message; }
  };
  show(head(app, 'checklist'),
    h('div', { class: 'actions' }, h('button', { class: 'btn ghost', onclick: scan }, 'Rodar verificação passiva'), h('button', { class: 'btn', onclick: save }, 'Salvar e gerar achados')),
    status, sections);
}

// ---------- Achados ----------
async function viewFindings(app) {
  const [fs, items] = await Promise.all([api('GET', `/api/apps/${app.id}/findings`), api('GET', '/api/checklist')]);
  const cat = Object.fromEntries(items.map(i => [i.id, i.categoria]));
  const note = h('p', { role: 'status', class: 'muted' });
  const filt = (label, opts, labels) => {
    const s = sel(['', ...opts], { '': 'Todas', ...labels }, '', label, () => draw());
    return h('label', {}, label, s);
  };
  const lSev = filt('Severidade', SEV, SEVL), lSt = filt('Status', STAT, STATL), lCat = filt('Categoria', [...new Set(Object.values(cat))], {});
  const [fSev, fSt, fCat] = [lSev, lSt, lCat].map(l => l.querySelector('select'));
  const body = h('div', { class: 'tablewrap' });
  const statusSel = f => {
    const s = sel(STAT, STATL, f.status, 'Status: ' + f.titulo, async () => {
      try { await api('PATCH', `/api/apps/${app.id}/findings`, { id: f.id, status: s.value }); f.status = s.value; note.textContent = 'Status atualizado.'; }
      catch (e) { s.value = f.status; note.textContent = 'Não foi possível atualizar: ' + e.message; }
    });
    return s;
  };
  const draw = () => {
    const rows = fs.filter(f => (!fSev.value || f.severidade === fSev.value) && (!fSt.value || f.status === fSt.value) && (!fCat.value || cat[f.item_id] === fCat.value))
      .sort((a, b) => SEV.indexOf(a.severidade) - SEV.indexOf(b.severidade));
    body.replaceChildren(rows.length
      ? h('table', {}, h('thead', {}, h('tr', {}, ['Severidade', 'Achado', 'Prioridade', 'Status'].map(t => h('th', { scope: 'col' }, t)))),
        h('tbody', {}, rows.map(f => h('tr', {},
          h('td', {}, badge(f.severidade)),
          h('td', {}, h('strong', {}, f.titulo), h('small', { class: 'muted block' }, cat[f.item_id] || ''),
            h('details', {}, h('summary', {}, 'Como corrigir'), h('p', {}, f.recomendacao))),
          h('td', {}, f.prioridade),
          h('td', {}, statusSel(f))))))
      : h('p', { class: 'muted' }, fs.length ? 'Nenhum achado com esses filtros.' : 'Nenhum achado ainda. Responda o checklist para gerar achados.'));
  };
  draw();
  show(head(app, 'findings'), h('div', { class: 'filters' }, lSev, lSt, lCat), note, body);
}

// ---------- Painel ----------
async function viewDashboard(app) {
  const s = await api('GET', `/api/apps/${app.id}/summary`);
  const pct = s.percentual_atendido ?? 0;
  const tot = s.total_achados ?? Object.values(s.por_severidade || {}).reduce((a, b) => a + b, 0);
  const open = (s.por_status || {}).aberto || 0;
  const fill = h('i');
  fill.style.width = pct + '%';
  const meter = h('div', { class: 'meter', role: 'progressbar', 'aria-valuenow': pct, 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-label': 'Itens atendidos' }, fill);
  show(head(app, 'dashboard'),
    h('section', { class: 'card hero' }, h('div', { class: 'big' }, pct + '%'),
      h('div', {}, h('h2', {}, 'dos itens verificados estão atendidos'), meter, h('p', { class: 'muted' }, `${tot} achados no total, ${open} ainda abertos`))),
    h('div', { class: 'grid3' },
      bars('Por severidade', ordered(s.por_severidade, SEV), SEVL, true),
      bars('Por status', ordered(s.por_status, STAT), STATL),
      bars('Por categoria', s.por_categoria || {}, {})));
}

// ---------- Relatório imprimível ----------
async function viewReport(app) {
  const [s, fs, items] = await Promise.all([api('GET', `/api/apps/${app.id}/summary`), api('GET', `/api/apps/${app.id}/findings`), api('GET', '/api/checklist')]);
  const cat = Object.fromEntries(items.map(i => [i.id, i.categoria]));
  const sorted = [...fs].sort((a, b) => SEV.indexOf(a.severidade) - SEV.indexOf(b.severidade));
  show(head(app, 'report'),
    h('div', { class: 'actions noprint' }, h('button', { class: 'btn', onclick: () => window.print() }, 'Imprimir ou salvar em PDF')),
    h('article', { class: 'card report' },
      h('h2', {}, 'Relatório de postura de segurança'),
      h('p', {}, `${app.nome} (${app.url}). Gerado em ${new Date().toLocaleDateString('pt-BR')}.`),
      h('p', {}, `Itens atendidos: ${s.percentual_atendido ?? 0}%. Achados: ${SEV.map(k => `${SEVL[k]} ${(s.por_severidade || {})[k] || 0}`).join(', ')}.`),
      sorted.length ? sorted.map(f => h('section', { class: 'finding' },
        h('h3', {}, badge(f.severidade), ' ', f.titulo),
        h('p', { class: 'muted' }, `${cat[f.item_id] || ''}. Prioridade ${f.prioridade}. Status: ${STATL[f.status] || f.status}.`),
        h('p', {}, f.descricao ? 'Evidência: ' + f.descricao : ''),
        h('p', {}, h('strong', {}, 'Correção: '), f.recomendacao))) : h('p', { class: 'muted' }, 'Nenhum achado registrado.')));
}

// ---------- Roteador ----------
async function route() {
  const [, , id, tab] = location.hash.split('/');
  try {
    if (!id) return await viewApps();
    const app = (await api('GET', '/api/apps')).find(x => String(x.id) === id);
    if (!app) { location.hash = '#/apps'; return; }
    await ({ checklist: viewChecklist, findings: viewFindings, dashboard: viewDashboard, report: viewReport }[tab] || viewDashboard)(app);
  } catch (e) {
    show(h('p', { class: 'err', role: 'alert' }, 'Não foi possível carregar os dados. ' + e.message));
  }
}
addEventListener('hashchange', route);
if (MOCK) $('.top').append(h('span', { class: 'mock' }, 'Modo simulado'));
if (!location.hash) location.hash = '#/apps'; else route();
