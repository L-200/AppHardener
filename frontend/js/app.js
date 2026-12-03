// Telas do AppHardener (Módulo P3 - Frontend).
// Todo dado externo entra via textContent/createTextNode (nunca innerHTML)
// e nenhum HTML usa script ou handler inline.

const SEVERITY_ORDER = ['critica', 'alta', 'media', 'baixa'];
const SEVERITY_LABELS = {
  critica: 'Crítica',
  alta: 'Alta',
  media: 'Média',
  baixa: 'Baixa',
};

const STATUS_ORDER = ['aberto', 'em_correcao', 'corrigido'];
const STATUS_LABELS = {
  aberto: 'Aberto',
  em_correcao: 'Em correção',
  corrigido: 'Corrigido',
};

const ANSWER_LABELS = {
  ok: 'Atendido',
  falha: 'Falha',
  nao_se_aplica: 'Não se aplica',
  nao_verificado: 'Não verificado',
};

const mainContainer = document.querySelector('#main');

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key.startsWith('on') && typeof value === 'function') {
      node.addEventListener(key.slice(2), value);
    } else if (key === 'class') {
      node.className = value;
    } else if (key === 'disabled') {
      node.disabled = Boolean(value);
    } else if (value !== false && value != null) {
      node.setAttribute(key, value);
    }
  }
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function renderView(...nodes) {
  mainContainer.replaceChildren(...nodes.flat().filter(Boolean));
  mainContainer.focus({ preventScroll: true });
}

function orderedCounts(countsObj, keys) {
  return Object.fromEntries(keys.map(key => [key, (countsObj || {})[key] || 0]));
}

function formatPriority(priority) {
  if (typeof priority === 'number' && Number.isFinite(priority)) {
    return `P${priority}`;
  }
  return priority ? String(priority) : '-';
}

function prioritySortValue(priority) {
  if (typeof priority === 'number' && Number.isFinite(priority)) return priority;
  const parsed = Number(String(priority || '').replace(/^\D+/, ''));
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 99;
}

function compareFindings(a, b) {
  const prioDiff = prioritySortValue(a.prioridade) - prioritySortValue(b.prioridade);
  if (prioDiff !== 0) return prioDiff;
  return SEVERITY_ORDER.indexOf(a.severidade) - SEVERITY_ORDER.indexOf(b.severidade);
}

function formatPercent(value) {
  const numeric = Number(value ?? 0);
  if (!Number.isFinite(numeric)) return '0';
  return Number.isInteger(numeric) ? String(numeric) : numeric.toFixed(1).replace('.', ',');
}

function severityBadge(severity) {
  const cls = 'badge' + (SEVERITY_ORDER.includes(severity) ? ` s-${severity}` : '');
  return el('span', { class: cls }, SEVERITY_LABELS[severity] || severity);
}

function createSelect(options, labels, selectedValue, ariaLabel, onChange) {
  const selectEl = el('select', { 'aria-label': ariaLabel, onchange: onChange });
  for (const opt of options) {
    selectEl.append(el('option', { value: opt }, labels[opt] || opt));
  }
  selectEl.value = selectedValue;
  return selectEl;
}

function createAppHeader(app, activeTab) {
  const tabs = [
    ['dashboard', 'Painel'],
    ['checklist', 'Checklist'],
    ['findings', 'Achados'],
    ['report', 'Relatório'],
  ];
  return el(
    'div',
    { class: 'apphead' },
    el('div', {}, el('h1', {}, app.nome), el('p', { class: 'muted' }, app.url)),
    el(
      'nav',
      { class: 'tabs', 'aria-label': 'Seções da aplicação' },
      tabs.map(([key, label]) =>
        el(
          'a',
          {
            href: `#/apps/${app.id}/${key}`,
            'aria-current': key === activeTab ? 'page' : false,
          },
          label
        )
      )
    )
  );
}

function renderSimpleBarCard(title, data, labels, colorBySeverity = false) {
  const entries = Object.entries(data);
  const maxVal = Math.max(1, ...entries.map(([, val]) => Number(val) || 0));
  return el(
    'section',
    { class: 'card' },
    el('h3', {}, title),
    entries.length
      ? entries.map(([key, rawVal]) => {
          const val = Number(rawVal) || 0;
          const fill = el('i', { class: colorBySeverity ? `s-${key}` : '' });
          fill.style.width = `${(100 * val) / maxVal}%`;
          return el(
            'div',
            { class: 'bar' },
            el('span', { class: 'bl' }, labels[key] || key),
            el('span', { class: 'bt' }, fill),
            el('b', {}, val)
          );
        })
      : el('p', { class: 'muted' }, 'Sem dados ainda.')
  );
}

function renderCategoryBarCard(title, categoryMap) {
  const entries = Object.entries(categoryMap || {});
  if (!entries.length) {
    return el(
      'section',
      { class: 'card' },
      el('h3', {}, title),
      el('p', { class: 'muted' }, 'Sem dados ainda.')
    );
  }

  return el(
    'section',
    { class: 'card' },
    el('h3', {}, title),
    entries.map(([category, counts]) => {
      if (typeof counts === 'number') {
        const maxVal = Math.max(1, ...entries.map(([, v]) => (typeof v === 'number' ? v : 0)));
        const fill = el('i');
        fill.style.width = `${(100 * counts) / maxVal}%`;
        return el(
          'div',
          { class: 'bar bar-cat' },
          el('span', { class: 'bl' }, category),
          el('span', { class: 'bt' }, fill),
          el('b', {}, counts)
        );
      }

      const ok = Number(counts?.ok) || 0;
      const falha = Number(counts?.falha) || 0;
      const naoVerificado = Number(counts?.nao_verificado) || 0;
      const naoSeAplica = Number(counts?.nao_se_aplica) || 0;
      const avaliados = ok + falha + naoVerificado;
      const denom = Math.max(1, avaliados);

      const segOk = el('i', { class: 'seg-ok' });
      segOk.style.width = `${(100 * ok) / denom}%`;

      const segFalha = el('i', { class: 'seg-falha' });
      segFalha.style.width = `${(100 * falha) / denom}%`;

      const tooltip = `${category}: ${ok} atendido(s), ${falha} falha(s), ${naoVerificado} não verificado(s), ${naoSeAplica} não se aplica`;

      return el(
        'div',
        { class: 'bar bar-cat', title: tooltip },
        el('span', { class: 'bl' }, category),
        el('span', { class: 'bt bt-stack' }, segOk, segFalha),
        el('b', { class: 'cat-stat' }, `${ok}/${avaliados}`)
      );
    }),
    el(
      'p',
      { class: 'legend muted' },
      el('span', { class: 'dot dot-ok' }),
      ' Atendido  ',
      el('span', { class: 'dot dot-falha' }),
      ' Falha  (ok / avaliados)'
    )
  );
}

// ---------- Aplicações ----------
function createInputField(label, name, attrs = {}) {
  return el('label', {}, label, el('input', { name, ...attrs }));
}

async function viewApps() {
  const apps = await apiRequest('GET', '/api/apps');
  const statusMsg = el('p', { class: 'muted', role: 'status' });
  const submitBtn = el('button', { class: 'btn', type: 'submit' }, 'Cadastrar e iniciar checklist');

  const formEl = el(
    'form',
    {
      class: 'card form',
      onsubmit: async event => {
        event.preventDefault();
        const formData = new FormData(formEl);
        const payload = {
          nome: String(formData.get('nome') || '').trim(),
          url: String(formData.get('url') || '').trim(),
          stack: String(formData.get('stack') || '').trim(),
          descricao: String(formData.get('descricao') || '').trim(),
        };

        if (payload.nome.length < 2) {
          statusMsg.textContent = 'Informe um nome com pelo menos 2 caracteres.';
          return;
        }
        try {
          if (!/^https?:$/.test(new URL(payload.url).protocol)) throw new Error();
        } catch {
          statusMsg.textContent = 'Informe uma URL válida, começando com http:// ou https://.';
          return;
        }

        submitBtn.disabled = true;
        statusMsg.textContent = 'Cadastrando aplicação…';
        try {
          const created = await apiRequest('POST', '/api/apps', payload);
          location.hash = `#/apps/${created.id}/checklist`;
        } catch (err) {
          statusMsg.textContent = 'Não foi possível cadastrar: ' + err.message;
          submitBtn.disabled = false;
        }
      },
    },
    el('h2', {}, 'Cadastrar aplicação'),
    createInputField('Nome', 'nome', { required: true, minlength: 2, maxlength: 120 }),
    createInputField('URL', 'url', {
      required: true,
      maxlength: 500,
      placeholder: 'http://127.0.0.1:5000',
    }),
    createInputField('Stack', 'stack', {
      maxlength: 200,
      placeholder: 'Ex.: Python / FastAPI / SQLite',
    }),
    createInputField('Descrição', 'descricao', { maxlength: 1000 }),
    el('p', { class: 'notice' }, 'Uso ético: teste apenas sistemas próprios ou com autorização expressa.'),
    submitBtn,
    statusMsg
  );

  renderView(
    el('h1', {}, 'Aplicações'),
    el(
      'div',
      { class: 'grid' },
      el(
        'div',
        {},
        apps.length
          ? apps.map(app =>
              el(
                'a',
                { class: 'card app', href: `#/apps/${app.id}/dashboard` },
                el('strong', {}, app.nome),
                el('span', { class: 'muted' }, app.url),
                app.stack ? el('span', { class: 'muted' }, app.stack) : null
              )
            )
          : el('p', { class: 'muted' }, 'Nenhuma aplicação cadastrada. Use o formulário para começar.')
      ),
      formEl
    )
  );
}

// ---------- Checklist ----------
async function viewChecklist(app) {
  const [items, savedAnswers] = await Promise.all([
    apiRequest('GET', '/api/checklist'),
    apiRequest('GET', `/api/apps/${app.id}/answers`).catch(() => []),
  ]);

  const savedByItem = Object.fromEntries(savedAnswers.map(ans => [ans.item_id, ans]));
  const answerSelects = {};
  const evidenceInputs = {};
  const origins = {};
  const scannerBadges = {};
  const statusMsg = el('p', { role: 'status', class: 'muted' });

  const groupedItems = {};
  for (const item of items) {
    (groupedItems[item.categoria] ??= []).push(item);
  }

  const sections = Object.entries(groupedItems).map(([category, categoryItems]) =>
    el(
      'section',
      { class: 'card' },
      el('h3', {}, category),
      categoryItems.map(item => {
        const saved = savedByItem[item.id] || {};
        origins[item.id] = saved.origem || 'manual';

        const badgeEl = el('span', { class: 'tag' }, 'scanner');
        badgeEl.hidden = origins[item.id] !== 'scanner';
        scannerBadges[item.id] = badgeEl;

        answerSelects[item.id] = createSelect(
          Object.keys(ANSWER_LABELS),
          ANSWER_LABELS,
          saved.resposta || 'nao_verificado',
          'Resposta: ' + item.pergunta,
          () => {
            origins[item.id] = 'manual';
            badgeEl.hidden = true;
          }
        );

        evidenceInputs[item.id] = el('input', {
          placeholder: 'Evidência (opcional)',
          value: saved.evidencia || '',
          'aria-label': 'Evidência: ' + item.pergunta,
          maxlength: 2000,
        });

        return el(
          'div',
          { class: 'q' },
          el(
            'div',
            {},
            el('p', {}, item.pergunta),
            el(
              'div',
              { class: 'meta-row' },
              severityBadge(item.severidade_base),
              el('small', { class: 'muted' }, `${item.id}${item.referencia ? ' · ' + item.referencia : ''}`)
            )
          ),
          answerSelects[item.id],
          evidenceInputs[item.id],
          badgeEl
        );
      })
    )
  );

  const scanBtn = el('button', { class: 'btn ghost', type: 'button' }, 'Rodar verificação passiva');
  const saveBtn = el('button', { class: 'btn', type: 'button' }, 'Salvar e gerar achados');

  scanBtn.addEventListener('click', async () => {
    scanBtn.disabled = true;
    saveBtn.disabled = true;
    statusMsg.textContent = 'Verificando a URL cadastrada…';
    try {
      const scanResults = await apiRequest('POST', `/api/apps/${app.id}/scan`);
      let updatedCount = 0;
      for (const result of scanResults) {
        if (!answerSelects[result.item_id]) continue;
        answerSelects[result.item_id].value = result.resposta;
        evidenceInputs[result.item_id].value = result.evidencia || '';
        origins[result.item_id] = 'scanner';
        scannerBadges[result.item_id].hidden = false;
        updatedCount += 1;
      }
      statusMsg.textContent = `${updatedCount} item(ns) preenchido(s) pelo scanner passivo. Revise e salve.`;
    } catch (err) {
      statusMsg.textContent = 'A verificação falhou: ' + err.message;
    } finally {
      scanBtn.disabled = false;
      saveBtn.disabled = false;
    }
  });

  saveBtn.addEventListener('click', async () => {
    scanBtn.disabled = true;
    saveBtn.disabled = true;
    statusMsg.textContent = 'Salvando respostas…';
    try {
      const payload = items.map(item => ({
        app_id: app.id,
        item_id: item.id,
        resposta: answerSelects[item.id].value,
        origem: origins[item.id],
        evidencia: evidenceInputs[item.id].value.trim(),
      }));
      await apiRequest('PUT', `/api/apps/${app.id}/answers`, payload);
      location.hash = `#/apps/${app.id}/findings`;
    } catch (err) {
      statusMsg.textContent = 'Não foi possível salvar: ' + err.message;
      scanBtn.disabled = false;
      saveBtn.disabled = false;
    }
  });

  renderView(
    createAppHeader(app, 'checklist'),
    el('div', { class: 'actions' }, scanBtn, saveBtn),
    el(
      'p',
      { class: 'notice' },
      'A verificação passiva envia poucas requisições apenas para a URL cadastrada. Execute somente em sistemas próprios ou autorizados.'
    ),
    statusMsg,
    sections
  );
}

// ---------- Achados ----------
async function viewFindings(app) {
  const [findings, items] = await Promise.all([
    apiRequest('GET', `/api/apps/${app.id}/findings`),
    apiRequest('GET', '/api/checklist'),
  ]);

  const itemById = Object.fromEntries(items.map(item => [item.id, item]));
  const categories = [...new Set(items.map(item => item.categoria))];
  const statusNote = el('p', { role: 'status', class: 'muted' });

  function createFilterControl(label, allLabel, options, optionLabels) {
    const selectEl = createSelect(
      ['', ...options],
      { '': allLabel, ...optionLabels },
      '',
      label,
      () => drawTable()
    );
    return { wrapper: el('label', {}, label, selectEl), select: selectEl };
  }

  const severityFilter = createFilterControl('Severidade', 'Todas', SEVERITY_ORDER, SEVERITY_LABELS);
  const statusFilter = createFilterControl('Status', 'Todos', STATUS_ORDER, STATUS_LABELS);
  const categoryFilter = createFilterControl('Categoria', 'Todas', categories, {});

  const tableContainer = el('div', { class: 'tablewrap' });

  function createStatusSelect(finding) {
    const selectEl = createSelect(
      STATUS_ORDER,
      STATUS_LABELS,
      finding.status,
      'Status: ' + finding.titulo,
      async () => {
        const previousStatus = finding.status;
        selectEl.disabled = true;
        try {
          await apiRequest('PATCH', `/api/apps/${app.id}/findings/${finding.id}`, {
            status: selectEl.value,
          });
          finding.status = selectEl.value;
          statusNote.textContent = 'Status atualizado.';
        } catch (err) {
          selectEl.value = previousStatus;
          statusNote.textContent = 'Não foi possível atualizar: ' + err.message;
        } finally {
          selectEl.disabled = false;
        }
      }
    );
    return selectEl;
  }

  function drawTable() {
    const filtered = findings
      .filter(finding => {
        const item = itemById[finding.item_id];
        const category = item ? item.categoria : '';
        return (
          (!severityFilter.select.value || finding.severidade === severityFilter.select.value) &&
          (!statusFilter.select.value || finding.status === statusFilter.select.value) &&
          (!categoryFilter.select.value || category === categoryFilter.select.value)
        );
      })
      .sort(compareFindings);

    tableContainer.replaceChildren(
      filtered.length
        ? el(
            'table',
            {},
            el(
              'thead',
              {},
              el(
                'tr',
                {},
                ['Severidade', 'Achado', 'Prioridade', 'Status'].map(heading =>
                  el('th', { scope: 'col' }, heading)
                )
              )
            ),
            el(
              'tbody',
              {},
              filtered.map(finding => {
                const item = itemById[finding.item_id];
                const metaParts = [item?.categoria, item?.referencia].filter(Boolean).join(' · ');
                return el(
                  'tr',
                  {},
                  el('td', {}, severityBadge(finding.severidade)),
                  el(
                    'td',
                    {},
                    el('strong', {}, finding.titulo),
                    metaParts ? el('small', { class: 'muted block' }, metaParts) : null,
                    finding.descricao ? el('p', { class: 'finding-desc' }, finding.descricao) : null,
                    el(
                      'details',
                      {},
                      el('summary', {}, 'Como corrigir'),
                      el('p', {}, finding.recomendacao)
                    )
                  ),
                  el('td', {}, formatPriority(finding.prioridade)),
                  el('td', {}, createStatusSelect(finding))
                );
              })
            )
          )
        : el(
            'p',
            { class: 'muted empty-state' },
            findings.length
              ? 'Nenhum achado com esses filtros.'
              : 'Nenhum achado ainda. Responda o checklist para gerar achados.'
          )
    );
  }

  drawTable();
  renderView(
    createAppHeader(app, 'findings'),
    el('div', { class: 'filters' }, severityFilter.wrapper, statusFilter.wrapper, categoryFilter.wrapper),
    statusNote,
    tableContainer
  );
}

// ---------- Painel ----------
async function viewDashboard(app) {
  const summary = await apiRequest('GET', `/api/apps/${app.id}/summary`);
  const pct = Number(summary.percentual_atendido ?? 0);
  const clampedPct = Math.max(0, Math.min(100, Number.isFinite(pct) ? pct : 0));
  const totalFindings =
    summary.total_achados ??
    Object.values(summary.por_severidade || {}).reduce((acc, val) => acc + val, 0);
  const openFindings = (summary.por_status || {}).aberto || 0;
  const evaluatedItems = summary.total_itens_avaliados ?? 0;

  const meterFill = el('i');
  meterFill.style.width = `${clampedPct}%`;
  const meter = el(
    'div',
    {
      class: 'meter',
      role: 'progressbar',
      'aria-valuenow': clampedPct,
      'aria-valuemin': 0,
      'aria-valuemax': 100,
      'aria-label': 'Itens atendidos',
    },
    meterFill
  );

  renderView(
    createAppHeader(app, 'dashboard'),
    el(
      'section',
      { class: 'card hero' },
      el('div', { class: 'big' }, `${formatPercent(clampedPct)}%`),
      el(
        'div',
        {},
        el('h2', {}, 'dos itens avaliados estão atendidos'),
        meter,
        el(
          'p',
          { class: 'muted' },
          `${evaluatedItems} item(ns) avaliado(s) · ${totalFindings} achado(s) no total (${openFindings} aberto(s))`
        )
      )
    ),
    el(
      'div',
      { class: 'grid3' },
      renderSimpleBarCard(
        'Por severidade',
        orderedCounts(summary.por_severidade, SEVERITY_ORDER),
        SEVERITY_LABELS,
        true
      ),
      renderSimpleBarCard(
        'Por status',
        orderedCounts(summary.por_status, STATUS_ORDER),
        STATUS_LABELS
      ),
      renderCategoryBarCard('Por categoria', summary.por_categoria || {})
    )
  );
}

// ---------- Relatório imprimível ----------
async function viewReport(app) {
  const [summary, findings, items] = await Promise.all([
    apiRequest('GET', `/api/apps/${app.id}/summary`),
    apiRequest('GET', `/api/apps/${app.id}/findings`),
    apiRequest('GET', '/api/checklist'),
  ]);

  const itemById = Object.fromEntries(items.map(item => [item.id, item]));
  const sortedFindings = [...findings].sort(compareFindings);

  const severityBreakdown = SEVERITY_ORDER.map(
    key => `${SEVERITY_LABELS[key]}: ${(summary.por_severidade || {})[key] || 0}`
  ).join(', ');

  renderView(
    createAppHeader(app, 'report'),
    el(
      'div',
      { class: 'actions noprint' },
      el('button', { class: 'btn', type: 'button', onclick: () => window.print() }, 'Imprimir ou salvar em PDF')
    ),
    el(
      'article',
      { class: 'card report' },
      el('h2', {}, 'Relatório de postura de segurança'),
      el(
        'p',
        {},
        `${app.nome} (${app.url})${app.stack ? ' — ' + app.stack : ''}. Gerado em ${new Date().toLocaleDateString('pt-BR')}.`
      ),
      app.descricao ? el('p', { class: 'muted' }, app.descricao) : null,
      el(
        'p',
        {},
        `Itens atendidos: ${formatPercent(summary.percentual_atendido)}% (${summary.total_itens_avaliados ?? 0} avaliado(s)). Achados — ${severityBreakdown}.`
      ),
      sortedFindings.length
        ? sortedFindings.map(finding => {
            const item = itemById[finding.item_id];
            const metaParts = [
              item?.categoria,
              item?.referencia,
              `Prioridade ${formatPriority(finding.prioridade)}`,
              `Status: ${STATUS_LABELS[finding.status] || finding.status}`,
            ]
              .filter(Boolean)
              .join(' · ');

            return el(
              'section',
              { class: 'finding' },
              el('h3', {}, severityBadge(finding.severidade), ' ', finding.titulo),
              el('p', { class: 'muted' }, metaParts),
              finding.descricao ? el('p', {}, finding.descricao) : null,
              el('p', {}, el('strong', {}, 'Recomendação: '), finding.recomendacao)
            );
          })
        : el('p', { class: 'muted' }, 'Nenhum achado registrado.')
    )
  );
}

// ---------- Roteador ----------
async function handleRoute() {
  const [, , appId, tab] = location.hash.split('/');
  try {
    if (!appId) {
      await viewApps();
      return;
    }
    const apps = await apiRequest('GET', '/api/apps');
    const app = apps.find(entry => String(entry.id) === appId);
    if (!app) {
      location.hash = '#/apps';
      return;
    }
    const views = {
      checklist: viewChecklist,
      findings: viewFindings,
      dashboard: viewDashboard,
      report: viewReport,
    };
    await (views[tab] || viewDashboard)(app);
  } catch (err) {
    renderView(el('p', { class: 'err', role: 'alert' }, 'Não foi possível carregar os dados. ' + err.message));
  }
}

addEventListener('hashchange', handleRoute);
if (IS_MOCK_MODE) {
  document.querySelector('.top').append(el('span', { class: 'mock' }, 'Modo simulado'));
}
if (!location.hash) {
  location.hash = '#/apps';
} else {
  handleRoute();
}
