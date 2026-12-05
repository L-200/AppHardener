// Telas do AppHardener (Módulo P3 - Fase 3).
//
// Princípios de segurança aplicados no frontend:
// - Todo dado externo entra via textContent/createTextNode (nunca innerHTML).
// - Nenhum script inline, handler inline ou estilo inline (element.style.*),
//   garantindo 100% de compatibilidade com Content-Security-Policy: default-src 'self'.

const SVG_NS = 'http://www.w3.org/2000/svg';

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

const PRIORITY_LABELS = {
  1: 'Imediata',
  2: 'Alta',
  3: 'Média',
  4: 'Baixa',
};

const ANSWER_LABELS = {
  ok: 'Atendido',
  falha: 'Falha',
  nao_se_aplica: 'Não se aplica',
  nao_verificado: 'Não verificado',
};

const mainContainer = document.querySelector('#main');
const apiStatusBadge = document.querySelector('#api-status');
let currentRouteToken = 0;

// ---------- Helpers seguros de DOM e SVG ----------

function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key.startsWith('on') && typeof value === 'function') {
      node.addEventListener(key.slice(2), value);
    } else if (key === 'class') {
      node.className = value;
    } else if (key === 'disabled') {
      node.disabled = Boolean(value);
    } else if (key === 'hidden') {
      node.hidden = Boolean(value);
    } else if (value !== false && value != null) {
      node.setAttribute(key, String(value));
    }
  }
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function svgEl(tag, attrs = {}, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value !== false && value != null) {
      node.setAttribute(key, String(value));
    }
  }
  for (const child of children.flat()) {
    if (child == null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function renderView(routeToken, ...nodes) {
  if (routeToken !== undefined && routeToken !== currentRouteToken) return;
  mainContainer.replaceChildren(...nodes.flat().filter(Boolean));
  mainContainer.focus({ preventScroll: true });
}

function renderLoading(message = 'Carregando dados da API…') {
  mainContainer.replaceChildren(
    el('section', { class: 'card loading-box', role: 'status' }, message)
  );
}

// ---------- Formatação e ordenação ----------

function orderedCounts(countsObj, keys) {
  return Object.fromEntries(keys.map(key => [key, Number((countsObj || {})[key]) || 0]));
}

function formatPriority(priority) {
  if (typeof priority === 'number' && Number.isFinite(priority)) {
    return `P${priority}`;
  }
  return priority ? String(priority) : '-';
}

function priorityTitle(priority) {
  const num = Number(priority);
  const label = PRIORITY_LABELS[num];
  return label ? `Prioridade ${num} — ${label}` : `Prioridade ${formatPriority(priority)}`;
}

function prioritySortValue(priority) {
  if (typeof priority === 'number' && Number.isFinite(priority)) return priority;
  const parsed = Number(String(priority || '').replace(/^\D+/, ''));
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 99;
}

function compareFindings(a, b) {
  const prioDiff = prioritySortValue(a.prioridade) - prioritySortValue(b.prioridade);
  if (prioDiff !== 0) return prioDiff;
  const sevDiff = SEVERITY_ORDER.indexOf(a.severidade) - SEVERITY_ORDER.indexOf(b.severidade);
  if (sevDiff !== 0) return sevDiff;
  return (Number(a.id) || 0) - (Number(b.id) || 0);
}

function formatPercent(value) {
  const numeric = Number(value ?? 0);
  if (!Number.isFinite(numeric)) return '0';
  return Number.isInteger(numeric) ? String(numeric) : numeric.toFixed(1).replace('.', ',');
}

function formatDateTime(isoString) {
  if (!isoString) return '';
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return String(isoString);
  return date.toLocaleString('pt-BR', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function normalizeSearchText(value) {
  return String(value || '')
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '');
}

function splitDescriptionAndEvidence(description) {
  const text = String(description || '').trim();
  if (!text) return { summary: '', evidence: '' };
  const marker = 'Evidência:';
  const idx = text.indexOf(marker);
  if (idx === -1) return { summary: text, evidence: '' };
  return {
    summary: text.slice(0, idx).trim(),
    evidence: text.slice(idx + marker.length).trim(),
  };
}

function parseNumberedSteps(text) {
  const clean = String(text || '')
    .trim()
    .replace(/\s+/g, ' ');
  if (!clean.startsWith('1. ')) return null;

  const steps = [];
  let cursor = 3;
  let stepNumber = 2;

  while (true) {
    const token = ` ${stepNumber}. `;
    const nextIdx = clean.indexOf(token, cursor);
    if (nextIdx === -1) {
      steps.push(clean.slice(cursor).trim());
      break;
    }
    steps.push(clean.slice(cursor, nextIdx).trim());
    cursor = nextIdx + token.length;
    stepNumber += 1;
  }

  return steps.length >= 2 ? steps : null;
}

function renderRecommendation(text) {
  const steps = parseNumberedSteps(text);
  if (steps) {
    return el(
      'ol',
      { class: 'rec-list' },
      steps.map(step => el('li', {}, step))
    );
  }
  return el('p', {}, text || 'Sem recomendação cadastrada.');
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

function validateHttpUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return /^https?:$/.test(parsed.protocol) && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

// ---------- Gráficos SVG (sem estilos inline, 100% compatíveis com CSP) ----------

function createMeterSvg(percent) {
  const pct = Math.max(0, Math.min(100, Number(percent) || 0));
  return svgEl(
    'svg',
    {
      class: 'meter-svg',
      viewBox: '0 0 100 12',
      preserveAspectRatio: 'none',
      role: 'progressbar',
      'aria-valuenow': Math.round(pct * 10) / 10,
      'aria-valuemin': 0,
      'aria-valuemax': 100,
      'aria-label': `Itens atendidos: ${formatPercent(pct)}%`,
    },
    svgEl('rect', { class: 'bar-track', x: 0, y: 0, width: 100, height: 12 }),
    pct > 0
      ? svgEl('rect', {
          class: 'bar-fill',
          x: 0,
          y: 0,
          width: pct.toFixed(2),
          height: 12,
        })
      : null
  );
}

function createBarSvg(value, maxVal, fillClass = '') {
  const pct = maxVal > 0 ? Math.max(0, Math.min(100, (100 * value) / maxVal)) : 0;
  return svgEl(
    'svg',
    {
      class: 'bar-svg',
      viewBox: '0 0 100 14',
      preserveAspectRatio: 'none',
      'aria-hidden': 'true',
    },
    svgEl('rect', { class: 'bar-track', x: 0, y: 0, width: 100, height: 14 }),
    pct > 0
      ? svgEl('rect', {
          class: fillClass ? `bar-fill ${fillClass}` : 'bar-fill',
          x: 0,
          y: 0,
          width: pct.toFixed(2),
          height: 14,
        })
      : null
  );
}

function createStackedCategorySvg(ok, falha, naoVerificado) {
  const total = ok + falha + naoVerificado;
  const denom = Math.max(1, total);
  const okPct = (100 * ok) / denom;
  const falhaPct = (100 * falha) / denom;
  const unverifiedPct = (100 * naoVerificado) / denom;

  return svgEl(
    'svg',
    {
      class: 'bar-svg',
      viewBox: '0 0 100 14',
      preserveAspectRatio: 'none',
      'aria-hidden': 'true',
    },
    svgEl('rect', { class: 'bar-track', x: 0, y: 0, width: 100, height: 14 }),
    okPct > 0
      ? svgEl('rect', {
          class: 'seg-ok',
          x: 0,
          y: 0,
          width: okPct.toFixed(2),
          height: 14,
        })
      : null,
    falhaPct > 0
      ? svgEl('rect', {
          class: 'seg-falha',
          x: okPct.toFixed(2),
          y: 0,
          width: falhaPct.toFixed(2),
          height: 14,
        })
      : null,
    unverifiedPct > 0
      ? svgEl('rect', {
          class: 'seg-unverified',
          x: (okPct + falhaPct).toFixed(2),
          y: 0,
          width: unverifiedPct.toFixed(2),
          height: 14,
        })
      : null
  );
}

function renderSimpleBarCard(title, data, labels, classPrefix = '') {
  const entries = Object.entries(data);
  const maxVal = Math.max(1, ...entries.map(([, val]) => Number(val) || 0));
  return el(
    'section',
    { class: 'card' },
    el('h3', {}, title),
    entries.length
      ? entries.map(([key, rawVal]) => {
          const val = Number(rawVal) || 0;
          const fillClass = classPrefix ? `${classPrefix}${key}` : '';
          return el(
            'div',
            { class: 'bar' },
            el('span', {}, labels[key] || key),
            createBarSvg(val, maxVal, fillClass),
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
      el('p', { class: 'muted' }, 'Nenhum item avaliado ainda.')
    );
  }

  return el(
    'section',
    { class: 'card' },
    el('h3', {}, title),
    entries.map(([category, counts]) => {
      const ok = Number(counts?.ok) || 0;
      const falha = Number(counts?.falha) || 0;
      const naoVerificado = Number(counts?.nao_verificado) || 0;
      const naoSeAplica = Number(counts?.nao_se_aplica) || 0;
      const avaliados = ok + falha + naoVerificado;

      const statText =
        avaliados > 0
          ? `${ok}/${avaliados} ok${naoSeAplica > 0 ? ` · ${naoSeAplica} N/A` : ''}`
          : `${naoSeAplica} N/A`;

      const tooltip =
        `${category}: ${ok} atendido(s), ${falha} falha(s), ` +
        `${naoVerificado} não verificado(s), ${naoSeAplica} não se aplica`;

      return el(
        'div',
        { class: 'bar bar-cat', title: tooltip },
        el('span', {}, category),
        createStackedCategorySvg(ok, falha, naoVerificado),
        el('b', { class: 'cat-stat' }, statText)
      );
    }),
    el(
      'div',
      { class: 'legend muted' },
      el('span', { class: 'legend-item' }, el('span', { class: 'dot dot-ok' }), 'Atendido'),
      el('span', { class: 'legend-item' }, el('span', { class: 'dot dot-falha' }), 'Falha'),
      el(
        'span',
        { class: 'legend-item' },
        el('span', { class: 'dot dot-unverified' }),
        'Não verificado'
      )
    )
  );
}

// ---------- Cabeçalho da aplicação ----------

function createAppHeader(app, activeTab) {
  const tabs = [
    ['dashboard', 'Painel'],
    ['checklist', 'Checklist'],
    ['findings', 'Achados'],
    ['report', 'Relatório'],
  ];

  const subtitleParts = [app.url, app.stack].filter(Boolean).join(' · ');

  return el(
    'div',
    {},
    el('a', { class: 'breadcrumb', href: '#/apps' }, '← Todas as aplicações'),
    el(
      'div',
      { class: 'apphead' },
      el('div', {}, el('h1', {}, app.nome), el('p', { class: 'muted' }, subtitleParts)),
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
    )
  );
}

// ---------- Tela 1: Aplicações ----------

function createInputField(label, name, attrs = {}) {
  return el('label', {}, label, el('input', { name, ...attrs }));
}

function createTextareaField(label, name, attrs = {}, value = '') {
  const textarea = el('textarea', { name, ...attrs });
  textarea.value = value;
  return el('label', {}, label, textarea);
}

function createAppCard(app, onChanged) {
  const cardStatus = el('p', { class: 'muted small', role: 'status' });
  const editContainer = el('div', { class: 'inline-edit-form hidden' });
  let confirmDelete = false;

  const deleteBtn = el('button', { class: 'btn danger sm', type: 'button' }, 'Excluir');
  const cancelDeleteBtn = el(
    'button',
    { class: 'btn ghost sm hidden', type: 'button' },
    'Cancelar'
  );

  function resetDeleteConfirmation() {
    confirmDelete = false;
    deleteBtn.textContent = 'Excluir';
    deleteBtn.className = 'btn danger sm';
    cancelDeleteBtn.classList.add('hidden');
  }

  cancelDeleteBtn.addEventListener('click', () => {
    resetDeleteConfirmation();
    cardStatus.textContent = '';
  });

  deleteBtn.addEventListener('click', async () => {
    if (!confirmDelete) {
      confirmDelete = true;
      deleteBtn.textContent = 'Confirmar exclusão';
      deleteBtn.className = 'btn danger-solid sm';
      cancelDeleteBtn.classList.remove('hidden');
      cardStatus.textContent =
        'Isso removerá a aplicação, respostas e achados associados. Clique novamente para confirmar.';
      return;
    }

    deleteBtn.disabled = true;
    cancelDeleteBtn.disabled = true;
    cardStatus.textContent = 'Removendo aplicação…';
    try {
      await api.deleteApp(app.id);
      await onChanged();
    } catch (err) {
      cardStatus.textContent = 'Não foi possível excluir: ' + err.message;
      deleteBtn.disabled = false;
      cancelDeleteBtn.disabled = false;
      resetDeleteConfirmation();
    }
  });

  const editToggleBtn = el('button', { class: 'btn ghost sm', type: 'button' }, 'Editar');

  function buildEditForm() {
    const saveEditBtn = el('button', { class: 'btn sm', type: 'submit' }, 'Salvar alterações');
    const cancelEditBtn = el(
      'button',
      {
        class: 'btn ghost sm',
        type: 'button',
        onclick: () => {
          editContainer.classList.add('hidden');
          cardStatus.textContent = '';
        },
      },
      'Cancelar'
    );

    const editForm = el(
      'form',
      {
        class: 'form',
        onsubmit: async event => {
          event.preventDefault();
          const formData = new FormData(editForm);
          const payload = {
            nome: String(formData.get('nome') || '').trim(),
            url: String(formData.get('url') || '').trim(),
            stack: String(formData.get('stack') || '').trim(),
            descricao: String(formData.get('descricao') || '').trim(),
          };

          if (payload.nome.length < 2) {
            cardStatus.textContent = 'Informe um nome com pelo menos 2 caracteres.';
            return;
          }
          if (!validateHttpUrl(payload.url)) {
            cardStatus.textContent =
              'Informe uma URL válida começando com http:// ou https://.';
            return;
          }

          saveEditBtn.disabled = true;
          cardStatus.textContent = 'Salvando alterações…';
          try {
            await api.updateApp(app.id, payload);
            await onChanged();
          } catch (err) {
            cardStatus.textContent = 'Não foi possível atualizar: ' + err.message;
            saveEditBtn.disabled = false;
          }
        },
      },
      createInputField('Nome', 'nome', {
        required: true,
        minlength: 2,
        maxlength: 120,
        value: app.nome,
      }),
      createInputField('URL', 'url', {
        required: true,
        maxlength: 500,
        value: app.url,
      }),
      createInputField('Stack', 'stack', {
        maxlength: 200,
        value: app.stack || '',
      }),
      createTextareaField('Descrição', 'descricao', { maxlength: 1000 }, app.descricao || ''),
      el('div', { class: 'actions' }, saveEditBtn, cancelEditBtn)
    );

    editContainer.replaceChildren(editForm);
  }

  editToggleBtn.addEventListener('click', () => {
    const opening = editContainer.classList.contains('hidden');
    if (opening) {
      resetDeleteConfirmation();
      buildEditForm();
      editContainer.classList.remove('hidden');
    } else {
      editContainer.classList.add('hidden');
    }
  });

  const createdLabel = app.criada_em ? `Cadastrada em ${formatDateTime(app.criada_em)}` : '';
  const metaLine = [app.stack, createdLabel].filter(Boolean).join(' · ');

  return el(
    'article',
    { class: 'card app-card' },
    el(
      'div',
      { class: 'app-card-head' },
      el(
        'div',
        {},
        el('a', { class: 'app-title', href: `#/apps/${app.id}/dashboard` }, app.nome),
        el('p', { class: 'muted small' }, app.url),
        metaLine ? el('p', { class: 'muted small' }, metaLine) : null
      )
    ),
    app.descricao ? el('p', { class: 'app-desc' }, app.descricao) : null,
    el(
      'div',
      { class: 'app-links' },
      el('a', { class: 'btn sm', href: `#/apps/${app.id}/dashboard` }, 'Painel'),
      el('a', { class: 'btn ghost sm', href: `#/apps/${app.id}/checklist` }, 'Checklist'),
      el('a', { class: 'btn ghost sm', href: `#/apps/${app.id}/findings` }, 'Achados'),
      el('a', { class: 'btn ghost sm', href: `#/apps/${app.id}/report` }, 'Relatório'),
      editToggleBtn,
      deleteBtn,
      cancelDeleteBtn
    ),
    cardStatus,
    editContainer
  );
}

async function viewApps(routeToken) {
  const apps = await api.listApps();
  if (routeToken !== currentRouteToken) return;

  const statusMsg = el('p', { class: 'muted small', role: 'status' });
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
        if (!validateHttpUrl(payload.url)) {
          statusMsg.textContent =
            'Informe uma URL válida, começando com http:// ou https://.';
          return;
        }

        submitBtn.disabled = true;
        statusMsg.textContent = 'Cadastrando aplicação…';
        try {
          const created = await api.createApp(payload);
          location.hash = `#/apps/${created.id}/checklist`;
        } catch (err) {
          statusMsg.textContent = 'Não foi possível cadastrar: ' + err.message;
          submitBtn.disabled = false;
        }
      },
    },
    el('h2', {}, 'Cadastrar aplicação'),
    createInputField('Nome', 'nome', {
      required: true,
      minlength: 2,
      maxlength: 120,
      placeholder: 'Ex.: Portal Demo',
    }),
    createInputField('URL', 'url', {
      required: true,
      maxlength: 500,
      placeholder: 'http://127.0.0.1:8001',
    }),
    createInputField('Stack', 'stack', {
      maxlength: 200,
      placeholder: 'Ex.: Python / FastAPI / SQLite',
    }),
    createTextareaField('Descrição', 'descricao', {
      maxlength: 1000,
      placeholder: 'Resumo do sistema alvo e escopo da avaliação',
    }),
    el(
      'p',
      { class: 'notice' },
      'Uso ético: cadastre e avalie apenas sistemas próprios ou com autorização expressa.'
    ),
    submitBtn,
    statusMsg
  );

  const refreshList = async () => {
    await viewApps(routeToken);
  };

  renderView(
    routeToken,
    el('h1', {}, 'Aplicações'),
    el(
      'p',
      { class: 'muted small page-subtitle' },
      'Selecione uma aplicação cadastrada para continuar o diagnóstico ou cadastre um novo alvo.'
    ),
    el(
      'div',
      { class: 'grid' },
      el(
        'div',
        {},
        apps.length
          ? apps.map(app => createAppCard(app, refreshList))
          : el(
              'section',
              { class: 'card' },
              el(
                'p',
                { class: 'muted' },
                'Nenhuma aplicação cadastrada ainda. Use o formulário ao lado para começar.'
              )
            )
      ),
      formEl
    )
  );
}

// ---------- Tela 2: Checklist + Scanner Passivo ----------

async function viewChecklist(app, routeToken) {
  const [items, savedAnswers] = await Promise.all([
    api.getChecklist(),
    api.getAnswers(app.id),
  ]);
  if (routeToken !== currentRouteToken) return;

  const savedByItem = Object.fromEntries(savedAnswers.map(ans => [ans.item_id, ans]));
  const answerSelects = {};
  const evidenceInputs = {};
  const origins = {};
  const scannerBadges = {};
  const rowNodes = {};
  let hasUnsavedChanges = false;

  const progressText = el('span', { class: 'muted small' });
  const dirtyBadge = el('span', { class: 'tag tag-dirty', hidden: true }, 'Alterações não salvas');
  const feedbackBox = el('div', { role: 'status' });

  function setFeedback(message, type = 'muted') {
    if (!message) {
      feedbackBox.replaceChildren();
      return;
    }
    const cls =
      type === 'error' ? 'err' : type === 'info' ? 'info-banner' : 'muted small';
    feedbackBox.replaceChildren(el('p', { class: cls }, message));
  }

  function updateProgressCounter() {
    let ok = 0;
    let falha = 0;
    let na = 0;
    for (const item of items) {
      const value = answerSelects[item.id]?.value;
      if (value === 'ok') ok += 1;
      else if (value === 'falha') falha += 1;
      else if (value === 'nao_se_aplica') na += 1;
    }
    const answered = ok + falha + na;
    progressText.textContent =
      `${answered} de ${items.length} itens respondidos ` +
      `(${ok} atendido(s) · ${falha} falha(s) · ${na} não se aplica)`;
    dirtyBadge.hidden = !hasUnsavedChanges;
  }

  function markDirty() {
    hasUnsavedChanges = true;
    updateProgressCounter();
  }

  const groupedItems = {};
  for (const item of items) {
    (groupedItems[item.categoria] ??= []).push(item);
  }

  const categoryNames = Object.keys(groupedItems);
  const categorySections = {};

  const sections = Object.entries(groupedItems).map(([category, categoryItems]) => {
    const sectionEl = el(
      'section',
      { class: 'card' },
      el('h3', {}, `${category} (${categoryItems.length})`),
      categoryItems.map(item => {
        const saved = savedByItem[item.id] || {};
        origins[item.id] = saved.origem || 'manual';

        const badgeEl = el('span', { class: 'tag', hidden: origins[item.id] !== 'scanner' }, 'scanner');
        scannerBadges[item.id] = badgeEl;

        answerSelects[item.id] = createSelect(
          Object.keys(ANSWER_LABELS),
          ANSWER_LABELS,
          saved.resposta || 'nao_verificado',
          'Resposta: ' + item.pergunta,
          () => {
            origins[item.id] = 'manual';
            badgeEl.hidden = true;
            rowNodes[item.id]?.classList.remove('q-scanned');
            markDirty();
          }
        );

        evidenceInputs[item.id] = el('input', {
          placeholder: 'Evidência (opcional)',
          value: saved.evidencia || '',
          'aria-label': 'Evidência: ' + item.pergunta,
          maxlength: 2000,
          oninput: () => markDirty(),
        });

        const rowEl = el(
          'div',
          { class: origins[item.id] === 'scanner' ? 'q q-scanned' : 'q' },
          el(
            'div',
            {},
            el('p', {}, item.pergunta),
            el(
              'div',
              { class: 'meta-row' },
              severityBadge(item.severidade_base),
              el(
                'small',
                { class: 'muted' },
                `${item.id}${item.referencia ? ' · ' + item.referencia : ''}`
              )
            )
          ),
          answerSelects[item.id],
          evidenceInputs[item.id],
          badgeEl
        );

        rowNodes[item.id] = rowEl;
        return rowEl;
      })
    );
    categorySections[category] = sectionEl;
    return sectionEl;
  });

  const checklistFilterCount = el('p', { class: 'muted small' });
  const emptyChecklistCard = el(
    'section',
    { class: 'card hidden' },
    el('p', { class: 'muted' }, 'Nenhum item do checklist encontrado com os filtros selecionados.')
  );

  const categoryFilterSelect = createSelect(
    ['', ...categoryNames],
    {
      '': `Todas as categorias (${items.length})`,
      ...Object.fromEntries(categoryNames.map(cat => [cat, `${cat} (${groupedItems[cat].length})`])),
    },
    '',
    'Filtrar categoria do checklist',
    () => applyChecklistFilters()
  );

  const answerFilterSelect = createSelect(
    ['', ...Object.keys(ANSWER_LABELS)],
    { '': 'Todas as respostas', ...ANSWER_LABELS },
    '',
    'Filtrar resposta do checklist',
    () => applyChecklistFilters()
  );

  const severityFilterSelect = createSelect(
    ['', ...SEVERITY_ORDER],
    { '': 'Todas as severidades', ...SEVERITY_LABELS },
    '',
    'Filtrar severidade do checklist',
    () => applyChecklistFilters()
  );

  const searchInput = el('input', {
    type: 'search',
    placeholder: 'Buscar por ID, pergunta, referência ou categoria…',
    'aria-label': 'Buscar no checklist',
    oninput: () => applyChecklistFilters(),
  });

  const clearChecklistFiltersBtn = el(
    'button',
    {
      class: 'btn ghost sm',
      type: 'button',
      hidden: true,
      onclick: () => resetChecklistFilters(),
    },
    'Limpar filtros'
  );

  function applyChecklistFilters() {
    const catVal = categoryFilterSelect.value;
    const ansVal = answerFilterSelect.value;
    const sevVal = severityFilterSelect.value;
    const query = normalizeSearchText(searchInput.value.trim());
    const hasFilters = Boolean(catVal || ansVal || sevVal || query);
    clearChecklistFiltersBtn.hidden = !hasFilters;

    let totalVisible = 0;
    for (const [category, categoryItems] of Object.entries(groupedItems)) {
      let visibleInCat = 0;
      for (const item of categoryItems) {
        const matchesCat = !catVal || item.categoria === catVal;
        const matchesAns = !ansVal || answerSelects[item.id]?.value === ansVal;
        const matchesSev = !sevVal || item.severidade_base === sevVal;
        const matchesQuery =
          !query ||
          normalizeSearchText(
            [item.id, item.pergunta, item.referencia, item.categoria].filter(Boolean).join(' ')
          ).includes(query);

        const visible = matchesCat && matchesAns && matchesSev && matchesQuery;
        rowNodes[item.id]?.classList.toggle('hidden', !visible);
        if (visible) {
          visibleInCat += 1;
          totalVisible += 1;
        }
      }
      categorySections[category]?.classList.toggle('hidden', visibleInCat === 0);
    }

    checklistFilterCount.textContent = hasFilters
      ? `Exibindo ${totalVisible} de ${items.length} item(ns).`
      : '';
    emptyChecklistCard.classList.toggle('hidden', totalVisible > 0);
  }

  function resetChecklistFilters() {
    categoryFilterSelect.value = '';
    answerFilterSelect.value = '';
    severityFilterSelect.value = '';
    searchInput.value = '';
    applyChecklistFilters();
  }

  const scanBtn = el('button', { class: 'btn ghost', type: 'button' }, 'Rodar verificação passiva');
  const saveTopBtn = el('button', { class: 'btn', type: 'button' }, 'Salvar e gerar achados');
  const saveBottomBtn = el('button', { class: 'btn', type: 'button' }, 'Salvar e gerar achados');

  function setBusy(isBusy) {
    scanBtn.disabled = isBusy;
    saveTopBtn.disabled = isBusy;
    saveBottomBtn.disabled = isBusy;
  }

  scanBtn.addEventListener('click', async () => {
    setBusy(true);
    setFeedback(`Executando verificação passiva em ${app.url}…`);
    try {
      const scanResults = await api.runScan(app.id, { persist: false });
      let updatedCount = 0;
      let okCount = 0;
      let failCount = 0;
      let unverifiedCount = 0;

      for (const result of scanResults) {
        if (!answerSelects[result.item_id]) continue;
        answerSelects[result.item_id].value = result.resposta;
        evidenceInputs[result.item_id].value = result.evidencia || '';
        origins[result.item_id] = 'scanner';
        scannerBadges[result.item_id].hidden = false;
        rowNodes[result.item_id]?.classList.add('q-scanned');
        updatedCount += 1;

        if (result.resposta === 'ok') okCount += 1;
        else if (result.resposta === 'falha') failCount += 1;
        else if (result.resposta === 'nao_verificado') unverifiedCount += 1;
      }

      hasUnsavedChanges = true;
      resetChecklistFilters();
      updateProgressCounter();
      setFeedback(
        `Verificação passiva concluída: ${updatedCount} item(ns) analisado(s) ` +
          `(${okCount} atendido(s), ${failCount} falha(s), ${unverifiedCount} não verificado(s)). ` +
          'Revise os itens destacados abaixo e clique em "Salvar e gerar achados".',
        'info'
      );
    } catch (err) {
      const reason = String(err.message || '').trim();
      const suffix = reason && !/[.!?]$/.test(reason) ? '.' : '';
      setFeedback(
        `A verificação passiva falhou: ${reason}${suffix} Verifique se a URL cadastrada (${app.url}) está acessível.`,
        'error'
      );
    } finally {
      setBusy(false);
    }
  });

  async function handleSave() {
    // Envia apenas itens respondidos, com evidência, preenchidos pelo scanner ou já salvos no banco,
    // evitando poluir o resumo consolidado com itens não avaliados ainda não tocados.
    const payload = items
      .map(item => ({
        app_id: app.id,
        item_id: item.id,
        resposta: answerSelects[item.id].value,
        origem: origins[item.id],
        evidencia: evidenceInputs[item.id].value.trim(),
      }))
      .filter(
        entry =>
          entry.resposta !== 'nao_verificado' ||
          entry.evidencia !== '' ||
          entry.origem === 'scanner' ||
          Boolean(savedByItem[entry.item_id])
      );

    if (!payload.length) {
      setFeedback(
        'Responda pelo menos um item ou execute a verificação passiva antes de salvar.',
        'error'
      );
      return;
    }

    setBusy(true);
    setFeedback(`Salvando ${payload.length} resposta(s) e gerando achados…`);
    try {
      await api.saveAnswers(app.id, payload);
      hasUnsavedChanges = false;
      location.hash = `#/apps/${app.id}/findings`;
    } catch (err) {
      setFeedback('Não foi possível salvar: ' + err.message, 'error');
      setBusy(false);
    }
  }

  saveTopBtn.addEventListener('click', handleSave);
  saveBottomBtn.addEventListener('click', handleSave);

  updateProgressCounter();

  renderView(
    routeToken,
    createAppHeader(app, 'checklist'),
    el('div', { class: 'actions' }, scanBtn, saveTopBtn),
    el(
      'p',
      { class: 'notice' },
      'Uso ético: a verificação passiva envia poucas requisições apenas para a URL cadastrada ' +
        `(${app.url}). Execute somente em sistemas próprios ou autorizados.`
    ),
    el(
      'div',
      { class: 'checklist-bar' },
      el('div', { class: 'checklist-progress' }, progressText, dirtyBadge)
    ),
    el(
      'div',
      { class: 'filters checklist-filters' },
      el('label', {}, 'Categoria', categoryFilterSelect),
      el('label', {}, 'Resposta', answerFilterSelect),
      el('label', {}, 'Severidade', severityFilterSelect),
      el('label', { class: 'filter-search' }, 'Buscar', searchInput),
      clearChecklistFiltersBtn
    ),
    checklistFilterCount,
    feedbackBox,
    sections,
    emptyChecklistCard,
    el('div', { class: 'actions actions-end' }, saveBottomBtn)
  );
}

// ---------- Tela 3: Achados ----------

async function viewFindings(app, routeToken) {
  const [findings, items] = await Promise.all([
    api.listFindings(app.id),
    api.getChecklist(),
  ]);
  if (routeToken !== currentRouteToken) return;

  const itemById = Object.fromEntries(items.map(item => [item.id, item]));
  const categories = [...new Set(items.map(item => item.categoria))];
  const statusNote = el('p', { role: 'status', class: 'muted small' });
  const kpiStrip = el('div', { class: 'kpi-strip' });
  const filterCountLabel = el('p', { class: 'muted small' });
  const tableContainer = el('div', { class: 'tablewrap' });

  function renderKpis() {
    const counts = { aberto: 0, em_correcao: 0, corrigido: 0 };
    for (const finding of findings) {
      if (finding.status in counts) counts[finding.status] += 1;
    }
    kpiStrip.replaceChildren(
      el('div', { class: 'kpi-tile' }, el('strong', {}, findings.length), el('span', {}, 'Total de achados')),
      el('div', { class: 'kpi-tile' }, el('strong', {}, counts.aberto), el('span', {}, 'Abertos')),
      el('div', { class: 'kpi-tile' }, el('strong', {}, counts.em_correcao), el('span', {}, 'Em correção')),
      el('div', { class: 'kpi-tile' }, el('strong', {}, counts.corrigido), el('span', {}, 'Corrigidos'))
    );
  }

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
  const categoryFilter = createFilterControl('Categoria', 'Todas', [...categories, 'Manual'], {});
  const searchInput = el('input', {
    type: 'search',
    placeholder: 'Buscar por título, ID, descrição, categoria ou recomendação…',
    'aria-label': 'Buscar achados',
    oninput: () => drawTable(),
  });
  const clearFiltersBtn = el(
    'button',
    {
      class: 'btn ghost sm',
      type: 'button',
      hidden: true,
      onclick: () => {
        severityFilter.select.value = '';
        statusFilter.select.value = '';
        categoryFilter.select.value = '';
        searchInput.value = '';
        drawTable();
      },
    },
    'Limpar filtros'
  );

  function createHistoryDetails(finding) {
    const body = el('div', {}, el('p', { class: 'muted small' }, 'Abra para consultar o histórico.'));
    let loaded = false;

    async function loadHistory() {
      body.replaceChildren(el('p', { class: 'muted small' }, 'Carregando histórico…'));
      try {
        const entries = await api.getFindingHistory(app.id, finding.id);
        loaded = true;
        if (!entries.length) {
          body.replaceChildren(el('p', { class: 'muted small' }, 'Sem registros de alteração.'));
          return;
        }
        body.replaceChildren(
          el(
            'ul',
            { class: 'history-list' },
            entries.map(entry => {
              const newLabel = STATUS_LABELS[entry.status_novo] || entry.status_novo;
              const transition = entry.status_anterior
                ? `${STATUS_LABELS[entry.status_anterior] || entry.status_anterior} → ${newLabel}`
                : `Registrado como ${newLabel}`;
              return el('li', {}, `${formatDateTime(entry.alterado_em)} — ${transition}`);
            })
          )
        );
      } catch (err) {
        body.replaceChildren(
          el('p', { class: 'muted small' }, 'Não foi possível carregar o histórico: ' + err.message)
        );
      }
    }

    const detailsEl = el(
      'details',
      {
        ontoggle: () => {
          if (detailsEl.open && !loaded) {
            loadHistory();
          }
        },
      },
      el('summary', {}, 'Histórico de status'),
      body
    );

    return {
      element: detailsEl,
      invalidate() {
        loaded = false;
        if (detailsEl.open) {
          loadHistory();
        }
      },
    };
  }

  function createStatusSelect(finding, historyControl) {
    const selectEl = createSelect(
      STATUS_ORDER,
      STATUS_LABELS,
      finding.status,
      'Status: ' + finding.titulo,
      async () => {
        const previousStatus = finding.status;
        const targetStatus = selectEl.value;
        selectEl.disabled = true;
        try {
          const updated = await api.updateFindingStatus(app.id, finding.id, targetStatus);
          finding.status = updated.status;
          renderKpis();
          historyControl.invalidate();
          statusNote.textContent =
            `Status de "${finding.titulo}" atualizado para ${STATUS_LABELS[updated.status] || updated.status}.`;
          if (statusFilter.select.value) {
            drawTable();
          }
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
    const query = normalizeSearchText(searchInput.value.trim());
    const hasFilters = Boolean(
      severityFilter.select.value ||
        statusFilter.select.value ||
        categoryFilter.select.value ||
        query
    );
    clearFiltersBtn.hidden = !hasFilters;

    const filtered = findings
      .filter(finding => {
        const item = finding.item_id ? itemById[finding.item_id] : null;
        const category = item ? item.categoria : 'Manual';
        const searchable = normalizeSearchText(
          [
            finding.titulo,
            finding.item_id || 'Manual',
            finding.descricao,
            category,
            finding.recomendacao,
          ]
            .filter(Boolean)
            .join(' ')
        );
        return (
          (!severityFilter.select.value || finding.severidade === severityFilter.select.value) &&
          (!statusFilter.select.value || finding.status === statusFilter.select.value) &&
          (!categoryFilter.select.value || category === categoryFilter.select.value) &&
          (!query || searchable.includes(query))
        );
      })
      .sort(compareFindings);

    filterCountLabel.textContent = findings.length
      ? `Exibindo ${filtered.length} de ${findings.length} achado(s).`
      : '';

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
                ['Severidade', 'Achado e recomendação', 'Prioridade', 'Status'].map(heading =>
                  el('th', { scope: 'col' }, heading)
                )
              )
            ),
            el(
              'tbody',
              {},
              filtered.map(finding => {
                const item = finding.item_id ? itemById[finding.item_id] : null;
                const metaParts = [
                  finding.item_id || 'Manual',
                  item?.categoria || 'Manual',
                  item?.referencia,
                ]
                  .filter(Boolean)
                  .join(' · ');

                const { summary, evidence } = splitDescriptionAndEvidence(finding.descricao);
                const historyControl = createHistoryDetails(finding);

                return el(
                  'tr',
                  {},
                  el('td', {}, severityBadge(finding.severidade)),
                  el(
                    'td',
                    {},
                    el('strong', {}, finding.titulo),
                    el('small', { class: 'muted block' }, metaParts),
                    summary ? el('p', { class: 'finding-desc' }, summary) : null,
                    evidence
                      ? el(
                          'p',
                          { class: 'finding-evidence' },
                          el('strong', {}, 'Evidência: '),
                          evidence
                        )
                      : null,
                    el(
                      'details',
                      {},
                      el('summary', {}, 'Como corrigir'),
                      renderRecommendation(finding.recomendacao)
                    ),
                    historyControl.element
                  ),
                  el(
                    'td',
                    {},
                    el(
                      'span',
                      { class: 'prio-pill', title: priorityTitle(finding.prioridade) },
                      formatPriority(finding.prioridade)
                    )
                  ),
                  el('td', {}, createStatusSelect(finding, historyControl))
                );
              })
            )
          )
        : el(
            'div',
            { class: 'empty-state' },
            el(
              'p',
              { class: 'muted' },
              findings.length
                ? 'Nenhum achado encontrado com os filtros selecionados.'
                : 'Nenhum achado registrado ainda. Responda o checklist ou execute a verificação passiva para gerar achados.'
            ),
            !findings.length
              ? el(
                  'div',
                  { class: 'actions' },
                  el('a', { class: 'btn sm', href: `#/apps/${app.id}/checklist` }, 'Ir para o checklist')
                )
              : null
          )
    );
  }

  // Formulário recolhível para registro de achado manual adicional (POST /api/apps/{id}/findings)
  const manualStatusMsg = el('p', { class: 'muted small', role: 'status' });
  const manualSubmitBtn = el('button', { class: 'btn sm', type: 'submit' }, 'Registrar achado');
  const manualDetails = el(
    'details',
    { class: 'card manual-finding-box' },
    el('summary', {}, '+ Registrar achado manual fora do checklist')
  );

  const manualSeveritySelect = createSelect(
    SEVERITY_ORDER,
    SEVERITY_LABELS,
    'media',
    'Severidade do achado manual',
    () => {}
  );
  manualSeveritySelect.setAttribute('name', 'severidade');

  const manualForm = el(
    'form',
    {
      class: 'form manual-finding-form',
      onsubmit: async event => {
        event.preventDefault();
        const formData = new FormData(manualForm);
        const payload = {
          titulo: String(formData.get('titulo') || '').trim(),
          descricao: String(formData.get('descricao') || '').trim(),
          severidade: String(formData.get('severidade') || 'media'),
          recomendacao: String(formData.get('recomendacao') || '').trim(),
        };
        if (payload.titulo.length < 3 || payload.recomendacao.length < 3) {
          manualStatusMsg.textContent =
            'Informe título e recomendação com pelo menos 3 caracteres.';
          return;
        }
        manualSubmitBtn.disabled = true;
        manualStatusMsg.textContent = 'Registrando achado…';
        try {
          const created = await api.createFinding(app.id, payload);
          findings.push(created);
          manualForm.reset();
          manualSeveritySelect.value = 'media';
          manualDetails.open = false;
          manualStatusMsg.textContent = '';
          renderKpis();
          drawTable();
          statusNote.textContent = `Achado manual "${created.titulo}" registrado.`;
        } catch (err) {
          manualStatusMsg.textContent = 'Não foi possível registrar: ' + err.message;
        } finally {
          manualSubmitBtn.disabled = false;
        }
      },
    },
    el(
      'div',
      { class: 'form-row' },
      createInputField('Título', 'titulo', {
        required: true,
        minlength: 3,
        maxlength: 200,
        placeholder: 'Ex.: Endpoint de diagnóstico sem autenticação',
      }),
      el('label', {}, 'Severidade', manualSeveritySelect)
    ),
    createTextareaField('Descrição / evidência', 'descricao', {
      maxlength: 2000,
      placeholder: 'Contexto e evidência observada durante a análise',
    }),
    createTextareaField('Recomendação de correção', 'recomendacao', {
      required: true,
      minlength: 3,
      maxlength: 2000,
      placeholder: 'Passos recomendados para corrigir o problema',
    }),
    el('div', { class: 'actions' }, manualSubmitBtn),
    manualStatusMsg
  );
  manualDetails.append(manualForm);

  renderKpis();
  drawTable();

  renderView(
    routeToken,
    createAppHeader(app, 'findings'),
    kpiStrip,
    el(
      'div',
      { class: 'filters' },
      severityFilter.wrapper,
      statusFilter.wrapper,
      categoryFilter.wrapper,
      el('label', { class: 'filter-search' }, 'Buscar', searchInput),
      clearFiltersBtn
    ),
    filterCountLabel,
    statusNote,
    tableContainer,
    manualDetails
  );
}

// ---------- Tela 4: Painel Consolidado ----------

async function viewDashboard(app, routeToken) {
  const [summary, checklistItems] = await Promise.all([
    api.getSummary(app.id),
    api.getChecklist(),
  ]);
  if (routeToken !== currentRouteToken) return;

  const pct = Number(summary.percentual_atendido ?? 0);
  const clampedPct = Math.max(0, Math.min(100, Number.isFinite(pct) ? pct : 0));
  const totalFindings =
    summary.total_achados ??
    Object.values(summary.por_severidade || {}).reduce((acc, val) => acc + Number(val || 0), 0);
  const statusCounts = orderedCounts(summary.por_status, STATUS_ORDER);
  const evaluatedItems = Number(summary.total_itens_avaliados ?? 0);
  const totalChecklist = checklistItems.length;

  const hasCategoryData = Object.keys(summary.por_categoria || {}).length > 0;
  const emptyOnboarding =
    evaluatedItems === 0 && totalFindings === 0 && !hasCategoryData
      ? el(
          'section',
          { class: 'info-banner' },
          el(
            'p',
            {},
            'Nenhuma avaliação registrada ainda para esta aplicação. ' +
              'Acesse o checklist para executar a verificação passiva ou responder os controles de segurança.'
          ),
          el(
            'div',
            { class: 'actions' },
            el('a', { class: 'btn sm', href: `#/apps/${app.id}/checklist` }, 'Iniciar checklist')
          )
        )
      : null;

  renderView(
    routeToken,
    createAppHeader(app, 'dashboard'),
    emptyOnboarding,
    el(
      'section',
      { class: 'card hero' },
      el('div', { class: 'big' }, `${formatPercent(clampedPct)}%`),
      el(
        'div',
        { class: 'hero-body' },
        el('h2', {}, 'dos itens avaliados estão atendidos'),
        createMeterSvg(clampedPct),
        el(
          'p',
          { class: 'muted small' },
          `${evaluatedItems} de ${totalChecklist} item(ns) do checklist avaliado(s) · ` +
            `${totalFindings} achado(s) (${statusCounts.aberto} aberto(s), ` +
            `${statusCounts.em_correcao} em correção, ${statusCounts.corrigido} corrigido(s))`
        ),
        el(
          'div',
          { class: 'actions' },
          el('a', { class: 'btn sm', href: `#/apps/${app.id}/checklist` }, 'Responder checklist'),
          el('a', { class: 'btn ghost sm', href: `#/apps/${app.id}/findings` }, 'Ver achados'),
          el('a', { class: 'btn ghost sm', href: `#/apps/${app.id}/report` }, 'Abrir relatório')
        )
      )
    ),
    el(
      'div',
      { class: 'grid2' },
      renderSimpleBarCard(
        'Achados por severidade',
        orderedCounts(summary.por_severidade, SEVERITY_ORDER),
        SEVERITY_LABELS,
        's-'
      ),
      renderSimpleBarCard(
        'Achados por status',
        statusCounts,
        STATUS_LABELS,
        'st-'
      )
    ),
    renderCategoryBarCard('Postura por categoria', summary.por_categoria || {})
  );
}

// ---------- Tela 5: Relatório Imprimível ----------

async function viewReport(app, routeToken) {
  const [summary, findings, items] = await Promise.all([
    api.getSummary(app.id),
    api.listFindings(app.id),
    api.getChecklist(),
  ]);
  if (routeToken !== currentRouteToken) return;

  const itemById = Object.fromEntries(items.map(item => [item.id, item]));
  const sortedFindings = [...findings].sort(compareFindings);

  const severityBreakdown = SEVERITY_ORDER.map(
    key => `${SEVERITY_LABELS[key]}: ${(summary.por_severidade || {})[key] || 0}`
  ).join(' · ');

  const statusBreakdown = STATUS_ORDER.map(
    key => `${STATUS_LABELS[key]}: ${(summary.por_status || {})[key] || 0}`
  ).join(' · ');

  const categoryEntries = Object.entries(summary.por_categoria || {});

  renderView(
    routeToken,
    createAppHeader(app, 'report'),
    el(
      'div',
      { class: 'actions noprint' },
      el(
        'button',
        { class: 'btn', type: 'button', onclick: () => window.print() },
        'Imprimir ou salvar em PDF'
      ),
      el('a', { class: 'btn ghost', href: `#/apps/${app.id}/dashboard` }, 'Voltar ao painel')
    ),
    el(
      'article',
      { class: 'card report' },
      el('h2', {}, 'Relatório de Postura de Segurança'),
      el(
        'dl',
        { class: 'report-meta' },
        el('div', {}, el('dt', {}, 'Aplicação'), el('dd', {}, app.nome)),
        el('div', {}, el('dt', {}, 'URL alvo'), el('dd', {}, app.url)),
        el('div', {}, el('dt', {}, 'Stack'), el('dd', {}, app.stack || 'Não informada')),
        el('div', {}, el('dt', {}, 'Gerado em'), el('dd', {}, formatDateTime(new Date().toISOString())))
      ),
      app.descricao ? el('p', { class: 'muted' }, app.descricao) : null,
      el(
        'section',
        { class: 'report-section' },
        el('h3', {}, 'Resumo executivo'),
        el(
          'p',
          {},
          `Conformidade: ${formatPercent(summary.percentual_atendido)}% ` +
            `(${summary.total_itens_avaliados ?? 0} de ${items.length} item(ns) avaliado(s)).`
        ),
        el('p', {}, el('strong', {}, 'Por severidade: '), severityBreakdown),
        el('p', {}, el('strong', {}, 'Por status: '), statusBreakdown)
      ),
      categoryEntries.length
        ? el(
            'section',
            { class: 'report-section' },
            el('h3', {}, 'Resumo por categoria'),
            el(
              'table',
              { class: 'report-table' },
              el(
                'thead',
                {},
                el(
                  'tr',
                  {},
                  ['Categoria', 'Atendidos', 'Falhas', 'Não verificados', 'Não se aplica'].map(
                    col => el('th', { scope: 'col' }, col)
                  )
                )
              ),
              el(
                'tbody',
                {},
                categoryEntries.map(([category, counts]) =>
                  el(
                    'tr',
                    {},
                    el('td', {}, category),
                    el('td', {}, Number(counts?.ok) || 0),
                    el('td', {}, Number(counts?.falha) || 0),
                    el('td', {}, Number(counts?.nao_verificado) || 0),
                    el('td', {}, Number(counts?.nao_se_aplica) || 0)
                  )
                )
              )
            )
          )
        : null,
      el(
        'section',
        { class: 'report-section' },
        el('h3', {}, `Achados e recomendações de hardening (${sortedFindings.length})`),
        sortedFindings.length
          ? sortedFindings.map(finding => {
              const item = finding.item_id ? itemById[finding.item_id] : null;
              const metaParts = [
                finding.item_id || 'Manual',
                item?.categoria || 'Manual',
                item?.referencia,
                `Prioridade ${formatPriority(finding.prioridade)}`,
                `Status: ${STATUS_LABELS[finding.status] || finding.status}`,
              ]
                .filter(Boolean)
                .join(' · ');

              const { summary: descSummary, evidence } = splitDescriptionAndEvidence(
                finding.descricao
              );

              return el(
                'section',
                { class: 'finding' },
                el('h3', {}, severityBadge(finding.severidade), ' ', finding.titulo),
                el('p', { class: 'muted small' }, metaParts),
                descSummary ? el('p', {}, descSummary) : null,
                evidence
                  ? el(
                      'p',
                      { class: 'finding-evidence' },
                      el('strong', {}, 'Evidência: '),
                      evidence
                    )
                  : null,
                el('p', {}, el('strong', {}, 'Recomendação:')),
                renderRecommendation(finding.recomendacao)
              );
            })
          : el('p', { class: 'muted' }, 'Nenhum achado registrado para esta aplicação.')
      )
    )
  );
}

// ---------- Indicador de conexão com a API ----------

async function updateApiStatus() {
  if (!apiStatusBadge) return;
  try {
    await api.checkHealth();
    apiStatusBadge.textContent = 'API local conectada';
    apiStatusBadge.className = 'api-status is-ok';
  } catch {
    apiStatusBadge.textContent = 'API indisponível';
    apiStatusBadge.className = 'api-status is-err';
  }
}

// ---------- Roteador ----------

function parseRoute(hash) {
  const clean = hash || '#/apps';
  const appMatch = clean.match(/^#\/apps\/(\d+)(?:\/(dashboard|checklist|findings|report))?\/?$/);
  if (appMatch) {
    return {
      appId: Number(appMatch[1]),
      tab: appMatch[2] || 'dashboard',
    };
  }
  return { appId: null, tab: 'apps' };
}

async function handleRoute() {
  const routeToken = ++currentRouteToken;
  const route = parseRoute(location.hash);

  renderLoading();

  try {
    if (route.appId === null) {
      await viewApps(routeToken);
      return;
    }

    const app = await api.getApp(route.appId);
    if (routeToken !== currentRouteToken) return;

    const views = {
      checklist: viewChecklist,
      findings: viewFindings,
      dashboard: viewDashboard,
      report: viewReport,
    };
    await (views[route.tab] || viewDashboard)(app, routeToken);
  } catch (err) {
    if (routeToken !== currentRouteToken) return;

    if (err instanceof ApiError && err.status === 404 && route.appId !== null) {
      renderView(
        routeToken,
        el(
          'section',
          { class: 'card' },
          el('h1', {}, 'Aplicação não encontrada'),
          el('p', { class: 'muted' }, err.message),
          el(
            'div',
            { class: 'actions' },
            el('a', { class: 'btn', href: '#/apps' }, 'Voltar para aplicações')
          )
        )
      );
      return;
    }

    renderView(
      routeToken,
      el(
        'section',
        { class: 'card' },
        el('p', { class: 'err', role: 'alert' }, 'Não foi possível carregar os dados. ' + err.message),
        el(
          'div',
          { class: 'actions' },
          el(
            'button',
            { class: 'btn', type: 'button', onclick: () => handleRoute() },
            'Tentar novamente'
          ),
          el('a', { class: 'btn ghost', href: '#/apps' }, 'Ir para aplicações')
        )
      )
    );
  }
}

addEventListener('hashchange', handleRoute);
updateApiStatus();

if (!location.hash) {
  location.hash = '#/apps';
} else {
  handleRoute();
}
