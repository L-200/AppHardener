// Camada de acesso aos dados do AppHardener (Módulo P3 - Frontend).
//
// Modo simulado (Fase 1): ativo via file:// ou com ?mock=1 na URL.
// Quando servido a partir da raiz do repositório, carrega os fixtures oficiais
// de ../contracts/*.json; caso contrário (ex.: file://), usa cópia idêntica
// ao contrato em memória.
//
// Modo integrado (Fase 2): servido pelo FastAPI na mesma origem (127.0.0.1:8000),
// sem ?mock=1. Se necessário apontar para outra origem, altere apenas API_BASE_URL.

const API_BASE_URL = '';
const IS_MOCK_MODE =
  location.protocol === 'file:' ||
  new URLSearchParams(location.search).has('mock');

const DEFAULT_PRIORITY_BY_SEVERITY = {
  critica: 1,
  alta: 2,
  media: 3,
  baixa: 4,
};

async function extractErrorMessage(response, path) {
  try {
    const contentType = response.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      const payload = await response.json();
      if (typeof payload.detail === 'string') {
        return payload.detail;
      }
      if (Array.isArray(payload.detail) && payload.detail.length > 0) {
        return payload.detail
          .map(err => {
            const loc = Array.isArray(err.loc) ? err.loc.slice(1).join('.') : '';
            return loc ? `${loc}: ${err.msg}` : err.msg;
          })
          .join('; ');
      }
    }
  } catch {
    // Fallback para status HTTP padrão
  }
  return `Erro HTTP ${response.status} em ${path}`;
}

async function apiRequest(method, path, body) {
  if (IS_MOCK_MODE) {
    return structuredClone(await handleMockRequest(method, path, body));
  }

  const options = {
    method,
    headers: { Accept: 'application/json' },
  };
  if (body !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }

  const response = await fetch(API_BASE_URL + path, options);
  if (!response.ok) {
    throw new Error(await extractErrorMessage(response, path));
  }
  if (response.status === 204) {
    return null;
  }
  return response.json();
}

// ---------- Fallback idêntico aos arquivos em contracts/ ----------
const FALLBACK_APPLICATIONS = [
  {
    id: 1,
    nome: 'Portal Acadêmico Demo',
    url: 'http://127.0.0.1:5000',
    descricao: 'Aplicação web de demonstração para diagnóstico e hardening.',
    stack: 'Python / Flask / SQLite',
    criada_em: '2026-11-12T19:00:00Z',
  },
];

const FALLBACK_CHECKLIST = [
  {
    id: 'AUTH-01',
    categoria: 'Autenticação',
    pergunta:
      'As senhas dos usuários são armazenadas utilizando algoritmo de hashing forte (ex.: Argon2, bcrypt ou PBKDF2) com salt?',
    referencia: 'OWASP A07:2021 / CWE-916',
    severidade_base: 'alta',
    recomendacao:
      'Substituir hashes fracos (MD5/SHA1) ou texto puro por bcrypt ou Argon2id com parâmetros adequados de custo.',
  },
  {
    id: 'HDR-01',
    categoria: 'Headers de Segurança',
    pergunta:
      'A aplicação envia o cabeçalho Content-Security-Policy (CSP) restritivo nas respostas HTTP?',
    referencia: 'OWASP A05:2021 / CWE-693',
    severidade_base: 'media',
    recomendacao:
      "Configurar o header Content-Security-Policy restringindo origens de scripts (default-src 'self'; script-src 'self').",
  },
  {
    id: 'HDR-02',
    categoria: 'Headers de Segurança',
    pergunta:
      'A aplicação envia o cabeçalho X-Frame-Options (DENY ou SAMEORIGIN) para mitigar Clickjacking?',
    referencia: 'OWASP A05:2021 / CWE-1021',
    severidade_base: 'baixa',
    recomendacao:
      'Adicionar o cabeçalho X-Frame-Options: DENY ou SAMEORIGIN em todas as respostas.',
  },
  {
    id: 'SEC-01',
    categoria: 'Credenciais e Segredos',
    pergunta:
      'Chaves de API, segredos de sessão e credenciais de banco estão fora do código-fonte (carregados via variáveis de ambiente)?',
    referencia: 'OWASP A02:2021 / CWE-798',
    severidade_base: 'critica',
    recomendacao:
      'Remover segredos hardcoded do repositório, rotacionar credenciais expostas e carregá-las via variáveis de ambiente.',
  },
];

const FALLBACK_ANSWERS = [
  {
    app_id: 1,
    item_id: 'AUTH-01',
    resposta: 'ok',
    origem: 'manual',
    evidencia: 'Verificado uso de bcrypt no módulo de autenticação.',
  },
  {
    app_id: 1,
    item_id: 'HDR-01',
    resposta: 'falha',
    origem: 'scanner',
    evidencia: 'Header Content-Security-Policy ausente na resposta de GET /.',
  },
  {
    app_id: 1,
    item_id: 'HDR-02',
    resposta: 'falha',
    origem: 'scanner',
    evidencia: 'Header X-Frame-Options ausente na resposta de GET /.',
  },
  {
    app_id: 1,
    item_id: 'SEC-01',
    resposta: 'falha',
    origem: 'manual',
    evidencia: 'SECRET_KEY definida diretamente em app.py.',
  },
];

const FALLBACK_FINDINGS = [
  {
    id: 1,
    app_id: 1,
    item_id: 'SEC-01',
    titulo: 'Credenciais ou segredos hardcoded no código-fonte',
    descricao:
      'Chaves de API, segredos de sessão ou credenciais estão definidos diretamente no código. Evidência: SECRET_KEY definida diretamente em app.py.',
    severidade: 'critica',
    prioridade: 1,
    status: 'aberto',
    recomendacao:
      'Remover segredos hardcoded do repositório, rotacionar credenciais expostas e carregá-las via variáveis de ambiente.',
  },
  {
    id: 2,
    app_id: 1,
    item_id: 'HDR-01',
    titulo: 'Ausência de cabeçalho Content-Security-Policy (CSP)',
    descricao:
      'A aplicação não define uma política CSP restritiva. Evidência: Header Content-Security-Policy ausente na resposta de GET /.',
    severidade: 'media',
    prioridade: 2,
    status: 'em_correcao',
    recomendacao:
      "Configurar o header Content-Security-Policy restringindo origens de scripts (default-src 'self'; script-src 'self').",
  },
  {
    id: 3,
    app_id: 1,
    item_id: 'HDR-02',
    titulo: 'Ausência de cabeçalho X-Frame-Options',
    descricao:
      'A aplicação pode ser embutida em iframes de terceiros (Clickjacking). Evidência: Header X-Frame-Options ausente na resposta de GET /.',
    severidade: 'baixa',
    prioridade: 3,
    status: 'corrigido',
    recomendacao:
      'Adicionar o cabeçalho X-Frame-Options: DENY ou SAMEORIGIN em todas as respostas.',
  },
];

// ---------- Estado simulado (Fase 1) ----------
const mockDb = {
  initialized: false,
  initPromise: null,
  checklist: [],
  apps: [],
  answersByApp: {},
  findingsByApp: {},
  nextAppId: 1,
  nextFindingId: 1,
};

async function fetchContractJson(filename) {
  const response = await fetch(`../contracts/${filename}`);
  if (!response.ok) {
    throw new Error(`Fixture ${filename} indisponível (${response.status})`);
  }
  return response.json();
}

async function ensureMockInitialized() {
  if (mockDb.initialized) return;
  if (mockDb.initPromise) return mockDb.initPromise;

  mockDb.initPromise = (async () => {
    let apps = structuredClone(FALLBACK_APPLICATIONS);
    let checklist = structuredClone(FALLBACK_CHECKLIST);
    let answers = structuredClone(FALLBACK_ANSWERS);
    let findings = structuredClone(FALLBACK_FINDINGS);

    if (location.protocol !== 'file:') {
      try {
        [apps, checklist, answers, findings] = await Promise.all([
          fetchContractJson('applications.json'),
          fetchContractJson('checklist.json'),
          fetchContractJson('answers.json'),
          fetchContractJson('findings.json'),
        ]);
      } catch {
        // Mantém fallback idêntico ao contrato se ../contracts/ não estiver acessível
      }
    }

    mockDb.apps = apps;
    mockDb.checklist = checklist;
    mockDb.answersByApp = {};
    mockDb.findingsByApp = {};

    for (const answer of answers) {
      const appAnswers = (mockDb.answersByApp[answer.app_id] ??= {});
      appAnswers[answer.item_id] = answer;
    }
    for (const finding of findings) {
      const appFindings = (mockDb.findingsByApp[finding.app_id] ??= []);
      appFindings.push(finding);
    }

    mockDb.nextAppId = Math.max(0, ...apps.map(a => a.id)) + 1;
    mockDb.nextFindingId = Math.max(0, ...findings.map(f => f.id)) + 1;
    mockDb.initialized = true;
  })();

  return mockDb.initPromise;
}

function buildFindingDescription(item, evidencia) {
  const cleanEvidence = (evidencia || '').trim();
  if (cleanEvidence) {
    return `${item.pergunta} Evidência: ${cleanEvidence}`;
  }
  return item.pergunta;
}

function upsertMockAnswers(appId, incomingAnswers) {
  const appAnswers = (mockDb.answersByApp[appId] ??= {});
  const appFindings = (mockDb.findingsByApp[appId] ??= []);
  const checklistById = Object.fromEntries(mockDb.checklist.map(item => [item.id, item]));

  for (const raw of incomingAnswers) {
    const normalized = {
      app_id: appId,
      item_id: raw.item_id,
      resposta: raw.resposta,
      origem: raw.origem || 'manual',
      evidencia: (raw.evidencia || '').trim(),
    };
    appAnswers[normalized.item_id] = normalized;

    const item = checklistById[normalized.item_id];
    const existing = appFindings.find(f => f.item_id === normalized.item_id);

    if (normalized.resposta === 'falha' && item) {
      if (!existing) {
        appFindings.push({
          id: mockDb.nextFindingId++,
          app_id: appId,
          item_id: item.id,
          titulo: item.pergunta,
          descricao: buildFindingDescription(item, normalized.evidencia),
          severidade: item.severidade_base,
          prioridade: DEFAULT_PRIORITY_BY_SEVERITY[item.severidade_base] || 3,
          status: 'aberto',
          recomendacao: item.recomendacao,
        });
      } else {
        existing.descricao = buildFindingDescription(item, normalized.evidencia);
        if (existing.status === 'corrigido') {
          existing.status = 'aberto';
        }
      }
    } else if (normalized.resposta === 'ok' && existing) {
      existing.status = 'corrigido';
    }
  }

  return Object.values(appAnswers);
}

function buildMockSummary(appId) {
  const findings = mockDb.findingsByApp[appId] || [];
  const answers = Object.values(mockDb.answersByApp[appId] || {});
  const categoryByItem = Object.fromEntries(
    mockDb.checklist.map(item => [item.id, item.categoria])
  );

  const porSeveridade = { critica: 0, alta: 0, media: 0, baixa: 0 };
  const porStatus = { aberto: 0, em_correcao: 0, corrigido: 0 };

  for (const finding of findings) {
    if (finding.severidade in porSeveridade) {
      porSeveridade[finding.severidade] += 1;
    }
    if (finding.status in porStatus) {
      porStatus[finding.status] += 1;
    }
  }

  const porCategoria = {};
  let totalItensAvaliados = 0;
  let percentualAtendido = 0.0;

  if (answers.length > 0) {
    const evaluated = answers.filter(a => a.resposta !== 'nao_se_aplica');
    totalItensAvaliados = evaluated.length;
    const okCount = evaluated.filter(a => a.resposta === 'ok').length;
    percentualAtendido =
      totalItensAvaliados > 0
        ? Math.round((okCount / totalItensAvaliados) * 1000) / 10
        : 0.0;

    for (const answer of answers) {
      const category = categoryByItem[answer.item_id] || 'Geral';
      const counts = (porCategoria[category] ??= {
        ok: 0,
        falha: 0,
        nao_se_aplica: 0,
        nao_verificado: 0,
      });
      if (answer.resposta in counts) {
        counts[answer.resposta] += 1;
      }
    }
  } else {
    totalItensAvaliados = findings.length;
    percentualAtendido =
      findings.length > 0
        ? Math.round((porStatus.corrigido / findings.length) * 1000) / 10
        : 0.0;

    for (const finding of findings) {
      const category = categoryByItem[finding.item_id] || 'Geral';
      const counts = (porCategoria[category] ??= {
        ok: 0,
        falha: 0,
        nao_se_aplica: 0,
        nao_verificado: 0,
      });
      if (finding.status === 'corrigido') {
        counts.ok += 1;
      } else {
        counts.falha += 1;
      }
    }
  }

  return {
    app_id: appId,
    percentual_atendido: percentualAtendido,
    total_itens_avaliados: totalItensAvaliados,
    total_achados: findings.length,
    por_severidade: porSeveridade,
    por_status: porStatus,
    por_categoria: porCategoria,
  };
}

function buildMockScanResults(appId) {
  const candidates = [
    {
      app_id: appId,
      item_id: 'HDR-01',
      resposta: 'falha',
      origem: 'scanner',
      evidencia: 'Header Content-Security-Policy ausente na resposta de GET /.',
    },
    {
      app_id: appId,
      item_id: 'HDR-02',
      resposta: 'falha',
      origem: 'scanner',
      evidencia: 'Header X-Frame-Options ausente na resposta de GET /.',
    },
  ];
  const knownIds = new Set(mockDb.checklist.map(item => item.id));
  return candidates.filter(result => knownIds.has(result.item_id));
}

async function handleMockRequest(method, path, body) {
  await ensureMockInitialized();

  if (path === '/api/apps') {
    if (method === 'POST') {
      const created = {
        id: mockDb.nextAppId++,
        nome: (body.nome || '').trim(),
        url: (body.url || '').trim(),
        descricao: (body.descricao || '').trim(),
        stack: (body.stack || '').trim(),
        criada_em: new Date().toISOString(),
      };
      mockDb.apps.push(created);
      return created;
    }
    return mockDb.apps;
  }

  if (path === '/api/checklist' && method === 'GET') {
    return mockDb.checklist;
  }

  const findingMatch = path.match(/^\/api\/apps\/(\d+)\/findings\/(\d+)$/);
  if (findingMatch && method === 'PATCH') {
    const appId = Number(findingMatch[1]);
    const findingId = Number(findingMatch[2]);
    const finding = (mockDb.findingsByApp[appId] || []).find(f => f.id === findingId);
    if (!finding) {
      throw new Error(`Achado com id=${findingId} não encontrado.`);
    }
    finding.status = body.status;
    return finding;
  }

  const appResourceMatch = path.match(/^\/api\/apps\/(\d+)\/(\w+)$/);
  if (appResourceMatch) {
    const appId = Number(appResourceMatch[1]);
    const resource = appResourceMatch[2];
    const appExists = mockDb.apps.some(app => app.id === appId);
    if (!appExists) {
      throw new Error(`Aplicação com id=${appId} não encontrada.`);
    }

    if (resource === 'answers') {
      if (method === 'PUT') return upsertMockAnswers(appId, body);
      return Object.values(mockDb.answersByApp[appId] || {});
    }
    if (resource === 'findings' && method === 'GET') {
      return mockDb.findingsByApp[appId] || [];
    }
    if (resource === 'summary' && method === 'GET') {
      return buildMockSummary(appId);
    }
    if (resource === 'scan' && method === 'POST') {
      return buildMockScanResults(appId);
    }
  }

  throw new Error(`Rota não simulada: ${method} ${path}`);
}
