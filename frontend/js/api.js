// Camada de acesso à API REST do AppHardener (Módulo P3 - Fase 3).
//
// Quando servido pelo FastAPI em http://127.0.0.1:8000 (mesma origem),
// API_BASE_URL permanece vazio (''). Para apontar para outra origem local,
// basta alterar esta constante.

const API_BASE_URL = '';

class ApiError extends Error {
  constructor(message, status = 0, path = '') {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.path = path;
  }
}

function buildQueryString(params = {}) {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue;
    search.set(key, String(value));
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : '';
}

function formatValidationLocation(loc) {
  if (!Array.isArray(loc) || loc.length === 0) return '';
  const cleaned = ['body', 'query', 'path'].includes(loc[0]) ? loc.slice(1) : loc;
  return cleaned.filter(part => part !== undefined && part !== null).join('.');
}

async function extractErrorMessage(response, path) {
  try {
    const contentType = response.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      const payload = await response.json();
      if (typeof payload.detail === 'string' && payload.detail.trim()) {
        return payload.detail.trim();
      }
      if (Array.isArray(payload.detail) && payload.detail.length > 0) {
        return payload.detail
          .map(err => {
            const field = formatValidationLocation(err.loc);
            return field ? `${field}: ${err.msg}` : err.msg;
          })
          .join('; ');
      }
    }
  } catch {
    // Fallback para mensagens padrão por status HTTP
  }

  if (response.status === 404) {
    return `Recurso não encontrado em ${path}.`;
  }
  if (response.status === 422) {
    return 'Dados inválidos enviados para a API. Verifique os campos informados.';
  }
  if (response.status === 502) {
    return 'Não foi possível alcançar a URL alvo durante a verificação passiva.';
  }
  if (response.status === 504) {
    return 'Tempo limite excedido ao consultar a URL alvo.';
  }
  return `Erro HTTP ${response.status} em ${path}.`;
}

async function apiRequest(method, path, body) {
  if (location.protocol === 'file:' && !API_BASE_URL) {
    throw new ApiError(
      'Esta interface deve ser acessada pela API local do AppHardener. ' +
        'Execute "uvicorn backend.main:app --host 127.0.0.1 --port 8000 --no-server-header" (ou "python -m backend.main") e abra http://127.0.0.1:8000.',
      0,
      path
    );
  }

  const options = {
    method,
    cache: 'no-store',
    headers: { Accept: 'application/json' },
  };
  if (body !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }

  let response;
  try {
    response = await fetch(API_BASE_URL + path, options);
  } catch {
    throw new ApiError(
      'Não foi possível conectar à API local do AppHardener. ' +
        'Verifique se o servidor FastAPI está em execução em http://127.0.0.1:8000.',
      0,
      path
    );
  }

  if (!response.ok) {
    const message = await extractErrorMessage(response, path);
    throw new ApiError(message, response.status, path);
  }

  if (response.status === 204) {
    return null;
  }

  return response.json();
}

const api = {
  checkHealth() {
    return apiRequest('GET', '/health');
  },

  listApps() {
    return apiRequest('GET', '/api/apps');
  },

  getApp(appId) {
    return apiRequest('GET', `/api/apps/${encodeURIComponent(appId)}`);
  },

  createApp(payload) {
    return apiRequest('POST', '/api/apps', payload);
  },

  updateApp(appId, payload) {
    return apiRequest('PATCH', `/api/apps/${encodeURIComponent(appId)}`, payload);
  },

  deleteApp(appId) {
    return apiRequest('DELETE', `/api/apps/${encodeURIComponent(appId)}`);
  },

  getChecklist(categoria) {
    return apiRequest('GET', `/api/checklist${buildQueryString({ categoria })}`);
  },

  getAnswers(appId) {
    return apiRequest('GET', `/api/apps/${encodeURIComponent(appId)}/answers`);
  },

  saveAnswers(appId, answers) {
    return apiRequest('PUT', `/api/apps/${encodeURIComponent(appId)}/answers`, answers);
  },

  listFindings(appId, filters = {}) {
    const query = buildQueryString({
      severidade: filters.severidade,
      status: filters.status,
      categoria: filters.categoria,
      item_id: filters.item_id,
    });
    return apiRequest('GET', `/api/apps/${encodeURIComponent(appId)}/findings${query}`);
  },

  createFinding(appId, payload) {
    return apiRequest('POST', `/api/apps/${encodeURIComponent(appId)}/findings`, payload);
  },

  updateFindingStatus(appId, findingId, status) {
    return apiRequest(
      'PATCH',
      `/api/apps/${encodeURIComponent(appId)}/findings/${encodeURIComponent(findingId)}`,
      { status }
    );
  },

  deleteFinding(appId, findingId) {
    return apiRequest(
      'DELETE',
      `/api/apps/${encodeURIComponent(appId)}/findings/${encodeURIComponent(findingId)}`
    );
  },

  getFindingHistory(appId, findingId) {
    return apiRequest(
      'GET',
      `/api/apps/${encodeURIComponent(appId)}/findings/${encodeURIComponent(findingId)}/history`
    );
  },

  runScan(appId, { persist = false } = {}) {
    const query = persist ? '?persist=true' : '';
    return apiRequest('POST', `/api/apps/${encodeURIComponent(appId)}/scan${query}`);
  },

  getSummary(appId) {
    return apiRequest('GET', `/api/apps/${encodeURIComponent(appId)}/summary`);
  },
};
