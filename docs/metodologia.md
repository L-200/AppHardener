# Metodologia de avaliação, checklist e priorização do AppHardener

Documentação técnica da metodologia de diagnóstico, critérios de seleção do checklist, mapeamento OWASP/CWE e justificativa do modelo de severidade e prioridade do **AppHardener** (Projeto Integrador, Trilha 1, ICC330, UFAM), consolidada na Fase 4 pelo módulo de checklist e severidade (P2).

> Para instruções de execução e visão geral do projeto, consulte [`README.md`](../README.md). Para o guia passo a passo de uso da ferramenta, consulte [`docs/manual-de-uso.md`](./manual-de-uso.md). Para a arquitetura de software e persistência, consulte [`docs/arquitetura.md`](./arquitetura.md). Para a interface Python do motor, consulte [`engine/README.md`](../engine/README.md).

---

## 1. Critérios de elaboração do checklist

O checklist do AppHardener ([`engine/checklist.yaml`](../engine/checklist.yaml)) foi estruturado para atender equipes pequenas de desenvolvimento, laboratórios acadêmicos e projetos em evolução que precisam de um processo simples, explicável e acionável de diagnóstico e *hardening* de aplicações web.

### 1.1 Alinhamento ao enunciado e às disciplinas do módulo

Os **39 controles** foram organizados em **9 categorias** derivadas diretamente dos exemplos de elementos analisáveis previstos no enunciado da Trilha 1 e das três disciplinas do módulo:

| Categoria | IDs | Qtd. | Disciplinas predominantes | Escopo principal dos controles |
| :--- | :--- | :-: | :--- | :--- |
| Autenticação | `AUTH-01` a `AUTH-05` | 5 | Aplicações Web e Código Seguro | Hashing forte de senhas, proteção contra força bruta, flags de cookies de sessão, ciclo de vida de sessões/JWT, política de senhas e MFA |
| Autorização | `AUTHZ-01` a `AUTHZ-04` | 4 | Aplicações Web e Código Seguro | *Deny by default* no servidor, prevenção de IDOR/BOLA, menor privilégio e proteção contra *mass assignment*, controle de funções administrativas (BFLA) |
| Credenciais e segredos | `SEC-01` a `SEC-04` | 4 | Código Seguro | Remoção de segredos hardcoded, eliminação de contas padrão, proteção de `.env`/chaves com `.gitignore` e `gitleaks`, entropia e rotação de chaves |
| Validação de entrada | `VAL-01` a `VAL-07` | 7 | Aplicações Web e Código Seguro | Prevenção de SQL Injection, XSS, validação server-side e CSRF, Command Injection, Path Traversal/uploads, SSRF/Open Redirect e desserialização segura |
| Headers de segurança | `HDR-01` a `HDR-06` | 6 | Aplicações Web | `Content-Security-Policy`, `X-Frame-Options`, `Strict-Transport-Security`, `X-Content-Type-Options`, `Referrer-Policy` e `Permissions-Policy` |
| Exposição de endpoints | `EXP-01` a `EXP-03` | 3 | Segurança de Redes e Aplicações Web | Bloqueio de `.git`, `.env`, backups e bancos SQLite, restrição de `/admin` e docs interativas (`/docs`, `/redoc`, `/openapi.json`), remoção de listagem de diretórios e modo debug |
| Mensagens de erro | `ERR-01` a `ERR-03` | 3 | Código Seguro e Aplicações Web | Desativação de debug e ocultação de *stack traces*, prevenção de enumeração de usuários no login e registro estruturado de eventos de segurança |
| Dados sensíveis | `DATA-01` a `DATA-03` | 3 | Código Seguro e Aplicações Web | Transporte via HTTPS/TLS com redirecionamento, minimização de exposição em respostas/logs (`Cache-Control: no-store`) e proteção de dados em repouso e backups |
| Superfície de rede | `NET-01` a `NET-04` | 4 | Segurança de Redes e Código Seguro | Supressão de banners HTTP (`Server`, `X-Powered-By`), bind mínimo (`127.0.0.1`) e CORS restritivo, verificação de dependências (SCA) e limites de payload/timeouts/execução sem privilégios |

### 1.2 Critérios de inclusão, exclusão e qualidade dos itens

Para manter o checklist enxuto (meta de 30 a 40 controles), auditável e viável em projetos reais de pequeno porte, cada item passou por cinco critérios de curadoria:

1. **Relevância prática e recorrência**: priorizar falhas clássicas e de alto impacto em aplicações web (como SQLi, XSS, quebra de controle de acesso, segredos no código e má configuração de segurança), evitando controles excessivamente nichados ou dependentes de infraestrutura corporativa complexa.
2. **Verificabilidade objetiva**: cada pergunta admite avaliação direta com evidência concreta, seja por inspeção manual de código/configuração (28 itens) ou com apoio automatizado do scanner HTTP passivo (11 itens: `HDR-01` a `HDR-05`, `AUTH-03`, `NET-01`, `DATA-01`, `EXP-01`, `EXP-02` e `ERR-01`).
3. **Orientação à correção (*hardening* guiado)**: todo item inclui uma recomendação estruturada em 3 a 4 passos numerados contendo (a) a ação técnica principal de correção, (b) boas práticas complementares e (c) uma forma objetiva de verificar se o controle foi efetivamente atendido.
4. **Rastreabilidade padronizada**: cada controle possui identificador estável (`PREFIXO-NN`), mapeamento explícito para **OWASP Top 10:2021** e **CWE**, além de compatibilidade garantida com os fixtures de contrato em [`contracts/checklist.json`](../contracts/checklist.json).
5. **Segurança e integridade estrutural**: o carregador [`engine/loader.py`](../engine/loader.py) utiliza exclusivamente `yaml.safe_load`, impede IDs duplicados ou fora do padrão, valida enums (`severidade_base`, `impacto`, `esforco`) e garante que todos os textos respeitem os limites do contrato Pydantic da API.

### 1.3 Semântica das respostas e regras de avaliação

O motor [`engine/scoring.py`](../engine/scoring.py) recebe respostas no formato `Answer` (`contracts/answers.json`) e aplica regras determinísticas:

- **`ok`**: controle atendido; não gera achado e encerra achado anterior vinculado ao item.
- **`falha`**: controle ausente ou inadequado; gera um achado com `status = "aberto"`, severidade base do controle, prioridade calculada e descrição combinada com a evidência informada.
- **`nao_se_aplica`**: controle fora do contexto da aplicação (por exemplo, `VAL-05` em sistemas sem upload de arquivos); não gera achado e é excluído do denominador de `percentual_atendido`.
- **`nao_verificado`**: controle ainda pendente de inspeção; não gera achado, mas entra no denominador de itens avaliáveis para evitar inflar artificialmente o percentual de conformidade.

Caso o lote contenha múltiplas respostas para o mesmo `(app_id, item_id)`, prevalece sempre a última ocorrência. Evidências são higienizadas (remoção de caracteres de controle, normalização de espaços e remoção de prefixo `"Evidência:"` duplicado) e limitadas a 2000 caracteres.

---

## 2. Mapeamento para OWASP Top 10:2021 e CWE

O checklist cobre todos os **10 grupos do OWASP Top 10:2021** (`A01:2021` a `A10:2021`), com cada item associado também a uma fraqueza específica do catálogo **CWE (Common Weakness Enumeration)**.

### 2.1 Cobertura consolidada por grupo OWASP Top 10:2021

| Grupo OWASP Top 10:2021 | Qtd. | Itens mapeados | CWEs cobertas | Justificativa da cobertura |
| :--- | :-: | :--- | :--- | :--- |
| **A01:2021** (Broken Access Control) | 5 | `AUTHZ-01`, `AUTHZ-02`, `AUTHZ-03`, `AUTHZ-04`, `VAL-05` | CWE-862, CWE-639, CWE-269, CWE-285, CWE-22 | Cobre falha de autorização ausente, IDOR/BOLA, escalação de privilégio, BFLA e *path traversal* |
| **A02:2021** (Cryptographic Failures) | 6 | `SEC-01`, `SEC-03`, `SEC-04`, `DATA-01`, `DATA-02`, `DATA-03` | CWE-798, CWE-312, CWE-321, CWE-319, CWE-359, CWE-311 | Trata segredos expostos, entropia de chaves, proteção em trânsito (HTTPS/TLS) e em repouso |
| **A03:2021** (Injection) | 4 | `VAL-01`, `VAL-02`, `VAL-03`, `VAL-04` | CWE-89, CWE-79, CWE-20, CWE-78 | Cobre as injeções mais críticas em web: SQLi, XSS, validação genérica de entrada e Command Injection |
| **A04:2021** (Insecure Design) | 1 | `NET-04` | CWE-770 | Controla alocação de recursos sem limites (payloads, timeouts, rate limiting e privilégio mínimo de execução) |
| **A05:2021** (Security Misconfiguration) | 12 | `HDR-01` a `HDR-06`, `EXP-01` a `EXP-03`, `ERR-01`, `NET-01`, `NET-02` | CWE-693, CWE-1021, CWE-523, CWE-16, CWE-200, CWE-538, CWE-548, CWE-209, CWE-942 | Maior densidade intencional: concentra controles de *hardening* de configuração, muitos verificáveis passivamente pelo scanner |
| **A06:2021** (Vulnerable and Outdated Components) | 1 | `NET-03` | CWE-1104 | Endereça gestão de dependências de terceiros, fixação de versões e auditoria SCA (`pip-audit`) |
| **A07:2021** (Identification and Authentication Failures) | 7 | `AUTH-01` a `AUTH-05`, `SEC-02`, `ERR-02` | CWE-916, CWE-307, CWE-614, CWE-384, CWE-521, CWE-1188, CWE-204 | Cobre armazenamento de senhas, força bruta, cookies, sessões, credenciais padrão e enumeração de contas |
| **A08:2021** (Software and Data Integrity Failures) | 1 | `VAL-07` | CWE-502 | Prevê bloqueio de desserialização insegura (`pickle`, `yaml.load`) e integridade de dados serializados |
| **A09:2021** (Security Logging and Monitoring Failures) | 1 | `ERR-03` | CWE-778 | Garante visibilidade mínima de eventos de segurança (falhas de login, 403 e erros) sem vazar dados sensíveis |
| **A10:2021** (Server-Side Request Forgery) | 1 | `VAL-06` | CWE-918 | Mitiga SSRF e redirecionamentos abertos em requisições originadas pelo servidor |

A distribuição reflete o foco da Trilha 1 em **diagnóstico e fortalecimento (*hardening*)**: quase metade dos controles concentra-se em má configuração (`A05:2021`), autenticação (`A07:2021`) e proteção de segredos/dados (`A02:2021`), complementada por cobertura consistente de controle de acesso (`A01:2021`), injeções (`A03:2021`) e pelos demais grupos do OWASP Top 10:2021.

### 2.2 Matriz completa dos 39 controles

Na coluna **Origem**, `scanner + manual` indica os 11 itens que podem ser pré-preenchidos automaticamente por `scanner.run_checks(url)` e revisados manualmente; `manual` indica os 28 itens avaliados por revisão de código, configuração ou arquitetura.

| ID | Categoria | Referência OWASP / CWE | Origem | Severidade | Impacto | Esforço | Score | Prioridade |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :-: | :-: |
| `AUTH-01` | Autenticação | OWASP A07:2021 / CWE-916 | manual | alta | alto | medio | 9 | 2 |
| `AUTH-02` | Autenticação | OWASP A07:2021 / CWE-307 | manual | alta | alto | medio | 9 | 2 |
| `AUTH-03` | Autenticação | OWASP A07:2021 / CWE-614 | scanner + manual | alta | alto | baixo | 10 | 1 |
| `AUTH-04` | Autenticação | OWASP A07:2021 / CWE-384 | manual | alta | alto | medio | 9 | 2 |
| `AUTH-05` | Autenticação | OWASP A07:2021 / CWE-521 | manual | media | alto | medio | 7 | 2 |
| `AUTHZ-01` | Autorização | OWASP A01:2021 / CWE-862 | manual | critica | alto | medio | 11 | 1 |
| `AUTHZ-02` | Autorização | OWASP A01:2021 / CWE-639 | manual | alta | alto | medio | 9 | 2 |
| `AUTHZ-03` | Autorização | OWASP A01:2021 / CWE-269 | manual | alta | medio | medio | 8 | 2 |
| `AUTHZ-04` | Autorização | OWASP A01:2021 / CWE-285 | manual | alta | alto | medio | 9 | 2 |
| `SEC-01` | Credenciais e Segredos | OWASP A02:2021 / CWE-798 | manual | critica | alto | baixo | 12 | 1 |
| `SEC-02` | Credenciais e Segredos | OWASP A07:2021 / CWE-1188 | manual | critica | alto | baixo | 12 | 1 |
| `SEC-03` | Credenciais e Segredos | OWASP A02:2021 / CWE-312 | manual | alta | alto | baixo | 10 | 1 |
| `SEC-04` | Credenciais e Segredos | OWASP A02:2021 / CWE-321 | manual | media | alto | medio | 7 | 2 |
| `VAL-01` | Validação de Entrada | OWASP A03:2021 / CWE-89 | manual | critica | alto | medio | 11 | 1 |
| `VAL-02` | Validação de Entrada | OWASP A03:2021 / CWE-79 | manual | alta | alto | medio | 9 | 2 |
| `VAL-03` | Validação de Entrada | OWASP A03:2021 / CWE-20 | manual | media | medio | medio | 6 | 3 |
| `VAL-04` | Validação de Entrada | OWASP A03:2021 / CWE-78 | manual | critica | alto | medio | 11 | 1 |
| `VAL-05` | Validação de Entrada | OWASP A01:2021 / CWE-22 | manual | alta | alto | medio | 9 | 2 |
| `VAL-06` | Validação de Entrada | OWASP A10:2021 / CWE-918 | manual | alta | alto | alto | 8 | 2 |
| `VAL-07` | Validação de Entrada | OWASP A08:2021 / CWE-502 | manual | alta | alto | medio | 9 | 2 |
| `HDR-01` | Headers de Segurança | OWASP A05:2021 / CWE-693 | scanner + manual | media | medio | baixo | 7 | 2 |
| `HDR-02` | Headers de Segurança | OWASP A05:2021 / CWE-1021 | scanner + manual | baixa | baixo | baixo | 4 | 3 |
| `HDR-03` | Headers de Segurança | OWASP A05:2021 / CWE-523 | scanner + manual | media | medio | baixo | 7 | 2 |
| `HDR-04` | Headers de Segurança | OWASP A05:2021 / CWE-16 | scanner + manual | baixa | baixo | baixo | 4 | 3 |
| `HDR-05` | Headers de Segurança | OWASP A05:2021 / CWE-200 | scanner + manual | baixa | baixo | baixo | 4 | 3 |
| `HDR-06` | Headers de Segurança | OWASP A05:2021 / CWE-693 | manual | baixa | baixo | medio | 3 | 4 |
| `EXP-01` | Exposição de Endpoints | OWASP A05:2021 / CWE-538 | scanner + manual | critica | alto | baixo | 12 | 1 |
| `EXP-02` | Exposição de Endpoints | OWASP A05:2021 / CWE-200 | scanner + manual | media | medio | baixo | 7 | 2 |
| `EXP-03` | Exposição de Endpoints | OWASP A05:2021 / CWE-548 | manual | media | medio | baixo | 7 | 2 |
| `ERR-01` | Mensagens de Erro | OWASP A05:2021 / CWE-209 | scanner + manual | media | medio | baixo | 7 | 2 |
| `ERR-02` | Mensagens de Erro | OWASP A07:2021 / CWE-204 | manual | baixa | baixo | medio | 3 | 4 |
| `ERR-03` | Mensagens de Erro | OWASP A09:2021 / CWE-778 | manual | media | medio | medio | 6 | 3 |
| `DATA-01` | Dados Sensíveis | OWASP A02:2021 / CWE-319 | scanner + manual | alta | alto | baixo | 10 | 1 |
| `DATA-02` | Dados Sensíveis | OWASP A02:2021 / CWE-359 | manual | alta | alto | medio | 9 | 2 |
| `DATA-03` | Dados Sensíveis | OWASP A02:2021 / CWE-311 | manual | alta | alto | alto | 8 | 2 |
| `NET-01` | Superfície de Rede | OWASP A05:2021 / CWE-200 | scanner + manual | baixa | baixo | baixo | 4 | 3 |
| `NET-02` | Superfície de Rede | OWASP A05:2021 / CWE-942 | manual | media | medio | baixo | 7 | 2 |
| `NET-03` | Superfície de Rede | OWASP A06:2021 / CWE-1104 | manual | alta | alto | medio | 9 | 2 |
| `NET-04` | Superfície de Rede | OWASP A04:2021 / CWE-770 | manual | media | medio | medio | 6 | 3 |

---

## 3. Justificativa do modelo de severidade e prioridade

Um erro recorrente em ferramentas simples de diagnóstico é confundir **severidade** com **prioridade de remediação**. O AppHardener separa esses dois conceitos para produzir uma fila de correção tecnicamente defensável e prática para equipes pequenas.

### 3.1 Critérios de classificação de severidade (4 níveis)

A severidade representa o risco intrínseco da falha caso seja explorada, inspirada nas faixas qualitativas do **CVSS** (confidencialidade, integridade, disponibilidade e facilidade de exploração) e na classificação de impacto da **OWASP**:

| Severidade | Peso | Critério adotado no AppHardener | Exemplos no checklist | Qtd. |
| :--- | :-: | :--- | :--- | :-: |
| **`critica`** | `4` | Permite comprometimento direto da aplicação, acesso irrestrito a dados/administração ou execução remota de código/comandos sem barreiras relevantes | `AUTHZ-01` (rotas sem autorização), `SEC-01` (segredos hardcoded), `SEC-02` (contas padrão), `VAL-01` (SQLi), `VAL-04` (Command Injection), `EXP-01` (`.git`/`.env` expostos) | 6 |
| **`alta`** | `3` | Exposição relevante de dados sensíveis, sequestro de sessão, execução de script no navegador, quebra parcial de isolamento ou abuso de credenciais | `AUTH-01` a `AUTH-04`, `AUTHZ-02` a `AUTHZ-04`, `SEC-03`, `VAL-02` (XSS), `VAL-05` a `VAL-07`, `DATA-01` a `DATA-03`, `NET-03` | 16 |
| **`media`** | `2` | Fragilidade de defesa em profundidade, redução de superfície de ataque ou exposição moderada que facilita ataques encadeados | `AUTH-05`, `SEC-04`, `VAL-03`, `HDR-01` (CSP), `HDR-03` (HSTS), `EXP-02`, `EXP-03`, `ERR-01`, `ERR-03`, `NET-02`, `NET-04` | 11 |
| **`baixa`** | `1` | Endurecimento complementar e boas práticas preventivas com baixo impacto isolado, mas recomendadas para maturidade de segurança | `HDR-02`, `HDR-04`, `HDR-05`, `HDR-06`, `ERR-02`, `NET-01` | 6 |

### 3.2 Fórmula composta de prioridade e justificativa dos pesos

Para transformar severidade em uma **ordem prática de correção** (`prioridade` de `1` a `4`), o motor [`engine/scoring.py`](../engine/scoring.py) combina três dimensões declaradas no checklist:

```text
score = (peso_severidade * 2) + peso_impacto + ajuste_esforco
```

- **`peso_severidade`** (fator `2x`): `critica = 4`, `alta = 3`, `media = 2`, `baixa = 1`. O multiplicador `2` garante que a severidade seja sempre o componente dominante da fórmula, evitando que esforço ou impacto invertam riscos fundamentalmente distintos.
- **`peso_impacto`**: `alto = 3`, `medio = 2`, `baixo = 1`. Refina o potencial dano técnico e de negócio dentro de uma mesma faixa de severidade.
- **`ajuste_esforco`**: `baixo = +1` (*quick win*), `medio = 0`, `alto = -1`. Incentiva correções rápidas de alto retorno (por exemplo, ativar flags de cookie em `AUTH-03` ou remover `.env` em `SEC-03`), ajudando equipes pequenas a reduzir a exposição rapidamente nas primeiras iterações de *hardening*.

A faixa teórica de `score` varia de `2` (`baixa` + `baixo` + `alto esforço`) até `12` (`critica` + `alto` + `baixo esforço`), mapeada para quatro níveis de prioridade:

| Faixa de score | Prioridade | Rótulo | Significado operacional | Qtd. no checklist |
| :---: | :---: | :--- | :--- | :-: |
| `score >= 10` | **1** | Imediata | Corrigir antes de expor ou publicar a aplicação (todas as falhas críticas e falhas altas de alto impacto com baixo esforço) | 9 |
| `7 <= score <= 9` | **2** | Alta | Corrigir no ciclo atual de desenvolvimento (falhas altas e médias com impacto alto ou *quick wins* de configuração) | 21 |
| `4 <= score <= 6` | **3** | Média | Planejar no curto prazo (controles médios de esforço moderado e *quick wins* de severidade baixa) | 7 |
| `score <= 3` | **4** | Baixa | Endurecimento contínuo e melhorias complementares | 2 |

No conjunto completo dos 39 controles, 16 itens possuem `esforco = "baixo"` (*quick wins*), o que permite à equipe alcançar ganhos rápidos de segurança logo na primeira rodada de correções (por exemplo, cabeçalhos HTTP, supressão de banners e bloqueio de arquivos sensíveis) sem perder o foco nas 9 prioridades imediatas.

### 3.3 Salvaguardas (*guardrails*) de segurança na priorização

Para evitar distorções indesejadas em combinações extremas de esforço e severidade, `assess_priority()` aplica salvaguardas explícitas após o cálculo da pontuação:

1. **Proteção de falhas críticas (`severidade_critica_prioridade_imediata`)**: qualquer item com `severidade == "critica"` e `impacto` `alto` ou `medio` é mantido em **Prioridade 1 (imediata)**, mesmo que tenha `esforco == "alto"` (que somaria `4*2 + 2 - 1 = 9`). Isso impede que a complexidade da correção adie uma falha crítica.
2. **Piso de falhas críticas (`severidade_critica_piso_alta`)**: mesmo em cenário hipotético de `severidade == "critica"`, `impacto == "baixo"` e `esforco == "alto"`, o achado nunca cai abaixo de **Prioridade 2 (alta)**.
3. **Teto de severidade baixa (`severidade_baixa_teto_media`)**: itens com `severidade == "baixa"` nunca são promovidos acima de **Prioridade 3 (média)**, evitando que ajustes cosméticos ou *quick wins* triviais disputem espaço com falhas altas ou críticas no topo da fila.

### 3.4 Critério determinístico de ordenação e auditabilidade

Quando múltiplos achados são gerados por `evaluate(answers)`, a fila final é ordenada de forma determinística por seis critérios sucessivos:

1. `prioridade` crescente (`1` → `4`).
2. `severidade` decrescente (`critica` → `alta` → `media` → `baixa`).
3. `score` composto decrescente (`12` → `2`).
4. **Origem confirmada passivamente**: achados com `origem == "scanner"` precedem achados `origem == "manual"`, pois representam exposição observada diretamente na resposta HTTP da aplicação-alvo.
5. **Menor esforço de correção**: `baixo` → `medio` → `alto`, destacando *quick wins* em caso de empate de risco.
6. `item_id` alfabético e `app_id` crescente, garantindo estabilidade total entre execuções e testes.

Além da ordenação, a função `assess_priority(severidade, impacto, esforco)` retorna um objeto estruturado (`PriorityAssessment`) com o detalhamento completo do cálculo, indicação de *quick win*, salvaguarda aplicada e justificativa textual pronta para auditoria. A função `get_checklist_stats()` expõe as estatísticas agregadas do catálogo para validação contínua nos testes automatizados.

### 3.5 Limitações conscientes do modelo

Alinhado ao escopo de protótipo educacional do Projeto Integrador, o modelo adota intencionalmente uma abordagem determinística e transparente em vez de um cálculo completo de CVSS v3.1/v4.0 ambiental:

- Não considera fatores dinâmicos de exposição externa (como firewall de borda, WAF, rede interna isolada ou criticidade regulatória específica da organização), cabendo ao avaliador usar `nao_se_aplica` e o campo de evidência para contextualizar o diagnóstico.
- A pontuação serve como ponto de partida objetivo para guiar equipes pequenas, não substituindo modelagem de ameaças formal ou análise de risco corporativa em sistemas de produção de grande porte.
