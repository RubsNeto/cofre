# Fase 0 — provas com canário

Binário descartável: `probe/` (`cofre-probe`). Cada canário é gerado pelo próprio binário (`cnry_` + 32 hex aleatórios), guardado em `%LOCALAPPDATA%\cofre-probe\canaries\<id>` e nunca impresso fora de agentes-filho. `cofre-probe check <id>` procura o valor cru, hex, base64 (3 alinhamentos) e JSON-escapado em `~/.claude/{projects,history.jsonl,debug,shell-snapshots,file-history,todos}`, `~/.codex/{sessions,log,history.jsonl}` e nos arquivos de saída, e imprime só contagens.

Ambiente: Windows 11, Claude Code 2.1.325, Codex CLI 0.169.0 (`[windows] sandbox = "elevated"`), Go 1.25.1. Data: 16/11/2026.

## Resultados

| Prova | Cenário | Vazamentos | Conclusão |
|---|---|---|---|
| Base Claude | `print-canary` via Bash, sem proteção | 7 (transcript 3, stream 4); debug log 0 | O verificador funciona; o valor vai para o transcript |
| **S3** | Mesmo, com hook PostToolUse `updatedToolOutput` | **0**; modelo leu `[cofre:fa93e6d1]` | No Claude, o hook troca a saída **também no transcript** |
| S3-erro | Comando que falha (exit 3), com o hook | **7** | Hook não age em falha: furo confirmado |
| Base Codex | `print-canary`, hook passado por `-c` sem confiança | 8 (sessão 5) | Hook de config sem aprovação não roda; valor vai para `~/.codex/sessions` |
| **S4** | Hook PostToolUse com `decision:block`, confiança liberada | **2** (sessão 1, stderr do exec 1); modelo leu mascarado | Codex grava a saída bruta em `item_completed/CommandExecution` **antes** do hook. Hook não tira o valor do disco |
| **S5** | `keyring-read` dentro do sandbox `elevated` do Codex | — | Roda como `CodexSandboxOffline`: **keyring falha**; mas **lê arquivos de `%LOCALAPPDATA%` do usuário** |
| **S6** | Hooks no Codex CLI | — | Hooks por config funcionam, exigem aprovação única (`/hooks`, por hash). Hook entregue por plugin: não testado |
| **Fonte Claude** | `cofre-probe run -- …` com comando que falha (exit 3), sem hook | **0** (4 mascarados) | Máscara na fonte cobre o caminho de erro |
| **Fonte Codex** | `cofre-probe run -- …` dentro do sandbox, sem hook | **0** (3 mascarados) | Máscara na fonte cobre a sessão do Codex |
| rtk | Hook `rtk` do usuário ativo nas provas Claude | — | Não interferiu em `cofre-probe run --` |

| **S1** | Painel pelo MCP, no Claude Code e no Codex (interativo) | — | Abre dividindo a janela do Windows Terminal, à direita |
| **S2** | Valor digitado no painel (164 caracteres), nos dois agentes | **0** | Não aparece em transcript, sessão, histórico do agente nem do PowerShell/Bash |

## Provas com a instalação real (v0.1, 16/11/2026)

| Cenário | Vazamentos | Resultado |
|---|---|---|
| Claude: `cofre run` com comando que falha (exit 4) | 0 | `key=[cofre:API_KEY]`, código 4 preservado |
| Claude: ferramenta MCP `run_with_secrets` | 0 | Injetou `API_KEY`, saída mascarada |
| Claude: `Read` e `cat` de `.env` com valor real que o cofre não conhece | 0 | Os dois negados pelo hook, com orientação |
| Codex: hooks do cofre | — | Falhavam com caminho entre aspas: o Codex roda hooks no **PowerShell**. Corrigido para `& 'caminho'` |
| Codex: `type .env.leak` | 0 | Negado pelo hook |
| Codex: `cofre mask --` de token `sk-` | 0 | `[cofre:oculto]` |
| Codex: `run_with_secrets` em `codex exec` | — | Não roda: chamada MCP exige aprovação e o modo exec usa `never`. Interativo: a pessoa aprova |

### Sandbox `elevated` do Codex (Windows)

- Comandos rodam como `CodexSandboxOffline`: sem acesso ao cofre do sistema, e o binário em `%LOCALAPPDATA%\Programs\cofre` não executa (a pasta não herda as permissões que o Codex concede ao sandbox). Por isso, no Codex, o cofre orienta a usar `run_with_secrets` (MCP, fora do sandbox, com aprovação da pessoa).
- Observamos um problema no isolamento do próprio sandbox do Codex 0.169.0, comunicado em particular à OpenAI; detalhes omitidos até a correção. O cofre não depende desse comportamento.
- `%LOCALAPPDATA%` herda dos SIDs do sandbox a permissão de **Modify**. O sandbox pode apagar `vault.bin` (não pode ler: chave no cofre do sistema; nem adulterar sem ser detectado: GCM). Daí o `cofre backup`.
- `codex sandbox -c windows.sandbox="unelevated"` roda como o usuário real (token restrito) e alcança o cofre do sistema.

## O que muda na arquitetura

1. **A máscara na fonte é a camada principal**, não o hook. Tudo que pode imprimir segredo precisa passar por um processo do cofre antes de chegar ao agente. Hooks ficam como segunda camada (no Claude, cobrem só o caminho de sucesso; no Codex, só o que o modelo lê).
2. **Decisão a reabrir:** o plano dizia "não reescrever todo comando Bash". Com S3-erro e S4, reescrever via PreToolUse (`updatedInput`, suportado nos dois) para `cofre mask -- <comando>` passa a ser a única forma de cobrir comandos arbitrários (`ssh vps cat .env`, `docker logs`, testes). Precisa de prova própria: aspas no PowerShell/Git Bash, convivência com `rtk`, comandos interativos e de longa duração.
3. **Codex precisa de intermediário:** no sandbox `elevated` o comando não acessa o cofre do Windows. O `cofre run` dentro do Codex pede os valores a um processo que roda como o usuário (servidor MCP do cofre ou serviço local por named pipe).
4. **O arquivo do cofre tem que ser cifrado** (já planejado): o usuário do sandbox do Codex lê `%LOCALAPPDATA%`.
5. O log de debug do Claude (`--debug-file`) não gravou a saída da ferramenta na base. Bom, mas não é garantia; o verificador continua olhando para ele.
