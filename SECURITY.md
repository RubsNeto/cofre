# Modelo de ameaça do cofre

## O que o cofre garante

Em uso normal, e quando a IA erra sem querer, **o valor de um segredo não chega**:

- ao contexto do modelo (o que é enviado ao provedor da IA);
- aos transcripts e sessões gravados em disco pelo Claude Code e pelo Codex;
- aos arquivos do projeto e ao git (o `.env` guarda só referências `cofre://`);
- à resposta de nenhuma ferramenta do cofre (MCP e CLI devolvem nomes, nunca valores);
- à linha de comando do `ssh` no deploy (os valores vão pelo stdin).

Verificado com canários aleatórios nos dois agentes: comando que imprime o segredo e falha, ferramenta MCP, leitura de `.env` real negada. Zero ocorrências em transcripts, sessões, históricos e logs de debug (detalhes em `docs/spikes.md`).

## O que o cofre não garante

- **Agente malicioso ou manipulado** (prompt injection vinda de um site, README ou issue). Ele roda como o seu usuário, e qualquer processo desse usuário consegue ler o cofre do sistema. A máscara pode ser contornada de propósito: inverter, fatiar ou codificar o valor de outro jeito, ou mandá-lo pela rede.
- **Uso indevido de uma key que o agente pode usar.** Se o programa roda com a key, o agente pode gastar créditos ou apagar dados com ela.
- **Segredos que você colou no chat antes do cofre**, ou que ficaram em arquivos de histórico, backups e no OneDrive. O hook barra uma key colada no chat, mas o texto pode ficar no histórico local do agente: rotacione essa key.
- **Comandos fora do cofre que imprimem segredos que o cofre não conhece.** Os hooks negam os casos óbvios (`cat .env`, `printenv`, `ssh … cat`, `docker inspect`), mas um script Python ou Node que leia um arquivo passa. No Claude Code, quando o comando falha, o hook de saída não consegue mascarar; só o `cofre run` e o `cofre mask` mascaram na fonte.
- **Valores curtos** (menos de 8 caracteres) não são mascarados.

## Detalhes por plataforma

- **Windows:** o Claude Code roda comandos sem sandbox. As regras de negação valem só para os comandos que os hooks reconhecem.
- **Sandbox `elevated` do Codex (Windows):**
  - Os comandos rodam como outro usuário (`CodexSandboxOffline`), que não alcança o cofre do sistema nem executa o binário instalado. Por isso, no Codex, o que envolve valores passa pela ferramenta MCP `run_with_secrets`, que roda fora do sandbox com a sua aprovação.
  - Esse usuário **pode modificar** `%LOCALAPPDATA%\cofre`, porque o Codex concede essa permissão em `AppData\Local`. Ele não consegue ler os segredos (sem a chave, o arquivo é inútil e qualquer adulteração é detectada pelo GCM), mas consegue apagar o arquivo. **Faça `cofre backup`.**
  - Durante os testes observamos um problema no sandbox do próprio Codex 0.169.0 no Windows, comunicado em particular à OpenAI. O cofre não depende desse comportamento.

## Reportar uma vulnerabilidade

Abra uma issue privada ("security advisory") no repositório. Não publique detalhes de exploração antes da correção.
