# cofre

Segredos fora do contexto da IA. Para quem programa com Claude Code ou Codex e não quer que keys, senhas e tokens entrem na conversa, nos transcripts ou nos logs.

A IA trabalha só com **nomes**. Quando precisa de uma key, um painel abre ao lado do agente, você cola o valor (que não aparece na tela) e ele vai direto para um cofre cifrado. O `.env` fica só com referências, os programas recebem os valores na hora de rodar, a saída volta mascarada, e o deploy envia os segredos ao servidor por `ssh` sem passar pela IA.

> **O que o cofre garante e o que não garante** está em [SECURITY.md](SECURITY.md). Resumo: protege contra vazamento acidental, que é o caso comum no vibecoding. **Não** protege contra um agente deliberadamente malicioso rodando como o seu usuário.

## Instalar

Precisa do Go 1.26 ou mais novo:

```
go install github.com/RubsNeto/cofre/cmd/cofre@latest
cofre setup
```

Ou, a partir do código: `go build -o cofre.exe ./cmd/cofre` e depois `./cofre.exe setup`.

O `setup`:
- copia o binário para `%LOCALAPPDATA%\Programs\cofre` (Windows) ou `~/.local/bin` e põe no PATH;
- cria o cofre cifrado (chave-mestra no Gerenciador de Credenciais do Windows, Keychain do macOS ou Secret Service do Linux);
- registra o servidor MCP e os hooks no **Claude Code** (`~/.claude/settings.json`) e no **Codex** (`~/.codex/config.toml` e `~/.codex/hooks.json`), com backup de cada arquivo antes de editar e sem tocar no resto da sua configuração.

Depois reinicie os agentes. No Codex, aprove os hooks do cofre uma vez em `/hooks`. Para desfazer: `cofre setup --uninstall` (os segredos continuam no cofre). Para conferir: `cofre doctor`.

## Usar

Peça normalmente: *"configure a API do GPT"*. A IA chama `request_secret`, e o painel abre:

```
  🔐 cofre · pedido de segredo
  ──────────────────────────────────
  Projeto  meu-app
  Nome     OPENAI_API_KEY
  Motivo   chamar a API do GPT

  Cole o valor e aperte Enter.  Esc cancela.
  › ••••••••••••••••••••••••••••••••…  (164 caracteres)
```

- **Esc** cancela e deixa você escrever uma mensagem para a IA ("use a key de teste", "pule esta etapa"). Mensagens que parecem uma key são recusadas.
- Se você interromper o agente enquanto o painel está aberto, ele fecha sozinho.
- No Windows Terminal o painel divide a janela atual; no tmux, divide o painel; fora disso, abre uma janela nova.

A IA escreve `OPENAI_API_KEY=cofre://OPENAI_API_KEY` no `.env` e roda o programa com `cofre run -- npm run dev`. No Codex, cujo sandbox não alcança o cofre do sistema, ela usa a ferramenta `run_with_secrets`.

Comandos para você:

| Comando | O que faz |
|---|---|
| `cofre set NOME` | guarda um valor digitando no terminal (`--target prod`, `--global`, `--file chave.pem`) |
| `cofre list` | nomes e datas, nunca valores |
| `cofre import .env` | move os valores reais para o cofre e deixa só referências |
| `cofre run -- CMD` | roda com os segredos injetados e a saída mascarada |
| `cofre mask -- CMD` | só mascara a saída (`ssh`, `docker logs`) |
| `cofre backup ARQ` / `restore ARQ` | backup cifrado com senha |

## Deploy

Crie `.cofre.toml` na raiz do projeto. Ele não tem valores e pode ir para o git:

```toml
[deploy.prod]
host = "vps1"                  # alias do ~/.ssh/config ou usuario@host
path = "/opt/app/.env"         # grava com permissão 600, de forma atômica
after = "docker service update --force app_web"   # opcional; saída nunca é mostrada

[deploy.secrets]
host = "vps1"
mode = "swarm"                 # cria docker secrets versionados
prefix = "app"
service = "app_web"            # opcional: troca os secrets no serviço
```

- `cofre push prod`, ou a ferramenta `push_secrets`, envia as referências do `.env` e os segredos guardados para o destino.
- **O primeiro envio para um destino abre o painel pedindo confirmação.** Qualquer mudança em host, caminho, nomes ou `after` pede de novo.
- Por padrão o arquivo do servidor é **mesclado**: variáveis que só existem lá ficam. A versão anterior vai para `.env.cofre-prev`.
- Valores diferentes para produção: `cofre set DATABASE_URL --target prod`, ou `request_secret` com `target`.
- `cofre pull prod` importa o `.env` que já está no servidor, só as variáveis com cara de segredo, e informa as que pulou.
- O `ssh` usado é o do sistema, com as suas chaves e o seu `~/.ssh/config`, em modo `BatchMode`. A verificação de host nunca é desligada.
- Os valores viajam só pelo stdin do `ssh`: nunca em argumentos, arquivos temporários locais ou respostas para a IA.

## Como funciona

```
request_secret ─► painel (processo seu, fora do agente) ─► cofre cifrado (AES-256-GCM)
                                                              ▲ chave no cofre do sistema
.env: NOME=cofre://NOME ─► cofre run ─► injeta no processo filho ─► mascara stdout/stderr
hooks: mascaram a saída das ferramentas, negam `cat .env`/`printenv`, barram key colada no chat
push: valores só pelo stdin do ssh ─► servidor (600, atômico)
```

A máscara cobre o valor cru, hex, base64 (nos três alinhamentos), URL e JSON, além de formatos conhecidos (`sk-`, `ghp_`, `AKIA`, `$aact_`, JWT, chave PEM, senha em URL). Valores com menos de 8 caracteres não são mascarados.

## Desenvolvimento

```
go test ./...        # 9 pacotes, sem tocar no cofre real (keyring simulado)
go vet ./...
```

As provas que definiram o desenho estão em [docs/spikes.md](docs/spikes.md).
