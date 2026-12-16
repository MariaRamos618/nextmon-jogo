# Nextmon — pacote de publicação no Render

Jogo de fã, sem fins lucrativos. Este repositório é o pacote pronto
para sair um link HTTPS jogável no Chrome e instalável como PWA.
Passo a passo simples: veja `LEIA-ME-PRIMEIRO.txt`.

## Arquitetura

- Arquivos soltos, sem pastas (pacote celular, pra enviar de uma vez
  pelo GitHub no celular): cliente do jogo já compilado (lobby,
  mundo 3D, PWA: `manifest.webmanifest`, `sw.js`, ícones). O servidor
  entende `/assets/...` e `/icons/...` mesmo com os arquivos soltos e
  só serve arquivos do jogo. Modo público ligado:
  cada aparelho/navegador tem uma chave aleatória própria e os
  próprios 3 mundos.
- `server.mjs` — servidor Node sem framework (só `pg`): serve o
  jogo e `POST /actions` no mesmo domínio, com cabeçalhos de
  segurança, `Cache-Control: no-store` nas ações e `/healthz`.
- `saveGuard.mjs` — validação anti-trapaça do save no
  servidor (espécies/itens reais, limites, cooldowns, Arceus só
  com ADM verificado no servidor).
- Postgres guarda: jogadores (só o hash da chave do aparelho),
  saves e backup anterior por jogador/mundo, trava do ADM,
  eventos de segurança, feedback (imagem conferida e guardada no
  banco) e limites anti-spam. As tabelas são criadas sozinhas na
  primeira subida.
- `render.yaml` — Blueprint: Web Service Free + Postgres Free,
  região Virginia, build `npm install --omit=dev`,
  start `node server.mjs`.

## Variáveis de ambiente (só no Render, nunca no Git)

| Nome | Origem |
|---|---|
| `DATABASE_URL` | `fromDatabase` (Blueprint) |
| `NEXTMON_PLAYER_KEY_PEPPER` | `generateValue` (nunca trocar depois) |
| `NEXTMON_ADM_PASSWORD` | digitada na publicação (`sync: false`) |
| `NODE_ENV=production`, `NEXTMON_PUBLIC_MODE=1` | fixas no Blueprint |

Alternativa avançada: `NEXTMON_ADM_SALT_HEX` + `NEXTMON_ADM_HASH_HEX`
(PBKDF2-SHA256, `NEXTMON_ADM_ITERATIONS`) no lugar da senha.
Sem segredo do ADM configurado, o ADM fica fechado.
Em produção, sem `DATABASE_URL` ou sem pepper o servidor não sobe.

## Limites honestos

- Render Free: web dorme após 15 min sem acesso (acorda em ~1 min);
  Postgres Free expira em 30 dias (+14 de tolerância para upgrade
  pago, depois apaga). Exporte backups e decida antes do dia 30.
- Sem conta com e-mail/senha: a identidade é do aparelho/navegador.
  Limpar dados do navegador sem backup exportado = mundos novos.
- A batalha roda no cliente; o servidor confere/corrige o save,
  mas não é batalha autoritativa nem "anti-hack absoluto".
- Os mundos atuais do dono não estão neste pacote; o banco público
  começa vazio. Migração é por exportar/importar backup no jogo.

## Rodar local (teste)

```bash
npm install
NEXTMON_ADM_PASSWORD=<escolha-uma-senha-so-pro-teste-local> node server.mjs
# http://localhost:10000 — sem DATABASE_URL usa memória (some ao fechar)
```
