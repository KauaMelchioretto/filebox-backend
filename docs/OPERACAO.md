# Operação: 2FA, contas, backup e reversão

Procedimentos para o tvbox. Os comandos rodam em `~/filebox`, onde ficam `docker-compose.yml`, `.env`,
`dist/`, `data/` e `secrets/`. O funcionamento interno está em [ARCHITECTURE.md](ARCHITECTURE.md).

> **Três regras.** A chave de 2FA nunca fica junto do banco nem do backup dele. Com 2FA ativo em
> alguma conta, nunca volte a um binário anterior ao 2FA: ele aceita só a senha. Restaurar um backup
> traz de volta contas excluídas e códigos já usados.

## Variáveis

| Variável | Padrão | Efeito |
|---|---|---|
| `FILEBOX_MFA_KEYS_FILE` | vazio | Arquivo com as chaves, uma `versão:base64` por linha (`#` inicia comentário). |
| `FILEBOX_MFA_KEYS` | vazio | As mesmas chaves separadas por vírgula. Aparece em `docker inspect`; prefira o arquivo. Use só uma das duas. |
| `FILEBOX_MFA_ENROLLMENT` | `off` | Aceita configurar, trocar e concluir autenticadores. |
| `FILEBOX_MFA_REMINDERS` | `off` | Lembra as contas opcionais. Só aparece com `ENROLLMENT=on`. |
| `FILEBOX_MFA_REQUIRE_ADMIN` | `off` | Exige 2FA dos administradores. |
| `FILEBOX_MFA_REQUIRE_NEW_ACCOUNTS` | `off` | Na primeira vez em `on`, grava no banco o corte: toda conta criada depois exige 2FA. |

O processo se recusa a iniciar se uma política estiver ligada sem chave ou se a chave for inválida. As
duas exigências pedem `ENROLLMENT=on` para começar: a de contas novas, até o corte ser gravado; a de
administradores, até um administrador ativo ter o fator. Depois disso a matrícula pode ser pausada.

Um fator já ativo é exigido **sempre**, com qualquer combinação dessas variáveis.

## Chave de 2FA

Ela cifra os segredos dos autenticadores. Gere uma vez, fora do SQLite e do repositório:

```sh
sudo sh -c 'umask 077; mkdir -p secrets
  printf "1:%s\n" "$(openssl rand -base64 32)" > secrets/mfa-keys
  chown -R 65532:65532 secrets'
```

No `.env`: `FILEBOX_MFA_KEYS_FILE=/secrets/mfa-keys`. O deploy automático não copia o Compose: leve o
`docker-compose.yml` novo para a box (ele monta `./secrets` somente leitura) e rode
`sudo docker compose up -d`.

Guarde uma cópia em um cofre de senhas, longe do backup dos dados. **Sem a chave**, quem tem 2FA não
entra (`503 mfa_unavailable`), nem com código de reserva; quem não tem entra normalmente. Os documentos
continuam intactos e o acesso volta quando a chave volta. Não há outro caminho para reabrir essas contas.

### Rotação

1. Acrescente uma linha com a versão seguinte (`2:<base64>`) e **mantenha a anterior**.
2. Reinicie. O log mostra `second factors sealed with the current key`: a maior versão passa a valer e
   os fatores são cifrados de novo com ela.
3. Confira que só resta a versão nova: `SELECT key_version, count(*) FROM mfa_factors GROUP BY 1;`
4. Retire a linha antiga do servidor, mas arquive a chave enquanto existir backup feito com ela.

Nunca troque o valor de uma versão existente. Se algum fator usa essa versão, o início avisa no log
(`enrollment closed`) e pausa a configuração de autenticadores até a chave certa voltar. Após mexer no arquivo, teste um login com 2FA.
Se a chave **e** uma cópia do banco vazarem, a rotação não basta: peça que cada pessoa troque o autenticador.

## Backup

São três partes, e o conjunto só é consistente com o serviço parado (reiniciar desconecta todos):

```sh
sudo docker compose stop filebox
sudo tar -cf /caminho/externo/filebox-$(date +%F).tar data   # filebox.db, -wal, -shm e store/
sudo docker compose start filebox
```

| Parte | Onde guardar |
|---|---|
| `data/` (SQLite e blobs, sempre juntos) | Disco externo ou outra máquina |
| `secrets/mfa-keys`, com **todas** as versões | Cofre de senhas, separado de `data/` |
| `.env` | Com a chave, nunca com `data/`: contém a senha do administrador |

Não copie só o `filebox.db` com o serviço no ar: transações recentes podem estar apenas no `-wal`.

## Restauração

1. Desligue o acesso externo (`tailscale funnel --https=443 off`) e pare o serviço.
2. Mova o `data/` atual para outro nome. Não extraia por cima dele: um `-wal` alheio corrompe o banco.
3. Extraia o backup e confira o dono: `sudo chown -R 65532:65532 data`.
4. Garanta no arquivo de chaves todas as versões de `SELECT DISTINCT key_version FROM mfa_factors;`.
5. Use um binário compatível com o backup (veja [Reversão](#reversão)), suba e espere o `/readyz`.
6. **Antes de reabrir**, reconcilie o que mudou depois do backup:
   * exclua de novo as contas e os documentos excluídos e inative de novo as contas inativadas. Se o
     banco substituído ainda abrir, liste com
     `SELECT datetime(at/1000000000,'unixepoch'), action, target_user_id, target_document_id FROM admin_audit WHERE result='ok' ORDER BY at;`
     As exclusões feitas pelo próprio dono não estão nessa lista;
   * códigos de reserva usados voltam a valer: peça a quem tem 2FA que gere outros em **Conta**;
   * quem ativou ou trocou o 2FA depois do backup volta ao estado antigo e precisa refazê-lo;
   * senhas e chaves de recuperação trocadas depois do backup voltam às anteriores;
   * convites usados depois do backup voltam a valer: revogue-os;
   * se o backup for anterior à fase 4, o corte será gravado de novo no primeiro início.
7. Teste um login opcional, um com 2FA, uma recuperação de senha e o download de um documento.

## Excluir uma conta

Inativar é reversível e preserva tudo. Excluir é definitivo: o acesso termina e as chaves e os registros são
apagados na hora; os arquivos saem em seguida, em segundo plano, com nova tentativa após falha ou reinício.
A conta só some da administração quando não resta arquivo.

**Os backups antigos não são alterados.** Neles a conta continua inteira, e os documentos podem ser lidos por
quem tiver a senha ou a chave de recuperação da época. Defina um prazo de retenção (sugestão: 30 dias),
apague os backups vencidos e informe esse prazo a quem pedir a exclusão. No banco atual as chaves
apagadas são sobrescritas (`secure_delete`).

Convites de um administrador inativo ficam suspensos até a reativação. Os não usados de uma conta excluída são
revogados.

O administrador definido em `FILEBOX_ADMIN_NICKNAME` não pode ser inativado nem excluído enquanto estiver no `.env`.

## Liberação por fases

Avance uma fase por vez. A evidência de cada uma são os testes T01 a T16 do plano, em homologação.

| Fase | Mudança | Confira antes de avançar |
|---|---|---|
| Preparação | Backup restaurado em teste; relógio sincronizado (`timedatectl`), pois o TOTP tolera 30 s. Publique o backend com tudo `off` e **depois** o frontend. | Login, documentos e conversões como antes |
| 1 · Opcional | Chave e `FILEBOX_MFA_ENROLLMENT=on` | Ativar, entrar, recuperar a senha e trocar de aparelho com contas de teste |
| 2 · Lembrete | `FILEBOX_MFA_REMINDERS=on` | O aviso pode ser adiado e volta após 7 dias |
| 3 · Administradores | Ative o 2FA de todos eles, guarde as reservas e então `FILEBOX_MFA_REQUIRE_ADMIN=on` | Todos entram com o código. Tenha pelo menos dois administradores |
| 4 · Contas novas | `FILEBOX_MFA_REQUIRE_NEW_ACCOUNTS=on` | Uma conta nova (mesmo com convite antigo) exige 2FA; uma antiga continua opcional |

O merge na `main` implanta sozinho e migra o banco no primeiro início. Antes dele, faça o backup, guarde o
binário atual (`cp dist/filebox-linux-arm64 dist/filebox-anterior`) e, se quiser escolher a hora, deixe
`TVBOX_DEPLOY=false`.

A fase 4 não tem volta: desligar a variável não desfaz o corte nem libera as contas criadas depois dele.

**Acompanhamento.** O servidor não tem métricas de falhas ou expirações. O que o banco mostra:

```sql
SELECT (SELECT count(*) FROM mfa_factors) AS com_2fa,
       (SELECT count(*) FROM users WHERE mfa_required_at_signup = 1
          AND id NOT IN (SELECT user_id FROM mfa_factors)) AS cadastros_pendentes,
       (SELECT count(*) FROM mfa_recovery_codes WHERE consumed_at IS NOT NULL) AS reservas_usadas,
       (SELECT count(*) FROM pending_blobs) AS arquivos_a_excluir;
```

## Reversão

Prefira desligar a parte com problema:

| Problema | Ação | O que continua valendo |
|---|---|---|
| Lembrete | `REMINDERS=off` | Todo o resto |
| Configuração do autenticador | `ENROLLMENT=off` | Fatores ativos são exigidos. Cadastros pendentes recebem `503 enrollment_unavailable` e são retomados depois, sem outro convite. Após o corte, cadastros novos são recusados sem gastar o convite |
| Exigência de administradores | `REQUIRE_ADMIN=off` | Quem já ativou continua usando o código |

Para trocar o binário, confira antes para onde dá para voltar:

```sql
SELECT (SELECT count(*) FROM mfa_factors) AS fatores,
       (SELECT count(*) FROM mfa_policy) AS corte,
       (SELECT count(*) FROM users WHERE status <> 'active') AS contas_bloqueadas,
       (SELECT count(*) FROM pending_blobs) AS exclusoes;
```

* **Tudo zero** (nada além da preparação): pode voltar à v0.4 (`main` até `fd85e48`, esquema 4). Ela
  funciona sobre o esquema 6 e o binário novo reabre o banco depois.
* **Qualquer valor diferente de zero:** volte somente para uma versão que já tenha o 2FA e a gestão de
  contas (v0.5, esquema 6, ou posterior). Se não houver uma boa, feche o acesso externo, corrija e implante.

O motivo: a v0.4 abre o banco novo sem erro e desconhece fatores e estados. Por segurança, as chaves das
contas com 2FA, com cadastro pendente ou inativas ficam gravadas num formato que ela recusa: essas pessoas
recebem `401`, mesmo com a senha certa, até a versão nova voltar. As demais entram normalmente. Duas lacunas
continuam: um administrador que nunca ativou o 2FA entra só com a senha, mesmo com `REQUIRE_ADMIN=on`, e contas
criadas pela v0.4 não passam pelo assistente até o retorno. A partir da v0.5, um binário recusa iniciar sobre um
esquema mais novo que o dele.

Um `git revert` na `main` também implanta o código antigo sozinho. Após a fase 1, ponha `TVBOX_DEPLOY=false`
antes de reverter e retire da box os binários e as imagens anteriores ao 2FA.

## Perda ou troca do aparelho

| Situação | O que fazer |
|---|---|
| Trocar de aparelho | **Conta › Verificação em duas etapas**, com a senha e um código. O antigo vale até o primeiro código do novo |
| Perdeu o aparelho, tem reservas | Entrar com a senha e um código de reserva e, em até 10 minutos, configurar o novo aparelho sem gastar outro. Isso gera 10 reservas novas |
| Esqueceu a senha, tem o aparelho | Usar a **chave de recuperação do Filebox**. Ela troca a senha e não remove o 2FA |
| Perdeu o aparelho e todas as reservas | **Não há recuperação nesta versão.** A chave de recuperação e o administrador não removem o fator. Avise isso antes da ativação |

Códigos recusados em todas as contas indicam relógio errado no tvbox. Se ele esteve adiantado e foi
corrigido, um código já aceito "no futuro" bloqueia os seguintes até o relógio alcançá-lo; use uma reserva.

## Ensaio

Feito em 24/12/2026 no Windows/amd64, com dados sintéticos e os binários de `fd85e48` (v0.4) e deste branch
(v0.5): 99 verificações. A exclusão e a inativação por HTTP são cobertas por `internal/e2e` (ADM01 a ADM06).

| Ensaio | Resultado |
|---|---|
| Banco da v0.4, encerrada à força com `-wal` pendente, aberto pela v0.5 e reaberto | Usuários, papéis, cotas, credenciais e conteúdo iguais; contas antigas opcionais; reabrir não altera o banco |
| v0.4 sobre o esquema 6, sem fator, corte ou conta bloqueada | Lê, grava, exclui, converte e cadastra; a v0.5 reabre |
| Chave ausente, trocada ou só com outra versão | `503` para quem tem 2FA, sem sessão; demais contas entram; a chave certa restaura o acesso. Trocada sob o mesmo número, o log avisa e a matrícula fecha |
| Rotação da versão 1 para a 2 | Fatores cifrados de novo; o banco atual abre só com a 2 e o backup antigo ainda exige a 1 |
| Cópia restaurada | Documentos iguais; reserva já usada e conta excluída voltam |
| Políticas desligadas com fatores ativos | Nenhuma conta protegida é liberada |
| v0.4 sobre banco com fatores | Recusa (`401`) conta com 2FA, administrador com 2FA, cadastro pendente e conta inativa. Fatores, corte e auditoria ficam intactos |
| Esquema mais novo que o binário | Não inicia |
| Logs e banco | Nenhuma senha, token, chave, segredo, código ou nome de arquivo em claro |

O binário Linux/ARM64 (`-trimpath -ldflags "-s -w"`) passou de 13,57 MB para 13,83 MB. Memória e tempo no
aparelho não foram medidos.
