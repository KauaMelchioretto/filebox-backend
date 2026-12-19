# Guia para agentes de IA

O Filebox é uma API Go para armazenar documentos por usuário em um dispositivo ARM64 com recursos limitados. Use este guia como contexto do repositório. O fluxo de desenvolvimento funciona com as ferramentas padrão do Go. As skills são referências opcionais e a instalação está descrita no [README](README.md#skills-para-agentes-de-ia).

## Onde trabalhar

| Caminho | Responsabilidade |
| --- | --- |
| `cmd/filebox` | Inicialização, configuração por variáveis de ambiente e montagem do servidor |
| `internal/domain` | Entidades, validações e erros de domínio |
| `internal/app` | Casos de uso e interfaces para os adaptadores |
| `internal/adapter` | HTTP, SQLite, armazenamento em disco, sessões, compactação e criptografia |
| `api/openapi.yaml` | Contrato HTTP público |
| `deploy` e `.github/workflows` | Configuração de implantação e verificações de CI |

Consulte a [arquitetura](docs/ARCHITECTURE.md) para entender o fluxo dos documentos e os formatos persistidos. Consulte o [contrato OpenAPI](api/openapi.yaml) antes de mudar uma rota, cabeçalho, corpo de resposta ou código de status.

## Como fazer alterações

- Confira o estado do Git e preserve as alterações locais do usuário. Restrinja o diff ao escopo da tarefa.
- Mantenha as dependências voltadas para o domínio. Coloque a lógica dos casos de uso em `internal/app` e deixe HTTP, banco e disco nos adaptadores.
- Preserve o streaming de uploads e downloads e o isolamento dos documentos por usuário. Use a arquitetura e os testes existentes para verificar os efeitos de mudanças nos fluxos de autenticação, armazenamento e exclusão.
- Preserve a leitura de dados existentes. Para mudanças de esquema, crie uma migração nova em `internal/adapter/sqlite/migrations` e confira o caminho de atualização de um banco existente.
- Se o comportamento público mudar, atualize o OpenAPI, os testes HTTP e os exemplos afetados. Reproduza bugs com testes focados e reutilize as fakes e os helpers do pacote quando couber.
- Use dados e credenciais de teste local. Mantenha segredos, tokens e chaves de recuperação fora dos logs e dos arquivos versionados. Execute operações de implantação somente quando solicitadas.

## Como validar

Use a versão do Go indicada em [go.mod](go.mod). Execute na raiz do repositório.

```sh
gofmt -l cmd internal
go vet ./...
go test ./...
```

O primeiro comando lista arquivos que precisam de formatação. Aplique `gofmt -w` aos arquivos Go alterados. Durante o desenvolvimento, use `go test ./internal/app` ou `go test ./internal/adapter/httpapi` para testar a camada afetada. O [CI](.github/workflows/ci.yml) também verifica corrida de dados, dependências, build Linux/ARM64 e o contrato OpenAPI. Ao concluir, informe quais verificações executou e quais ficaram pendentes.
