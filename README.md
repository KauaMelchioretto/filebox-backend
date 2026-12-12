# filebox-backend

Encrypted, compressed personal document storage, built to run in Docker on a low-end ARM64 TV box.

* API contract (API-first): [`api/openapi.yaml`](api/openapi.yaml)
* Architecture and storage format: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

## Running

Local: `FILEBOX_DATA_DIR=./data go run ./cmd/filebox` (default data dir is `/data`).

| Variable | Default |
|---|---|
| `FILEBOX_ADDR` | `:8080` |
| `FILEBOX_DATA_DIR` | `/data` |
| `FILEBOX_CORS_ORIGINS` | empty (comma-separated origins) |
| `FILEBOX_MAX_UPLOAD_BYTES` | 5 GiB (bytes) |
| `FILEBOX_MIN_FREE_BYTES` | 512 MiB (bytes) |
| `FILEBOX_ARGON2_MEMORY_KIB` | 65536 |

Docker: `cd deploy && cp .env.example .env && mkdir -p data && sudo chown 65532:65532 data && docker compose up -d --build`
(listens on 127.0.0.1:8081). Without Go on the box, cross-compile `dist/filebox-linux-arm64`
and build with `docker build -f deploy/Dockerfile.prebuilt -t filebox-backend:local .`.

```sh
curl -X POST localhost:8081/v1/auth/register -H 'Content-Type: application/json' -d '{"nickname":"me","password":"s3cret-pass"}'
TOKEN=$(curl -s localhost:8081/v1/auth/login -H 'Content-Type: application/json' -d '{"nickname":"me","password":"s3cret-pass"}' | jq -r .access_token)
curl -X POST "localhost:8081/v1/documents?name=a.txt" -H "Authorization: Bearer $TOKEN" --data-binary @a.txt
```
