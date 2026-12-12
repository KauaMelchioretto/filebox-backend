# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w" -o /out/filebox ./cmd/filebox \
 && mkdir /out/data

FROM scratch
COPY --from=build /out/filebox /filebox
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
ENV FILEBOX_DATA_DIR=/data
EXPOSE 8080
VOLUME /data
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/filebox","healthcheck"]
ENTRYPOINT ["/filebox"]
