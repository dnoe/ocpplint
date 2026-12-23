FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" -o /out/ocpplint ./cmd/ocpplint

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/dnoe/ocpplint"
LABEL org.opencontainers.image.description="OCPP 1.6-J & 2.0.1 EV charger trace linter, schema validator & simulator MCP server."
LABEL io.modelcontextprotocol.server.name="io.github.dnoe/ocpplint"
COPY --from=builder /out/ocpplint /usr/local/bin/ocpplint
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/ocpplint", "mcp"]
