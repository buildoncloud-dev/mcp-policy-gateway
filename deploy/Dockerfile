# Build stage. go.sum is not committed on purpose: `go mod tidy` resolves the
# module graph on first build and writes it.
FROM golang:1.23-alpine AS build

WORKDIR /src
COPY . .

RUN go mod tidy \
 && CGO_ENABLED=0 go build -trimpath -o /out/mcp-gateway ./cmd/gateway \
 && CGO_ENABLED=0 go build -trimpath -o /out/mcp-gateway-approve ./cmd/approve \
 && CGO_ENABLED=0 go build -trimpath -o /out/mcp-demo-server ./cmd/demo-mcp-server

FROM gcr.io/distroless/static:nonroot

COPY --from=build /out/ /usr/local/bin/

EXPOSE 8080
USER nonroot:nonroot

ENTRYPOINT ["/usr/local/bin/mcp-gateway"]
CMD ["serve", "-addr", ":8080"]
