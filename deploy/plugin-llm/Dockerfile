# Build context is the repository root.
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/plugin-llm ./cmd/plugin-llm

# distroless/static has the CA certificates the DeepSeek API needs and no
# shell; the health check is the binary itself.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/plugin-llm /usr/local/bin/plugin-llm
COPY deploy/plugin-llm/config.example.yaml /etc/scalemail/plugin-llm.yaml
EXPOSE 9000
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/plugin-llm", "-healthcheck"]
ENTRYPOINT ["/usr/local/bin/plugin-llm"]
