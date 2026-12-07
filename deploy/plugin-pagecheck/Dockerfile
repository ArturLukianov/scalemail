# Build context is the repository root.
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/plugin-pagecheck ./cmd/plugin-pagecheck

# distroless/static: CA certificates for https pages, no shell, unprivileged.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/plugin-pagecheck /usr/local/bin/plugin-pagecheck
COPY deploy/plugin-pagecheck/config.example.yaml /etc/scalemail/plugin-pagecheck.yaml
EXPOSE 9000
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/plugin-pagecheck", "-healthcheck"]
ENTRYPOINT ["/usr/local/bin/plugin-pagecheck"]
