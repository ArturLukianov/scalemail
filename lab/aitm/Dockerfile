# LAB ONLY: the inert AiTM reverse-proxy stand-in (cmd/lab-aitm). Build
# context is the repository root (lab/ is in .dockerignore; the config and the
# genuine pages are mounted as volumes, not copied in).
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/lab-aitm ./cmd/lab-aitm
RUN CGO_ENABLED=0 go build -trimpath -o /out/lab-aitm ./cmd/lab-aitm

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/lab-aitm /usr/local/bin/lab-aitm
EXPOSE 80 8081
HEALTHCHECK --interval=10s --timeout=3s --start-period=3s --retries=3 \
  CMD ["/usr/local/bin/lab-aitm", "-healthcheck", "http://127.0.0.1:8081/healthz"]
ENTRYPOINT ["/usr/local/bin/lab-aitm"]
