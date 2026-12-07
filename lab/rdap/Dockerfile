# LAB ONLY: stand-in RDAP server for the lab's .test zones (cmd/lab-rdap).
# Build context is the repository root.
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/lab-rdap ./cmd/lab-rdap
RUN CGO_ENABLED=0 go build -trimpath -o /out/lab-rdap ./cmd/lab-rdap

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/lab-rdap /usr/local/bin/lab-rdap
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=3s --retries=3 \
  CMD ["/usr/local/bin/lab-rdap", "-healthcheck", "http://127.0.0.1:8080/help"]
ENTRYPOINT ["/usr/local/bin/lab-rdap"]
