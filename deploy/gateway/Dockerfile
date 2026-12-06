# Build context is the repository root.
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/gateway ./cmd/gateway \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gateway /usr/local/bin/gateway
# The data directory must exist in the image with the right owner so that a
# new named volume mounted over it is writable by the unprivileged user.
COPY --from=build --chown=nonroot:nonroot /out/data /var/lib/mailgate
VOLUME /var/lib/mailgate
EXPOSE 6785 8080
ENTRYPOINT ["/usr/local/bin/gateway"]
CMD ["-config", "/etc/mailgate/config.yaml"]
