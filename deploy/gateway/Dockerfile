# Build context is the repository root.

# The web console (web/), embedded into the gateway binary by web/embed.go.
FROM node:26-slim AS web
WORKDIR /src/web
RUN npm install -g pnpm@11.3.0
COPY web/package.json web/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Replace whatever web/dist holds in the context (only .keep is tracked)
# with the console just built.
COPY --from=web /src/web/dist ./web/dist
RUN CGO_ENABLED=0 go build -trimpath -o /out/gateway ./cmd/gateway \
 && CGO_ENABLED=0 go build -trimpath -o /out/scalemail-collect ./eval/collect \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gateway /usr/local/bin/gateway
# The evaluation export (eval/collect), run with docker compose exec.
COPY --from=build /out/scalemail-collect /usr/local/bin/scalemail-collect
# The data directory must exist in the image with the right owner so that a
# new named volume mounted over it is writable by the unprivileged user.
COPY --from=build --chown=nonroot:nonroot /out/data /var/lib/scalemail
VOLUME /var/lib/scalemail
EXPOSE 6785 8080
ENTRYPOINT ["/usr/local/bin/gateway"]
CMD ["-config", "/etc/scalemail/config.yaml"]
