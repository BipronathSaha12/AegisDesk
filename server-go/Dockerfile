# syntax=docker/dockerfile:1
FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/aegis-relay ./cmd/relay

FROM alpine:3.20
RUN adduser -D -H -u 10001 aegis
WORKDIR /app
COPY --from=builder /out/aegis-relay /app/aegis-relay
USER aegis
EXPOSE 8080/tcp 3478/udp 3479/udp
ENTRYPOINT ["/app/aegis-relay"]
CMD ["-http-addr", ":8080", "-stun-addr", ":3478", "-udp-relay-addr", ":3479"]
