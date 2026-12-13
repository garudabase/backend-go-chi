# syntax=docker/dockerfile:1.7

FROM golang:1.24.3-alpine AS builder
WORKDIR /src
RUN apk add --no-cache ca-certificates tzdata
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/api ./cmd/api \
 && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/cli ./cmd/cli

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata \
 && adduser -D -H -u 10001 garudabase
WORKDIR /app
COPY --from=builder /out/api /usr/local/bin/api
COPY --from=builder /out/cli /usr/local/bin/cli
COPY migrations ./migrations
USER 10001:10001
EXPOSE 8001
ENTRYPOINT ["/usr/local/bin/api"]
