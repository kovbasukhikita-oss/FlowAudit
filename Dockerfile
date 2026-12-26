# syntax=docker/dockerfile:1
FROM golang:1.22-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/flowaudit ./cmd/flowaudit

FROM scratch

COPY --from=builder /out/flowaudit /flowaudit

USER 65532:65532
ENTRYPOINT ["/flowaudit"]
CMD ["--help"]
