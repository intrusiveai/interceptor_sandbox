FROM golang:1.27.3-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go orders.protoset ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /pqc-target .

# The managed PostgreSQL service needs a shell in the application image.
FROM alpine:3.22@sha256:2e0b81d60597f449baa56dc25d355367869d2dca4cd57e866f1e2b52af3eb55f
WORKDIR /app
COPY --from=build /pqc-target /app/pqc-target
ENTRYPOINT ["/app/pqc-target"]
