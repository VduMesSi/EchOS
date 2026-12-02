# Build the Linux Proxy-only EchOS core.
FROM --platform=$BUILDPLATFORM golang:1.25.5-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src/core

COPY core/go.mod core/go.sum ./
RUN go mod download

COPY core/ ./
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/echos .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates tzdata
COPY --from=builder /out/echos /usr/local/bin/echos

EXPOSE 30000/tcp 30001/tcp
ENTRYPOINT ["/usr/local/bin/echos"]
