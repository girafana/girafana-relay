# syntax=docker/dockerfile:1
# Go cross-compiles, so one build machine makes every platform's image without emulation.
FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS build
ARG TARGETOS TARGETARCH TARGETVARIANT
WORKDIR /src
COPY go.mod ./
COPY main.go ./
COPY internal ./internal
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH GOARM=${TARGETVARIANT#v} \
    go build -trimpath -ldflags="-s -w" -o /out/girafana-relay . \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/girafana-relay /girafana-relay
COPY --from=build --chown=65532:65532 /out/data /data
ENV RELAY_LISTEN=:8080 RELAY_DATA=/data
EXPOSE 8080
VOLUME ["/data"]
USER nonroot:nonroot
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/girafana-relay", "-healthcheck"]
ENTRYPOINT ["/girafana-relay"]
