# Build stage runs on the build host's native platform and cross-compiles, so
# multi-arch images need no emulation.
FROM --platform=$BUILDPLATFORM golang:1.26 AS build

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath \
      -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
      -o /out/nxrm-3pc-publisher .

# The binary is static, so the runtime image holds only it and the CA bundle
# needed for HTTPS calls to NXRM and S3. There is no shell or package manager.
FROM scratch

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/nxrm-3pc-publisher /nxrm-3pc-publisher

USER 65532:65532
EXPOSE 8443

# Mount the config file at this path, or override CMD.
ENTRYPOINT ["/nxrm-3pc-publisher"]
CMD ["serve", "-config", "/etc/nxrm-3pc-publisher/config.yaml"]
