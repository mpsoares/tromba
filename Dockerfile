# syntax=docker/dockerfile:1
# Tromba container image: self-contained single-file binary on a chiseled (distroless) Ubuntu base.
# Non-root (UID 1654), no shell, no package manager; CA certificates included for osv/ghsa/kev/epss.
#   docker run --rm -v "$PWD:/src:ro" ghcr.io/mpsoares/tromba scan /src --format json
# Build: docker buildx build --platform linux/amd64,linux/arm64 -t tromba:dev .

FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0 AS build
ARG TARGETARCH
ARG VERSION=0.0.0-local
WORKDIR /build
COPY global.json Directory.Build.props .editorconfig ./
COPY src/ src/
COPY README.md LICENSES.md ./
RUN dotnet publish src/Tromba.Cli -c Release -a "$TARGETARCH" --self-contained true \
      -p:PublishSingleFile=true -p:Version="$VERSION" -p:DebugType=none -o /out

FROM mcr.microsoft.com/dotnet/runtime-deps:10.0-noble-chiseled
ARG VERSION=0.0.0-local
LABEL org.opencontainers.image.title="tromba" \
      org.opencontainers.image.description="NuGet and npm dependency vulnerability scanner (CLI)" \
      org.opencontainers.image.source="https://github.com/mpsoares/tromba" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="$VERSION"
COPY --from=build /out/tromba /usr/local/bin/tromba
USER $APP_UID
WORKDIR /src
# Never the interactive UI in a container; a TTY (-t) would otherwise open it for `scan`.
ENTRYPOINT ["/usr/local/bin/tromba"]
CMD ["scan", "/src", "--no-tui"]
