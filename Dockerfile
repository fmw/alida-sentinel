# AOT binds Java interop to the build JDK, so it builds on the Java the image runs.
FROM --platform=$BUILDPLATFORM clojure:temurin-21-tools-deps-trixie-slim@sha256:409995bf08397d395576129ae99a1f464cfc6e3127c578d1206a00f21f1c9876 AS builder

WORKDIR /workspace

COPY deps.edn build.clj ./
RUN clojure -P -T:build && clojure -P

COPY src ./src
COPY resources ./resources
RUN clojure -T:build uber

FROM --platform=$BUILDPLATFORM debian:trixie-slim@sha256:d7e12182ce18b85b93007c1dedf31f2d29e01ccf3182cc4017c709b6259bc132 AS osv-scanner

ARG TARGETARCH
ARG OSV_SCANNER_VERSION=2.7.1
ARG OSV_SCANNER_SHA256_AMD64=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8
ARG OSV_SCANNER_SHA256_ARM64=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

RUN case "$TARGETARCH" in \
      amd64) sha256="$OSV_SCANNER_SHA256_AMD64" ;; \
      arm64) sha256="$OSV_SCANNER_SHA256_ARM64" ;; \
      *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && curl -fsSLo /osv-scanner "https://github.com/google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}/osv-scanner_linux_${TARGETARCH}" \
    && echo "$sha256  /osv-scanner" | sha256sum -c - \
    && chmod 0755 /osv-scanner

FROM debian:trixie-slim@sha256:d7e12182ce18b85b93007c1dedf31f2d29e01ccf3182cc4017c709b6259bc132 AS runtime

ENV JAVA_TOOL_OPTIONS=-XX:MaxRAMPercentage=75.0

RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
      ca-certificates \
      dumb-init \
      openjdk-21-jre-headless \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 sentinel \
    && useradd --uid 10001 --gid sentinel --home-dir /tmp \
      --no-create-home --shell /usr/sbin/nologin sentinel \
    && mkdir -p /opt/alida-sentinel /config /var/cache/alida-sentinel \
    && chown sentinel:sentinel /var/cache/alida-sentinel

COPY --from=osv-scanner /osv-scanner /usr/local/bin/osv-scanner
COPY --from=builder /workspace/target/alida-sentinel.jar /opt/alida-sentinel/alida-sentinel.jar

USER sentinel
WORKDIR /opt/alida-sentinel

# A finite batch command, not a service: the scheduler watches the exit code.
HEALTHCHECK NONE

ENTRYPOINT ["dumb-init", "--", "java", "-jar", "/opt/alida-sentinel/alida-sentinel.jar"]
CMD ["--help"]
