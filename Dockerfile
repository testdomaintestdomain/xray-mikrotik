FROM alpine:3.19 AS build
ARG XRAY_VERSION=v26.11.9
ARG XRAY_ASSET=Xray-linux-arm32-v7a.zip
RUN wget -qO /tmp/xray.zip \
      "https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/${XRAY_ASSET}" && \
    unzip /tmp/xray.zip xray -d /out/

FROM alpine:3.19
RUN apk add --no-cache ca-certificates iptables iptables-legacy
COPY --from=build /out/xray /usr/bin/xray
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /usr/bin/xray /entrypoint.sh
ENV PROXY_LINKS="" LISTEN_PORT="12345" MUX="0" CONN_IDLE="120" LOGLEVEL="warning" GOMEMLIMIT="64MiB"
ENTRYPOINT ["/entrypoint.sh"]
