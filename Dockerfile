FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd --system remmap && useradd --system --gid remmap --home-dir /app --shell /sbin/nologin remmap

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

RUN pip install --no-cache-dir --no-deps . && \
    mkdir -p /var/lib/remmap-mcp-oauth-proxy /var/log/remmap-mcp-oauth-proxy && \
    chown -R remmap:remmap /app /var/lib/remmap-mcp-oauth-proxy /var/log/remmap-mcp-oauth-proxy

USER remmap
EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8443/healthz', timeout=2)" || exit 1

ENTRYPOINT ["remmap-mcp-oauth-proxy"]
CMD ["serve", "--config", "/etc/remmap-mcp-oauth-proxy/config.json"]
