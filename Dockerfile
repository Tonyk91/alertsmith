FROM python:3.12-slim

# Non-root by default. A service whose whole premise is that it must not be able
# to act on production should not be running as uid 0 while it says so.
RUN useradd --create-home --uid 10001 alertsmith

WORKDIR /app
COPY pyproject.toml README.md ./
COPY alertsmith ./alertsmith
RUN pip install --no-cache-dir ".[mcp]"

# Audit log lives on a writable volume; the image itself stays read-only.
RUN mkdir -p /var/alertsmith && chown alertsmith:alertsmith /var/alertsmith
VOLUME ["/var/alertsmith"]
ENV ALERTSMITH_AUDIT_PATH=/var/alertsmith/audit.jsonl

USER alertsmith
EXPOSE 8080
CMD ["python", "-m", "alertsmith.server"]
