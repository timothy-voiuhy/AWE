FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends tor iptables \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 65532 awe-tor && useradd -u 65532 -g 65532 -M awe-tor
COPY entrypoint.py health.py torrc /opt/awe/
HEALTHCHECK --interval=5s --timeout=3s --start-period=120s --retries=3 CMD ["python", "/opt/awe/health.py"]
ENTRYPOINT ["python", "/opt/awe/entrypoint.py"]
