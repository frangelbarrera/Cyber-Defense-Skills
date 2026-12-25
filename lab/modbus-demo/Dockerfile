# Base image pinned by digest (multi-arch manifest) so the lab environment is
# reproducible; Dependabot (docker ecosystem) proposes digest bumps as PRs.
FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b
WORKDIR /app
COPY server.py client.py ./
# Non-root, no shell needed at runtime
USER nobody
EXPOSE 1502
CMD ["python3", "-u", "server.py"]
