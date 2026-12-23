# Single source of truth for the public svjpanel/ha-addons image. The base is pinned to an immutable digest
# here (no build.yaml): Supervisor 2026.04+ ignores build_from and passes the unpinned HA base image.
FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b
WORKDIR /app
COPY resident_addon /app/resident_addon
# No USER: /data/options.json is root-owned under Supervisor and unreadable for "nobody".
CMD ["python", "-m", "resident_addon"]
