# Single source of truth for the public svjpanel/ha-addons image. The base is pinned to an immutable digest
# here (no build.yaml): Supervisor 2026.04+ ignores build_from and passes the unpinned HA base image.
FROM python:3.11-alpine@sha256:bb1d70c1df30d8ee1e05214dbe82d6cdfd29833c1f47ce917f20991aca93acaa
WORKDIR /app
COPY resident_addon /app/resident_addon
# No USER: /data/options.json is root-owned under Supervisor and unreadable for "nobody".
CMD ["python", "-m", "resident_addon"]
