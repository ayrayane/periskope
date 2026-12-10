# One image for api, scheduler and collector; the first argument picks the role.
FROM docker.io/library/python:3.14-slim AS build
COPY --from=ghcr.io/astral-sh/uv:0.9.18 /uv /bin/uv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
# Built where it runs: console scripts keep the venv path in their shebang.
WORKDIR /app
COPY pyproject.toml uv.lock .python-version ./
COPY packages packages
COPY services services
RUN uv sync --frozen --no-dev --no-editable

FROM docker.io/library/python:3.14-slim
# git lists a repository's files in one fetch: the collector reads large monorepos whole.
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --no-create-home periskope
COPY --from=build --chown=10001:10001 /app/.venv /app/.venv
COPY docker/entrypoint.sh /app/entrypoint.sh
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1
USER 10001
ENTRYPOINT ["/app/entrypoint.sh"]
