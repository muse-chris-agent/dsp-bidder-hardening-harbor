# syntax=docker/dockerfile:1.7
# Stage 1: Build pinned offline wheelhouse from requirements.lock
FROM python:3.12-slim AS wheelhouse

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY requirements.lock /tmp/requirements.lock
RUN mkdir -p /vendor/wheels \
    && pip wheel --no-cache-dir --wheel-dir=/vendor/wheels -r /tmp/requirements.lock

# Stage 2: Offline runtime image (installs strictly from /vendor/wheels)
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/workspace/environment \
    HARBOR_SEED=721308

RUN apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
        libpq5 \
        patch \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace

COPY --from=wheelhouse /vendor/wheels /vendor/wheels
COPY requirements.lock /workspace/requirements.lock
COPY requirements.txt /workspace/requirements.txt

RUN pip install --no-cache-dir --no-index --find-links=/vendor/wheels -r /workspace/requirements.lock

# Copy ONLY task environment and docs (never tests/ or solution/ in runtime image)
COPY instruction.md /workspace/instruction.md
COPY task.yaml /workspace/task.yaml
COPY environment /workspace/environment

CMD ["uvicorn", "app.api:app", "--host", "0.0.0.0", "--port", "8000"]
