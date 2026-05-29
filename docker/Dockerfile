FROM python:3.12-slim AS build

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt pyproject.toml ./
COPY src ./src
COPY policies ./policies
COPY ai_security ./ai_security

RUN pip install --upgrade pip && pip install . && pip install uvicorn

# Non-root runtime user
RUN useradd -u 10001 -m -s /sbin/nologin devsec
USER devsec

EXPOSE 8090
ENV HOST=0.0.0.0 PORT=8090
ENTRYPOINT ["devsec-serve"]
