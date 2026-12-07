FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY securenetes ./securenetes
RUN pip install --no-cache-dir . && useradd -u 10001 -M sn
USER 10001
ENTRYPOINT ["securenetes"]
