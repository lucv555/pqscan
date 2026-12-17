# Imagem com OpenSSL 3.5+ (Debian 13 "trixie") para testar o grupo híbrido X25519MLKEM768.
FROM python:3.12-slim-trixie

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl git ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && openssl version \
 && openssl version | grep -Eq '^OpenSSL 3\.([5-9]|[1-9][0-9])'

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY pqscan ./pqscan
RUN pip install --no-cache-dir ".[semgrep]"
ENV SEMGREP_ENABLE_VERSION_CHECK=0 SEMGREP_SEND_METRICS=off

RUN useradd --create-home pqscan
USER pqscan
WORKDIR /dados
ENTRYPOINT ["pqscan"]
CMD ["--help"]
