# Imagen de la API (versión secure). Se construye desde la raíz del repositorio:
#   docker build -t appsec-api-lab:local .
# Base: Debian "slim" con Python 3.12, la misma versión que usa el CI. Es más pequeña que la
# imagen completa (menos paquetes del sistema y menos hallazgos) y, a diferencia de Alpine,
# trae glibc, que es lo que esperan las ruedas precompiladas de uvloop y httptools.
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    DB_PATH=/data/app.db

WORKDIR /srv

# Parches de seguridad del sistema operativo publicados al momento de construir.
# Trivy detectó 6 hallazgos HIGH en la base (libpam, libzstd1, zlib1g) que ya tienen corrección.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Solo las dependencias de ejecución, con verificación de hashes
COPY secure/requirements.lock ./requirements.lock
RUN pip install --require-hashes -r requirements.lock

COPY secure/app ./app

# Usuario sin privilegios; /data es el único directorio con escritura
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin appuser \
    && mkdir /data \
    && chown 10001:10001 /data
USER 10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)"]

# APP_SECRET_KEY se entrega al ejecutar el contenedor; no se incluye en la imagen
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
