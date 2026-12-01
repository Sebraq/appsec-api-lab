# Fase 6: contenedores, infraestructura como código y políticas

Todo se ejecuta con `scripts/run_container_iac.sh` y en el workflow `.github/workflows/container-iac.yml`.

## 1. Imagen de contenedor (3.6a)

Archivo: `Dockerfile` en la raíz. Se construye con `docker build -t appsec-api-lab:local .`

| Decisión | Justificación |
|---|---|
| Base `python:3.12-slim-bookworm` | Misma versión de Python que el CI. La variante slim trae bastante menos paquetes del sistema que la imagen completa, así que hay menos superficie y menos hallazgos que revisar. Se descartó Alpine porque usa musl y las ruedas precompiladas de `uvloop` y `httptools` esperan glibc |
| Dependencias desde `secure/requirements.lock` con `--require-hashes` | Solo lo necesario para ejecutar (sin pytest ni httpx) y con verificación de integridad (control C2 de la Fase 2) |
| Usuario `appuser` con UID 10001 y `USER 10001` | Privilegios mínimos: el proceso no corre como root. El UID numérico permite que los orquestadores verifiquen que no es root |
| Único directorio escribible `/data` | La base SQLite se guarda ahí; el resto de la imagen queda sin escritura para el usuario |
| `HEALTHCHECK` contra `/health` | Permite detectar una API colgada |
| `APP_SECRET_KEY` fuera de la imagen | Se entrega al ejecutar con `-e`; ningún secreto queda en las capas |
| `.dockerignore` | Excluye `.git`, `vulnerable/`, `infra/`, reportes y pruebas; la imagen solo lleva `secure/app` |

Ejecución local de la imagen:

```bash
docker run --rm -p 127.0.0.1:8000:8000 -e APP_SECRET_KEY="$(openssl rand -hex 32)" appsec-api-lab:local
```

### Análisis con Trivy

Comando (`scripts/run_container_iac.sh` lo ejecuta): `trivy image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed appsec-api-lab:local`. Salidas en `reports/container/`.

**Resultado de tu ejecución** (`reports/container/trivy-image.txt`, imagen `appsec-api-lab:local` sobre Debian 12.15): **0 CRITICAL y 6 HIGH**, todos con versión corregida disponible. Los 24 componentes de Python que Trivy revisó (las 21 dependencias, `pip` y otros metadatos) salieron con 0 vulnerabilidades, lo que coincide con pip-audit. Todos los hallazgos están en paquetes del sistema operativo:

| Paquete(s) | CVE | Instalado → corregido | Qué es | ¿Alcanzable en esta API? | Tratamiento |
|---|---|---|---|---|---|
| `libpam-modules`, `libpam-modules-bin`, `libpam-runtime`, `libpam0g` | CVE-2025-6020 | `1.5.2-6+deb12u2` → `deb12u3` | Recorrido de directorios en linux-pam, que afecta a `pam_namespace` | Muy poco probable: requiere un usuario local y una sesión PAM con ese módulo configurado. El contenedor no ofrece login y el proceso corre como UID 10001 | Actualizar paquetes |
| `libzstd1` | CVE-2026-124851 | `1.5.4+dfsg2-5` → `deb12u1` | Divulgación de información por buffer sin inicializar (título según Trivy; no se revisó el detalle del CVE) | La API no comprime con zstd; la librería la usan herramientas del sistema como `apt` | Actualizar paquete |
| `zlib1g` | CVE-2026-85091 | `1:1.2.13.dfsg-1` → `deb12u1` | Desbordamiento de memoria en la API de archivos `gz*` (`gzwrite`/`gzprintf`) tras un fallo de escritura | La API no escribe archivos gzip con esas funciones ni procesa archivos subidos por clientes | Actualizar paquete |

Son 3 CVE distintos repartidos en 6 paquetes. La severidad es alta, pero la explotabilidad en este servicio es baja; aun así no se aceptan: tienen corrección y arreglarlos cuesta una línea.

**Tratamiento aplicado:** el `Dockerfile` ahora ejecuta `apt-get update && apt-get upgrade -y` antes de instalar las dependencias, para recibir los parches publicados al construir. La contrapartida es que dos construcciones en días distintos pueden dar imágenes con paquetes distintos; se compensa reconstruyendo con regularidad y, como mejora pendiente, fijando la base por digest (el aviso W1 de OPA lo recuerda).

**PENDIENTE: reconstruir y repetir el escaneo** para confirmar que los 6 HIGH desaparecen:

```bash
docker build --no-cache -t appsec-api-lab:local .
trivy image --scanners vuln --severity HIGH,CRITICAL --ignore-unfixed appsec-api-lab:local
```

Si alguno persiste porque Debian aún no publica el parche en bookworm, se documenta como riesgo aceptado con fecha de revisión.

**Cómo se instaló Trivy y por qué.** En marzo de 2026 se comprometieron las etiquetas de `aquasecurity/trivy-action` (76 de 77) y `aquasecurity/setup-trivy` (todas), y se publicó un binario malicioso (v0.69.4) y dos imágenes de Docker Hub (v0.69.5 y v0.69.6). Quien usaba esas acciones por etiqueta, sin fijar un SHA, ejecutó código que robaba credenciales del runner. Por eso este repositorio **no usa esas acciones**: `scripts/install_tools.sh` descarga el binario oficial de la versión 0.76.2 y verifica un SHA-256 escrito en el propio script antes de instalarlo. Es el mismo principio del control C1 de la Fase 2.

Fuentes:

- Aviso de seguridad GHSA-69fq-xp46-6x23: https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23
- NVD, CVE-2026-33634: https://nvd.nist.gov/vuln/detail/CVE-2026-33634

## 2. Infraestructura como código (3.6b)

Terraform de laboratorio para los respaldos de la base de notas y la regla de red del servidor. **Nunca se aplica** (`terraform apply`); solo se analiza.

| Archivo | Contenido |
|---|---|
| `infra/insecure/main.tf` | Condiciones inseguras: bucket sin bloqueo de acceso público y grupo de seguridad con SSH abierto a `0.0.0.0/0` |
| `infra/secure/main.tf` | Versión corregida |

**Resultados de Checkov 3.4.11** (`reports/iac/`):

| Versión | Pasan | Fallan | Omitidos con justificación |
|---|---|---|---|
| `insecure` | 10 | **13** | 0 |
| `secure` | 24 | **0** | 4 |

Las condiciones inseguras principales que Checkov detecta en `insecure`:

| Check | Qué dice | Corrección |
|---|---|---|
| CKV_AWS_53, 54, 55, 56 | El bucket no bloquea ACL ni políticas públicas | `aws_s3_bucket_public_access_block` con los cuatro valores en `true` |
| CKV_AWS_24 | SSH abierto a `0.0.0.0/0` | Entrada solo desde `var.admin_cidr` (red de administración) |
| CKV_AWS_145, CKV_AWS_21 | Sin cifrado KMS ni versionado | Llave KMS con rotación y política explícita, cifrado `aws:kms` y versionado |
| CKV2_AWS_61 | Sin ciclo de vida | Regla que expira versiones antiguas a los 90 días |

Los otros fallos de `insecure` son higiene complementaria (registro de acceso, replicación, notificaciones).

**Omisiones en `secure`** (cada una con su comentario `checkov:skip` en el archivo y aparece como *Skipped* en el reporte, no se oculta):

| Check | Motivo documentado |
|---|---|
| CKV_AWS_144 | Replicación entre regiones: laboratorio de una sola región y sin datos reales |
| CKV_AWS_18 | Registro de acceso: requiere un segundo bucket de logs; queda como mejora pendiente |
| CKV2_AWS_62 | Notificaciones: ningún proceso las consume |
| CKV2_AWS_5 | Grupo de seguridad sin instancia: el laboratorio no declara la instancia |

El Dockerfile también se evalúa con Checkov: 48 pasan y 0 fallan; el `Dockerfile.insecure` de laboratorio falla 3 (`CKV_DOCKER_2` sin HEALTHCHECK, `CKV_DOCKER_3` sin usuario, `CKV_DOCKER_7` etiqueta `latest`).

**Limitación:** los archivos `.tf` solo los analizó Checkov; no se ejecutó `terraform validate` ni `terraform plan`.

## 3. Política OPA (3.6c)

Archivos en `policy/opa/`: `container.rego` (la política) y `container_test.rego` (8 pruebas unitarias, todas pasan). Las entradas de `policy/inputs/` salen de `scripts/dockerfile_to_json.py`, que convierte un Dockerfile en JSON.

| Regla | Efecto | Qué rechaza |
|---|---|---|
| C1 | deny | Usuario vacío, `root` o `0` |
| C2 | deny | Imagen base sin versión o con `latest` |
| C3 | deny | Variable con nombre de secreto (`secret`, `password`, `token`, `api_key`) y valor fijo en la imagen |
| C4 | deny | Falta de `HEALTHCHECK` |
| W1 | warn | Imagen base sin digest sha256 |

**Entrada permitida** (`allowed.json`, generada desde el `Dockerfile` real): sin ningún `deny`; solo el aviso W1.

**Entrada denegada** (`denied.json`, generada desde `infra/insecure/Dockerfile.insecure`): las cuatro reglas `deny` se activan.

```
C1: el contenedor corre como root; definir USER con un usuario sin privilegios
C2: imagen base 'python' sin versión fija (tag vacío o latest)
C3: la variable APP_SECRET_KEY trae un valor fijo en la imagen; entregarla al ejecutar
C4: falta HEALTHCHECK
```

**Cómo una denegación se convierte en un fallo del proceso:**

```bash
opa eval --fail-defined -d policy/opa -i entrada.json 'data.appsec.container.deny[_]'
```

Con `--fail-defined`, OPA termina con código 1 si la consulta devuelve algo, es decir, si hay al menos un `deny`. GitHub Actions trata cualquier paso con código distinto de 0 como fallo, así que el job `opa` queda en rojo y la puerta de liberación no corre. Con la entrada permitida el código es 0. Los `warn` se emiten como anotaciones amarillas (`ci_gates.py opa-warn`) y nunca bloquean.

El job `opa` también comprueba lo contrario: la entrada insegura de laboratorio **debe** ser rechazada. Si alguien debilita la política y deja de detectarla, ese paso falla.

## 4. Puertas de la Fase 6 en el CI

| Job | Bloquea cuando |
|---|---|
| `iac` | Checkov falla en `infra/secure` o en el `Dockerfile`; o ya no detecta la configuración insegura de laboratorio |
| `opa` | Fallan las pruebas de la política; el Dockerfile real tiene algún `deny`; o la entrada insegura ya no se rechaza |
| `container` | La imagen no arranca o corre como root; o Trivy encuentra algún hallazgo CRITICAL con corrección disponible (umbral `trivy_max_critical` en `policy/gates.json`) |
| Avisos (no bloquean) | Hallazgos HIGH de Trivy y el aviso W1 de OPA |

## 5. Guía de capturas

| # | Qué capturar | Respalda |
|---|---|---|
| 1 | `Dockerfile` en el repo y la salida de `docker build` | 3.6a |
| 2 | Tabla de Trivy antes del parche (`reports/container/trivy-image.txt`) y, después de reconstruir, la tabla limpia | 3.6a |
| 3 | Checkov sobre `infra/insecure` con los fallos CKV_AWS_53/54/55/56 y CKV_AWS_24 | 3.6b |
| 4 | Checkov sobre `infra/secure`: 0 fallos y 4 omitidos | 3.6b |
| 5 | `opa test policy/opa -v` con 8 de 8 | 3.6c |
| 6 | `opa eval` con la entrada denegada (4 mensajes y `exit=1`) y con la permitida (`exit=0`) | 3.6c |
| 7 | Ejecución de `container-iac-gates` en GitHub: grafo con los 4 jobs y las anotaciones | 3.6c y 3.5 |

## 6. Limitaciones

- La construcción de la imagen y el escaneo con Trivy no se pudieron ejecutar en el entorno donde se preparó esta fase (sin Docker ni acceso a la base de vulnerabilidades). Los resultados de la sección 1 y del job `container` salen de tu ejecución.
- Los archivos YAML del workflow nuevo no se ejecutaron en GitHub todavía.
- La política OPA evalúa un conjunto pequeño de propiedades del Dockerfile; no sustituye a Trivy ni a Checkov.
