# AppSec API Lab

API REST de notas (FastAPI + SQLite) para la Actividad Integradora de Seguridad en Aplicaciones (MASI, UMG).
Todo corre en local con cuentas y datos ficticios.

```
appsec-api-lab/
├── secure/        # versión corregida (la que se evalúa y se libera)
└── vulnerable/    # ⚠️ versión deliberadamente vulnerable, solo laboratorio
```

> ⚠️ `vulnerable/` es solo para demostrar el "antes" de la remediación. Se ejecuta únicamente en `127.0.0.1`, nunca se expone a Internet.

## Requisitos
Linux, Python 3.11+, git.

## Instalación (desde la raíz del repo)
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r secure/requirements-dev.txt
```

## Ejecutar la versión segura
```bash
cd secure
export APP_SECRET_KEY=$(openssl rand -hex 32)
uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Docs interactivas: http://127.0.0.1:8000/docs

## Ejecutar la versión vulnerable (aislada)
```bash
cd vulnerable
uvicorn app.main:app --host 127.0.0.1 --port 9000
```

## Pruebas
```bash
cd secure && python -m pytest -q        # controles de la versión corregida
cd ../vulnerable && python -m pytest -q # reproduce los defectos (pasan = vulnerabilidad presente)
```

## Usuarios ficticios
| Usuario | Contraseña | Rol |
|---|---|---|
| alice | alice-pass-123 | user |
| bob | bob-pass-123 | user |
| admin | admin-pass-123 | admin |

## Endpoints
| Método | Ruta | Acceso |
|---|---|---|
| POST | /auth/login | público |
| GET | /health | público |
| GET | /me | autenticado |
| GET, POST | /notes | autenticado (solo notas propias) |
| GET | /notes/search?q= | autenticado (entrada del cliente) |
| GET | /notes/{id} | autenticado, solo dueño |
| GET | /admin/users | solo rol admin |

## Defectos sembrados en `vulnerable/`
BOLA/IDOR en `/notes/{id}`, inyección SQL en `/notes/search`, falta de control de rol en `/admin/users`, secreto JWT hardcodeado, MD5 sin sal, tokens sin expiración y enumeración de usuarios en login.

## Fase 2: SAST, SCA y SBOM
```bash
pip install -r requirements-tools.txt
./scripts/run_semgrep.sh        # prueba las reglas y escanea ambas versiones
./scripts/run_sca_sbom.sh       # pip-audit + SBOM CycloneDX validado
python scripts/sbom_who_uses.py sbom/sbom-secure.cdx.json starlette
```
Resultados en `reports/` y `sbom/`; análisis en `docs/fase2-sast-sca-sbom.md`.

## Fase 3: pruebas automatizadas, traza y ZAP
```bash
cd secure && APP_SECRET_KEY=$(openssl rand -hex 32) python -m pytest -v   # suite de controles y regresión
python ../scripts/trace_request.py                                        # traza de una solicitud
cd .. && ./scripts/run_zap_baseline.sh && ./scripts/run_zap_api_passive.sh  # requiere Docker
```

## Fase 4: remediación y retest
```bash
./scripts/run_before_after.sh        # misma reproducción contra vulnerable (antes) y secure (después)
./scripts/run_regression_check.sh    # regresión: pasa en secure, las negativas fallan en vulnerable
python scripts/function_diff.py get_note search_notes admin_list_users
```
Análisis en `docs/fase4-remediacion.md`; evidencias en `reports/remediation/`.

## Fase 5: CI/CD
Workflows en `.github/workflows/` (`ci.yml` con 3 puertas de bloqueo y `dast.yml` manual). Política en `scripts/policy_check.py` y umbrales en `policy/gates.json`.
```bash
python3 scripts/policy_check.py      # política local
git switch -c demo/bloqueo && ./scripts/demo_break.sh   # demostración del bloqueo (solo en rama de demo)
```
Análisis y guía de capturas en `docs/fase5-cicd.md`.

## Fase 6: contenedores, IaC y OPA
```bash
python3 -m venv .venv-iac && source .venv-iac/bin/activate && pip install --require-hashes -r requirements-iac.lock
scripts/install_tools.sh opa && scripts/install_tools.sh trivy      # a ~/.local/bin, con SHA-256 verificado
export PATH="$HOME/.local/bin:$PATH" && ./scripts/run_container_iac.sh
```
Análisis en `docs/fase6-contenedores-iac-opa.md`; workflow en `.github/workflows/container-iac.yml`.

## Fase 7: indicadores y decisión
```bash
python3 scripts/collect_metrics.py   # reports/metrics/indicadores.md a partir de los reportes
```
Tablas y decisión de liberación en `docs/fase7-indicadores-y-decision.md`.
