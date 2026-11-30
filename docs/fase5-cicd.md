# Fase 5: integración de controles al pipeline CI/CD

Plataforma: GitHub Actions. Archivos: `.github/workflows/ci.yml` (puertas de seguridad) y `.github/workflows/dast.yml` (DAST separado y reproducible).

## 1. Qué hace el pipeline

Cada `push` y cada pull request ejecuta tres puertas en paralelo. Si alguna falla, el job final `release-gate` no corre, y esa es la forma concreta de "impedir el avance".

| Job | Criterio de bloqueo | Qué comprueba | Por qué bloquea |
|---|---|---|---|
| `tests` | **B1. Falla de pruebas de seguridad** | 34 pruebas de `secure/`: controles de acceso, validación, tokens y regresión de D1 a D4 | Una prueba roja significa que un control dejó de funcionar o que se reintrodujo un defecto ya corregido |
| `sast-sca` | **B2. Hallazgo que supera el umbral** | Semgrep: más de 0 hallazgos de severidad ERROR. pip-audit: más de 0 vulnerabilidades conocidas en las dependencias de producción | El umbral está en `policy/gates.json` (valores 0 y 0). Un ERROR de Semgrep es un patrón confirmado como inseguro; una vulnerabilidad conocida en una dependencia es explotable sin tocar nuestro código |
| `policy` | **B3. Incumplimiento de política de configuración o dependencias** | `scripts/policy_check.py`, reglas P1 a P4 | Estas fallas no rompen el código pero debilitan la cadena de suministro: dependencias sin fijar, acciones sin SHA, permisos amplios |

Reglas de la política (`scripts/policy_check.py`, solo librería estándar):

| Regla | Qué exige |
|---|---|
| P1 | Cada línea de `secure/requirements.txt` fijada con `==` |
| P2 | Cada dependencia de los archivos `.lock` fijada con `==` y con hash SHA-256 |
| P3 | En los workflows: acciones fijadas a un SHA de commit completo, `permissions:` declarado y distinto de `write-all`, sin `pull_request_target`, sin `${{ }}` dentro de bloques `run` |
| P4 | Sin `.env` ni archivos `.db` versionados |

### Advertencias que no bloquean

| Aviso | Origen | Ejemplo real en este proyecto |
|---|---|---|
| Hallazgos Semgrep de severidad WARNING | `ci_gates.py semgrep` | `login-without-rate-limit`: el login no limita intentos. Es el riesgo residual T6 de la Fase 1; se avisa en cada ejecución pero no bloquea |
| W1: job sin `timeout-minutes` | `policy_check.py` | Ninguno en los workflows actuales |

En el log y en la pestaña de resumen las dos clases se ven distintas: los bloqueos salen como anotaciones `error` (rojo, el paso termina con código 1) y los avisos como `warning` (amarillo, el paso termina bien).

## 2. Controles de la cadena de suministro (C1 y C2 de la Fase 2)

- **C1, endurecer workflows:** las tres acciones usadas están fijadas por SHA (`checkout` v7.0.1, `setup-python` v7.1.0, `upload-artifact` v7.0.2), con `persist-credentials: false`, permisos `contents: read` y sin expresiones dentro de `run`. La regla P3 lo verifica en cada ejecución.
- **C2, dependencias con hash:** `secure/requirements.lock`, `secure/requirements-dev.lock` y `requirements-tools.lock`, generados con `pip-compile --generate-hashes` e instalados en el CI con `pip install --require-hashes`. Si un paquete cambia en PyPI, el hash no coincide y la instalación falla.

Para regenerar un lock después de cambiar versiones:

```bash
pip install pip-tools
pip-compile --generate-hashes --allow-unsafe --no-annotate --strip-extras --output-file secure/requirements.lock secure/requirements.txt
```

## 3. Demostración de dos ejecuciones

La guía exige una ejecución donde el control impida el avance y otra posterior donde la corrección permita completar. Se hace en una rama de demostración, nunca en `main`:

```bash
git switch -c demo/bloqueo
./scripts/demo_break.sh          # commit que reintroduce BOLA, SQLi y una dependencia sin fijar
git push -u origin demo/bloqueo  # ejecución 1: debe quedar en rojo
git revert --no-edit HEAD        # commit de corrección
git push                         # ejecución 2: debe quedar en verde
git log --oneline -5
```

Qué reintroduce `demo_break.sh`, y qué puerta debería detenerlo (comprobado con las mismas pruebas y scripts en local, antes de subirlo):

| Cambio del commit de demostración | Puerta | Resultado local esperado |
|---|---|---|
| Se elimina la comparación de dueño en `get_note` | B1 | 8 pruebas fallan |
| La búsqueda vuelve a armarse con f-string | B1 y B2 | pruebas D2 fallan; Semgrep reporta 1 ERROR |
| Se agrega `requests>=2.0` sin fijar a `requirements.txt` | B3 | P1 bloquea |

Tras el `git revert`, las tres puertas pasan: 34 pruebas, 0 ERROR de Semgrep (1 aviso), 0 vulnerabilidades en 21 paquetes y 0 bloqueos de política.

**Resultado de las ejecuciones en GitHub** (listado de `https://github.com/Sebraq/appsec-api-lab/actions`):

| | Ejecución 1 (bloqueo) | Ejecución 2 (corrección) | Referencia en `main` |
|---|---|---|---|
| Workflow y número | `security-gates` #2 | `security-gates` #3 | `security-gates` #1 |
| Rama | `demo/bloqueo` | `demo/bloqueo` | `main` |
| Commit | `2c41a59`, "DEMO: reintroduce BOLA, SQLi y una dependencia sin fijar" | `8a2efbe`, revert del commit anterior | `4ceef90`, "Fase 5: pipeline CI/CD con puertas de bloqueo" |
| SHA completo | `2c41a5957657af2ce0de61120df5ac6985db75ff` | `8a2efbe91664e76a297706de4720637ec0f9698a` | `4ceef9031c1b5ea5912d9cb9ae3ee49eb1104616` |
| Resultado | **Falló** (49 s) | **Completada con éxito** (44 s) | **Completada con éxito** (53 s) |
| Enlace | https://github.com/Sebraq/appsec-api-lab/actions/runs/46326245023 | https://github.com/Sebraq/appsec-api-lab/actions/runs/46326468512 | https://github.com/Sebraq/appsec-api-lab/actions/runs/46325881905 |

Fechas que muestra GitHub: la ejecución 2 el 29 de noviembre de 2026 y la 3 el 30 de noviembre de 2026.

**Detalle por job (completar con las capturas 2 y 7 de la guía):** cuáles de `tests`, `sast-sca` y `policy` quedaron en rojo en la ejecución 2, y que `release-gate` fue omitido. El listado solo confirma el resultado global de cada ejecución. Localmente el commit de demostración activó las tres puertas, así que deberían verse los tres jobs en rojo.

| Job | Ejecución 1 (`2c41a59`) | Ejecución 2 (`8a2efbe`) |
|---|---|---|
| `tests` | PENDIENTE (captura) | PENDIENTE (captura) |
| `sast-sca` | PENDIENTE (captura) | PENDIENTE (captura) |
| `policy` | PENDIENTE (captura) | PENDIENTE (captura) |
| `release-gate` | PENDIENTE (captura) | PENDIENTE (captura) |

## 4. Guía de capturas

Cada captura del informe lleva: herramienta, propósito, resultado interpretado y vínculo con el archivo que respalda.

| # | Qué capturar | Dónde | Qué debe verse | Respalda |
|---|---|---|---|---|
| 1 | Lista de ejecuciones | Pestaña Actions del repo | La ejecución roja de `demo/bloqueo` y la verde posterior, con mensaje de commit y rama | `ci.yml` |
| 2 | Grafo de la ejecución en rojo | Página del run | `tests`, `sast-sca` y `policy` en rojo y `release-gate` omitido (gris) | B1, B2, B3 |
| 3 | Log de `tests` | Job > paso "Pruebas de controles y regresión" | Líneas `FAILED` de las pruebas D1 y D2 y el resumen `8 failed` | `test_regression_defects.py` |
| 4 | Log de la puerta Semgrep | Job `sast-sca` > "Puerta Semgrep" | La anotación de error en `main.py` y `Semgrep: 1 ERROR (umbral 0)` | `sqli-dynamic-query.yml`, `gates.json` |
| 5 | Log de la política | Job `policy` | `P1: dependencia sin fijar: 'requests>=2.0'` | `policy_check.py` |
| 6 | Anotaciones del resumen | Página del run, bloque Annotations | Errores (rojo) y aviso (amarillo) en la misma lista, para mostrar la diferencia | `ci_gates.py` |
| 7 | Grafo de la ejecución en verde | Página del run | Todo en verde, `release-gate` completado | `ci.yml` |
| 8 | Aviso en la ejecución verde | Anotaciones del run en verde | El aviso `login-without-rate-limit` sin bloquear | T6, `login-without-rate-limit.yml` |
| 9 | Artefactos | Final de la página del run en verde | `pytest-results` y `sast-sca-results` (con SBOM y reportes) | Fase 2 |
| 10 | Commits | `git log --oneline` en terminal y la página de commits | SHA del commit de demostración y del `Revert`, que son los vinculados a cada ejecución | sección 3 |
| 11 | (Opcional) DAST | Actions > dast-zap > Run workflow | Ejecución completada y artefacto `zap-results` | `dast.yml` |

## 5. DAST

`dast.yml` se lanza a mano desde Actions: levanta la API dentro del runner, corre `scripts/run_zap_api_passive.sh` (ZAP con OpenAPI, modo pasivo `-S`) solo contra `127.0.0.1` y sube los reportes como artefacto. Se dejó fuera de las puertas de bloqueo porque descarga una imagen de ZAP de más de 1 GB y sus advertencias son informativas.

## 6. Limitaciones

- La lógica de las puertas (`ci_gates.py` y `policy_check.py`) se probó en local con el commit roto y el corregido. Los archivos YAML de los workflows no se pudieron ejecutar fuera de GitHub, así que la primera ejecución real puede requerir un ajuste.
- La puerta de pip-audit tiene umbral 0, pero no se activó: no hay vulnerabilidades conocidas en las dependencias actuales. No se agregó un paquete vulnerable para forzarla.
- Si pip-audit no puede consultar PyPI, el archivo de salida no existe y la puerta falla. Se prefirió fallar cerrado antes que aprobar sin revisar.
- La evaluación de política no incluye aún la regla Rego de OPA ni la configuración de contenedores e IaC; eso entra en la Fase 6.
