| Indicador | Valor | Fuente |
|---|---|---|
| Pruebas de `secure/` | 34 pasan, 0 fallan | `reports/remediation/regresion-secure.txt` |
| Regresión sobre `vulnerable/` | 8 fallan, 3 pasan | `regresion-sobre-vulnerable.txt` |
| Controles con al menos una prueba que pasa | 5/5 | `regresion-secure.txt` |
|   R1 propiedad del recurso (BOLA) | 5 pruebas | `regresion-secure.txt` |
|   R2 rol admin (acceso por función) | 3 pruebas | `regresion-secure.txt` |
|   R3 consulta SQL parametrizada | 8 pruebas | `regresion-secure.txt` |
|   R4 validación de tokens | 5 pruebas | `regresion-secure.txt` |
|   R5 validación de entradas | 8 pruebas | `regresion-secure.txt` |
| Reproducción antes (vulnerable) | 4 defectos reproducidos, 2 usos legítimos funcionan | `antes-vulnerable.txt` |
| Reproducción después (secure) | 4 defectos corregidos, 0 siguen, 2 usos legítimos funcionan | `despues-secure.txt` |
| Semgrep sobre `vulnerable/` | 3 ERROR, 1 WARNING | `reports/semgrep-vulnerable.json` |
| Semgrep sobre `secure/` | 0 ERROR, 1 WARNING | `reports/semgrep-secure.json` |
| pip-audit | 0 vulnerabilidades en 21 paquetes | `reports/pip-audit-secure.json` |
| SBOM CycloneDX | 22 componentes | `sbom/sbom-secure.cdx.json` |
| Checkov `infra/insecure` | 10 pasan, 13 fallan, 0 omitidos | `reports/iac/checkov-insecure.json` |
| Checkov `infra/secure` | 24 pasan, 0 fallan, 4 omitidos | `reports/iac/checkov-secure.json` |
| OPA pruebas unitarias | 8/8 | `reports/opa/opa-test.txt` |
| OPA entrada denegada | 4 reglas deny activadas | `reports/opa/eval-denied.txt` |
| Trivy sobre la imagen | 0 CRITICAL, 6 HIGH | `reports/container/trivy-image.*` |
| ZAP `zap-api-passive-console-antes.txt` | 11 URLs, 0 FAIL, 2 WARN, 117 PASS | `reports/zap/zap-api-passive-console-antes.txt` |
| ZAP `zap-api-passive-console.txt` | 11 URLs, 0 FAIL, 0 WARN, 119 PASS | `reports/zap/zap-api-passive-console.txt` |
| ZAP `zap-baseline-console.txt` | 3 URLs, 0 FAIL, 1 WARN, 67 PASS | `reports/zap/zap-baseline-console.txt` |
