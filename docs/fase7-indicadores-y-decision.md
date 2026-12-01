# Fase 7: indicadores y decisión de liberación

Los números salen de las ejecuciones de las fases anteriores. `scripts/collect_metrics.py` los recalcula a partir de los reportes del repositorio (si falta un reporte, el indicador sale como N/D):

```bash
python3 scripts/collect_metrics.py     # escribe reports/metrics/indicadores.md y .json
```

Antes de entregar, correr los scripts en tu equipo y copiar los valores que te dé el script, que son los que respaldan el informe.

## 1. Cobertura de pruebas respecto de los controles definidos

Los cinco requisitos de la Fase 1 son los controles de referencia. Cobertura aquí significa que el control tiene al menos una prueba automatizada que pasa; no es cobertura de líneas.

| Control | Requisito ASVS | Pruebas que lo verifican | Estado |
|---|---|---|---|
| R1 propiedad del recurso | v5.0.0-8.2.2 | 5 | Cubierto |
| R2 rol admin | v5.0.0-8.2.1 | 3 | Cubierto |
| R3 consulta SQL parametrizada | v5.0.0-1.2.4 | 8 | Cubierto |
| R4 validación de tokens | v5.0.0-9.1.1, 9.1.2, 9.2.1 | 5 | Cubierto |
| R5 validación de entradas | v5.0.0-2.2.1 | 8 | Cubierto |
| **Total** | | **5 de 5 controles; 34 pruebas pasan en `secure/`** | |

Los conteos por control suman 29 y no 34 porque cada prueba se asigna a un solo control; las 5 restantes (solicitud sin token, mensaje genérico del login, creación de notas y las dos de cabeceras) son de apoyo y no se atribuyen a ninguno.

**Capacidad de detección.** Las mismas pruebas de regresión contra `vulnerable/` dan **8 fallos y 3 aciertos**: fallan las de los cuatro defectos y pasan las tres que verifican uso legítimo. Es la evidencia de que las pruebas detectan los defectos y no pasan por costumbre.

## 2. Hallazgos validados por categoría

Categorías de OWASP Top 10 2021. "Demostrado" significa que existe una prueba reproducible del abuso; "revisión" significa que se confirmó leyendo el código; los hallazgos de herramientas no se presentan como vulnerabilidades demostradas.

| Categoría | Hallazgo | Cómo se confirmó | Estado |
|---|---|---|---|
| A01 Control de acceso | D1: BOLA en `/notes/{id}` | Demostrado (antes 200 con contenido ajeno, después 403) | Corregido y verificado |
| A01 Control de acceso | D3: `/admin/users` sin control de rol | Demostrado (antes 200 para un usuario normal, después 403) | Corregido y verificado |
| A03 Inyección | D2: inyección SQL en `/notes/search` | Demostrado; Semgrep lo marcó con regla propia | Corregido y verificado |
| A02 Fallas criptográficas | D4: clave JWT en el código y tokens sin expiración | Demostrado con un token de admin falsificado; Semgrep lo marcó | Corregido y verificado |
| A02 Fallas criptográficas | H5: contraseñas con MD5 sin sal | Revisión de código | Corregido (scrypt con sal); sin prueba dedicada |
| A07 Autenticación | H6: el login distingue "usuario no existe" de "clave incorrecta" | Revisión de código | Corregido y verificado en `secure/` (`test_03f`) |
| A05 Configuración | Cabeceras faltantes (ZAP 10021 y 90004, riesgo bajo) | Reporte de ZAP, 2 alertas | Corregido en código; falta repetir ZAP |
| A05 Configuración | Terraform inseguro de laboratorio (13 checks fallan) | Reporte de Checkov | Corregido en `infra/secure` (0 fallos, 4 omitidos justificados) |
| A06 Componentes vulnerables | Imagen base con 6 HIGH (3 CVE en libpam, libzstd1 y zlib1g) | Reporte de Trivy | Parche aplicado en el `Dockerfile`; falta repetir el escaneo |

**Conteo:** 4 defectos demostrados y corregidos con retest; 2 confirmados por revisión (1 verificado en la versión corregida, 1 sin prueba dedicada); 3 observaciones de herramientas, de las cuales 1 está cerrada y 2 esperan una nueva ejecución. pip-audit no encontró vulnerabilidades en las 21 dependencias.

**Riesgos que ninguna herramienta marcó como falla pero siguen abiertos:** ver sección 5.

## 3. Resultados de las puertas de seguridad

| Puerta | Qué comprueba | Último resultado | Evidencia |
|---|---|---|---|
| `tests` | 34 pruebas de controles y regresión | Pasa | Ejecuciones #1 y #3 de `security-gates` |
| `sast-sca` | Semgrep (umbral 0 ERROR) y pip-audit (umbral 0 vulnerabilidades) | Pasa: 0 ERROR, 0 vulnerabilidades en 21 paquetes; 1 aviso | Ejecuciones #1 y #3 |
| `policy` | Dependencias fijadas con hash, acciones por SHA, permisos mínimos | Pasa | Ejecuciones #1 y #3 |
| Bloqueo demostrado | Commit con 3 defectos reintroducidos | **Bloqueó** (ejecución #2, `2c41a59`); tras el revert pasó (ejecución #3, `8a2efbe`) | `docs/fase5-cicd.md` |
| `iac` (Checkov) | Terraform corregido y Dockerfile | Pasa en local (0 fallos); el contraste insecure falla como debe (13) | `reports/iac/` |
| `opa` | Política del contenedor | Pasa en local: 8/8 pruebas, entrada permitida sin `deny`, entrada denegada con 4 | `reports/opa/` |
| `container` (Trivy) | CRITICAL con corrección bloquea; HIGH avisa | En local: 0 CRITICAL (no bloquea) y 6 HIGH (avisa) | `reports/container/trivy-image.txt` |
| ZAP pasivo (manual) | 11 URLs por OpenAPI | 0 FAIL y 2 WARN en las dos corridas | `reports/zap/` |

Pendiente de evidencia: la primera ejecución en GitHub del workflow `container-iac-gates`. Hasta que no exista, las tres últimas puertas de contenedores y de infraestructura constan solo como ejecuciones locales.

## 4. Cuadro de indicadores

| Indicador | Valor |
|---|---|
| Controles definidos con prueba automatizada | 5 de 5 |
| Pruebas pasando en `secure/` | 34 de 34 |
| Defectos demostrados / corregidos con retest | 4 / 4 |
| Hallazgos confirmados por revisión / corregidos | 2 / 2 |
| Semgrep: `vulnerable/` → `secure/` | 3 ERROR → 0 ERROR (1 aviso en ambas) |
| pip-audit | 0 vulnerabilidades en 21 paquetes |
| Componentes en el SBOM | 22 |
| Checkov: `insecure` → `secure` | 13 fallos → 0 fallos (4 omitidos con justificación) |
| Trivy sobre la imagen | 0 CRITICAL, 6 HIGH (antes del parche) |
| ZAP pasivo por OpenAPI | 11 URLs, 0 FAIL, 2 WARN |
| Bloqueos demostrados en CI | 1 (ejecución #2) con recuperación (ejecución #3) |

## 5. Riesgos residuales y tratamiento

| ID | Riesgo | Nivel | Tratamiento propuesto | ¿Condiciona la liberación? |
|---|---|---|---|---|
| RR1 | El login no limita intentos (amenaza T6, aviso permanente de Semgrep) | Medio | Límite por usuario e IP, con prueba automatizada que compruebe el bloqueo tras N intentos | Sí |
| RR2 | 6 HIGH del sistema operativo en la imagen | Medio | Reconstruir con el parche ya incluido en el `Dockerfile` y repetir Trivy; si alguno persiste sin parche, aceptación escrita con fecha de revisión | Sí |
| RR3 | Cabeceras corregidas pero sin nueva corrida de ZAP | Bajo | Repetir `run_zap_api_passive.sh` y confirmar que desaparecen las 2 advertencias | No, se cierra con evidencia |
| RR4 | DAST pasivo y sin autenticación: no ejercita rutas protegidas ni prueba ataques | Medio | ZAP autenticado con token de prueba y escaneo activo, solo contra el laboratorio | No para el laboratorio; sí si el servicio se expone |
| RR5 | Sin TLS ni registro de eventos de seguridad (login fallidos, 403) | Medio | Terminar TLS en un proxy y registrar los eventos con identificador de solicitud | Sí, como requisito de despliegue |
| RR6 | Imagen base fijada por etiqueta y no por digest (aviso W1 de OPA) | Bajo | Fijar el digest sha256 y actualizarlo con una revisión periódica | No |
| RR7 | Workflow `container-iac-gates` sin ejecución registrada en GitHub | Bajo | Ejecutarlo y guardar el enlace y las capturas | Sí, para cerrar la evidencia |
| RR8 | Cuatro omisiones en Checkov y Terraform sin `validate`/`plan` | Bajo | Revisar las omisiones al pasar a recursos reales y validar con Terraform | No |

## 6. Decisión de liberación: CONDICIONAR

**No se aprueba todavía el paso a producción, y tampoco se rechaza.**

A favor: los cuatro defectos demostrados están corregidos con retest en condiciones equivalentes y con pruebas de regresión que fallan sobre la versión vulnerable; Semgrep y pip-audit no reportan hallazgos bloqueantes; los controles de CI funcionaron en la ejecución que debía bloquear y se recuperaron en la siguiente; la imagen no tiene hallazgos CRITICAL y corre sin privilegios.

En contra: el login sigue sin límite de intentos (RR1), que es un riesgo reconocido desde el modelo de amenazas, y una parte de la evidencia aún no existe (repetir Trivy, repetir ZAP, ejecutar `container-iac-gates`). El criterio de la actividad pide que la decisión descanse en controles ejecutados; aprobar con esos tres huecos sería afirmar más de lo que está comprobado.

**Condiciones para pasar a aprobado:**

1. Implementar y probar el límite de intentos del login (RR1).
2. Reconstruir la imagen, repetir Trivy y documentar el resultado; todo hallazgo que persista necesita aceptación escrita (RR2).
3. Ejecutar `container-iac-gates` en GitHub con resultado verde y guardar la evidencia (RR7).
4. Repetir ZAP y confirmar que las dos advertencias desaparecen (RR3).
5. Entregar el servicio detrás de TLS y con registro de eventos de seguridad (RR5).

La aceptación de cualquier riesgo residual que se decida no corregir la firma el responsable del servicio. **Aprobador: PENDIENTE.**

## 7. Limitaciones de medición

- No se midió cobertura de líneas; "cobertura" se refiere a controles con prueba, no a código ejecutado.
- Las pruebas se cuentan por función de prueba, y las parametrizadas cuentan una vez por caso.
- Las reglas de Semgrep son tres reglas propias del laboratorio, no un conjunto estándar; un resultado sin hallazgos no equivale a ausencia de otras clases de fallas. Se vio con BOLA y el control de rol, que Semgrep no detecta.
- pip-audit y Trivy dependen de bases de vulnerabilidades en la fecha de la ejecución; deben repetirse en cada construcción.
- ZAP se ejecutó en modo pasivo y sin autenticación; las reglas activas que aparecen como PASS en su consola no se ejecutaron.
- H5 (MD5) se confirmó por lectura de código y la corrección no tiene una prueba dedicada.
- Los resultados de CI en GitHub se tomaron del listado de ejecuciones; el detalle por job se completa con las capturas de la Fase 5.

## 8. Guía de capturas

| # | Qué capturar | Respalda |
|---|---|---|
| 1 | Salida de `python3 scripts/collect_metrics.py` completa | Secciones 1, 3 y 4 |
| 2 | `reports/remediation/regresion-sobre-vulnerable.txt` con 8 fallos y 3 aciertos | Capacidad de detección |
| 3 | Pestaña Actions con las tres ejecuciones de `security-gates` y la de `container-iac-gates` | Sección 3 |
| 4 | Tabla de Trivy antes y después del parche | RR2 |
| 5 | Consola de ZAP antes y después de las cabeceras | RR3 |
