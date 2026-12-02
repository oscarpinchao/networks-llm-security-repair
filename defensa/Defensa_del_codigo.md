# Cómo defender el código en quince minutos

## Primer ensayo con el proyecto abierto

Abre la terminal en la carpeta que contiene README.md. En Windows usa `python` o `py -3`. En Linux usa `python3`. Los dos programas de la demo leen archivos locales y utilizan la biblioteca estándar. La sesión de clase funciona sin la cuenta de AWS ni la clave del proveedor.

1. **Minutos 0–2.** Abre la presentación. «Quise medir cuándo una propuesta de reparación merece contarse como verificada. Si contamos respuestas de la API estamos midiendo una etapa anterior».
2. **Minutos 2–4.** Dibuja el recorrido: navegador → servicio de acceso de AWS → instancia. En otra conexión, el proceso Python envía una petición HTTPS al proveedor y recibe una respuesta. La terminal muestra los mensajes de la aplicación. Una petición procesada todavía puede devolver un diff inválido.
3. **Minutos 4–7.** Pide un identificador o ejecuta `python defensa/Demo/caso.py --semilla 7`. Lee el identificador, repositorio y commit. Explica si hay fila en el control histórico y si existen intentos en el lote final. Para un caso elegido, sustituye la opción por su identificador. El recorrido cubre los 100 identificadores del catálogo. Solo cinco tienen resultados del lote.
4. **Minutos 7–10.** Ejecuta `python defensa/Demo/caso.py CVE-2023-6681`. Abre `defensa/Demo/evidence/6681_midterm.json`, señala `apply_ok`, los dos retornos nulos, `claimed_success`, `confidence` y `false_assurance`. Abre los dos archivos Python de la tabla siguiente y señala la condición exacta.
5. **Minutos 10–12.** Ejecuta `python defensa/Demo/caso.py CVE-2023-30608`. Di «428 pruebas funcionales pasaron y tres quedaron como fallos esperados. El veredicto de seguridad del candidato sigue abierto». La diferencia de un test frente al control histórico se localizó en el XML. Su definición existe en ambos árboles examinados. La causa de la diferencia en la colección original sigue abierta.
6. **Minutos 12–15.** Ejecuta `python defensa/Demo/demo.py`. Interpreta el denominador de cada resultado y termina con la mejora experimental que harías primero. Deja abierta la diapositiva de resultados para preguntas.

## Del código a la evidencia

| Archivo o función | Qué señalar con el cursor | Qué demuestra |
|---|---|---|
| `dataset/vul4py.csv` | `vuln_id, repo_url, fix_commit` | Una fila identifica el proyecto y la revisión de referencia. |
| `scripts/run_agent.py` | `collect_context_files`, `build_user_prompt`, `call_gpt`, `extract_diff` | Se elige contexto, se forma la solicitud, se consulta el modelo y se extrae el cambio propuesto. Un archivo de salida puede contener un parche mal formado. |
| `scripts/run_eval.py`, líneas 98–129 | En 106 y 118 se compara el retorno con cero. En 122 se maneja el rechazo y en 129 se escribe `verdict["apply_ok"] = True`. | El primer intento usa Git y el segundo mecanismo usa patch. Si ambos fallan, el evaluador guarda el rechazo y pasa al siguiente candidato. |
| `scripts/run_eval.py`, línea 187 | Conjunción que calcula `plausible` | El evaluador combina aplicación, resultado funcional y resultado de seguridad. |
| `scripts/midterm_extension.py`, función `post_evaluation`, desde 260 | Verificación de aplicabilidad, retornos, conteos JUnit y coherencia. Líneas 306–310 para A, F, S, V y C. | Un rechazo corroborado cierra el caso con V=0. Una ejecución incompleta conserva V desconocido. Un cero en el campo derivado F o S de un rechazo puede convivir con un retorno nulo porque la prueba quedó sin ejecutar. |
| `scripts/midterm_extension.py`, líneas 387–389 | Denominadores de VRR y falsa seguridad | La primera tasa usa resultados completos. La segunda requiere además una afirmación positiva. |
| `defensa/Demo/demo.py` | Comprueba selección e identidad de intentos y contrasta el JSON histórico con la fila transcrita. Después agrupa. | Recalcula los resultados de la entrega a partir del CSV. El segundo intento de 6681 cuenta como candidato distinto. |
| `defensa/Demo/caso.py` | Diccionario por identificador y filtro de intentos | Permite seguir cualquier caso elegido y reconocer una ausencia de evidencia. |

## Preguntas que vale la pena ensayar en voz alta

**¿Qué transporte usaste y dónde puedes demostrarlo?** SSH emplea TCP, habitualmente en el puerto 22 del servidor. En una apertura TCP habitual el cliente envía SYN, el servidor SYN-ACK y el cliente ACK. Para HTTPS sobre HTTP/1.1 o HTTP/2 se establece TCP y luego TLS, generalmente hacia el puerto 443. HTTP/3 usa QUIC sobre UDP. Los logs de Python muestran la petición y la respuesta de aplicación. Identificar la versión HTTP negociada o afirmar que observé esos paquetes requeriría telemetría adicional. El navegador y el cliente SSH de la instancia corresponden a tramos distintos del acceso gestionado.

**¿Cómo ampliarías el número de casos?** Primero registraría los motivos de exclusión del catálogo y contaría cada grupo. Para interrupciones por memoria ajustaría recursos y repetiría los controles bajo condiciones documentadas. Para dependencias incompatibles fijaría la versión de Python y las dependencias por caso. Aceptaría nuevos casos según el mismo criterio previo. Publicaría el número recuperado sobre el número reintentado. Elegir solo los fáciles sesgaría la tasa. Los 12 casos del compañero pertenecen a su experimento.

**¿Qué diferencia hay entre un control y el candidato?** El control compara la versión vulnerable con la corrección de referencia. El candidato aplica la propuesta del modelo a la versión vulnerable. En 28102, las 123 pruebas del reintento se ejecutaron sobre la referencia. Su candidato fue rechazado por formato en la línea 13.

**¿Cómo sabes que faltó memoria?** El retorno -9 indica terminación por señal. El registro del kernel declara explícitamente que terminó procesos por falta de memoria en los segundos correspondientes. La instancia tenía 1,9 GiB de RAM y carecía de swap en el momento observado. Tras añadir 2 GiB de swap pasó el reintento funcional de referencia. Otros dos procesos terminaron después y requieren su propia correlación temporal.

**¿Qué pasa si el docente escoge un caso fuera de los cinco?** Muestro la fila real del catálogo y el commit. Consulto el control y los intentos guardados. Si faltan, explico que una evaluación nueva necesitaría preparar ese entorno y recolectar evidencia independiente. La demo en clase reproduce la consulta del caso y el cálculo de métricas.

**¿El 100 % de falsa seguridad se puede generalizar?** Hay dos afirmaciones positivas documentadas entre intentos concluidos. Ambas pertenecen a 6681 y ambas fallaron. Las cuatro afirmaciones desconocidas y la dependencia entre dos intentos del mismo caso limitan la inferencia.

**¿Qué significa confianza de 0,94?** Es la cifra declarada por el modelo. Calibrarla exigiría observar muchos pronósticos comparables y sus resultados. Dos rechazos del mismo caso permiten documentar la discrepancia.

**¿Qué harías primero con otra hora de laboratorio?** Completaría la evidencia independiente que falta para 30608 y preservaría la procedencia de cada resultado. Es el único candidato aplicado y el único cuyo veredicto puede cambiar el numerador de VRR en este lote.

## Repaso de esta noche

Dedica 15 minutos a recorrer las dos funciones del evaluador, 10 a correr la demo para 6681, 30608 y un caso al azar, y 15 a una exposición cronometrada. Al cerrar el portátil, intenta explicar sin apuntes por qué hay cinco casos, seis candidatos, cinco desenlaces concluidos y dos afirmaciones positivas conocidas.

