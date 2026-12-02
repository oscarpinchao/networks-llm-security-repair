# Entrega individual · Vul4Py

**Para entregar:** Paper_EN.pdf, Presentacion_EN.pptx y, si se solicita el código fuente del paper, Overleaf_Vul4Py.zip. Presentacion_EN.pdf sirve como respaldo para el proyector. La fuente se compiló con pdfLaTeX y la clase IEEEtran, en modo journal de una columna. Abra el ZIP de Overleaf como proyecto y seleccione main.tex. Los recortes de terminal están incluidos.

**Para estudiar:** lea Guia_Teorica_ES.pdf y después ensaye con Guion_ES.pdf. La presentación incorpora notas del orador en español. La sección final del guion explica qué mostrar si se interrumpe la conexión.

**Demo de clase, sin clave ni conexión:** descomprima el ZIP completo, abra una terminal en Demo y ejecute "python demo.py" en Windows o "python3 demo.py" en Linux. La primera salida son seis candidatos; al final aparecerán 1/5 casos aplicables, 1/6 candidatos aplicables, cobertura 5/6 y VRR de los intentos concluidos 0/5. Compare con demo_output.txt. La demo recalcula resultados del experimento ya realizado. Para mostrar entradas, use results.csv y evidence/6681_midterm.json. Para mostrar evidencia primaria visual, abra las páginas 5, 6 y 8 del paper.

## Repositorio y procedencia

Rama histórica revisada: https://github.com/oscarpinchao/networks-llm-security-repair/tree/experimento-false-assurance
Commit inspeccionado: d173d7c9346ad346635493eac5b1d10b0bcc7f65.
Selección y evaluación nativas incluidas en Demo/evidence. Se verificó el SHA-256 del blob histórico de patch.diff contra el registro nativo de 6681. El SHA de un commit de repositorio y el SHA-256 del parche identifican objetos distintos. Para el segundo intento de 6681 y las mediciones finales se usaron las salidas de la sesión EC2. Esta entrega no atribuye las corridas de diciembre a un commit que no esté confirmado. El directorio de fuentes históricas no se redistribuye.

## Cotejo de solo lectura en EC2

Desde la terminal del proyecto, puede enseñar la revisión actual, los cambios locales y los resultados ya guardados:

    cd ~/proyectos/networks-llm-security-repair
    git rev-parse HEAD
    git status --short
    head -n 1 workspaces/scan_report.tsv
    tail -n 3 "$HOME"/evidencia-vul4py/30608-funcional-*/funcional.log
    cat "$HOME"/evidencia-vul4py/30608-funcional-*/exit_code.txt

El HEAD actual es una referencia útil para el cierre; establecer qué commit se utilizó anteriormente requiere evidencia de aquella ejecución. La copia pública revisada contiene el checkpoint histórico. La entrega final no fue enviada a GitHub ni al aula virtual desde esta sesión.

