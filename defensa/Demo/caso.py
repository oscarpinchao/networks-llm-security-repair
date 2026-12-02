"""Consulta un caso de Vul4Py desde los archivos versionados. Python 3."""
import argparse
import csv
import random
from pathlib import Path

DEMO = Path(__file__).resolve().parent
ROOT = DEMO.parents[1]


def leer(ruta, separador=","):
    with ruta.open(encoding="utf-8-sig", newline="") as archivo:
        return list(csv.DictReader(archivo, delimiter=separador))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("id", nargs="?", help="CVE o GHSA elegido por el docente")
    cli.add_argument("--semilla", type=int, help="Repetir un sorteo")
    args = cli.parse_args()
    catalogo = {r["vuln_id"]: r for r in leer(ROOT / "dataset/vul4py.csv")}
    caso = args.id.upper() if args.id else random.Random(args.semilla).choice(sorted(catalogo))
    if caso not in catalogo:
        cli.error("El identificador no figura en dataset/vul4py.csv")
    print("1. Catálogo:", caso, "|", len(catalogo), "identificadores")
    print("   Proyecto:", catalogo[caso]["repo_url"])
    print("   Commit de referencia:", catalogo[caso]["fix_commit"])
    base = leer(ROOT / "results/midterm/scan_report_baseline.tsv", "\t")
    fila = next((r for r in base if r["cve_id"] == caso), None)
    print("2. Control histórico:", fila["status"] if fila else "sin fila en este TSV")
    if fila:
        print("   Funcional vulnerable / referencia (PFES):", fila["fv_pfes"], "/", fila["ff_pfes"])
    if caso == "CVE-2024-28102":
        print("   Ejecución posterior en EC2: INFRA_BROKEN. Reintento funcional de referencia: 123 passed.")
    intentos = [r for r in leer(DEMO / "results.csv") if r["cve"] == caso]
    print("3. Candidatos documentados en la entrega:", len(intentos))
    for r in intentos:
        print("  ", r["attempt"], "| aplicación:", r["apply"], "| funcional:", r["functional"],
              "| seguridad:", r["security"], "| verificado:", r["verified"], "|", r["detail"])
    if not intentos:
        print("   Fuera de la selección final de cinco. El catálogo permite identificar el caso.")


if __name__ == "__main__":
    main()

