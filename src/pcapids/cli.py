"""Interface en ligne de commande de pcap-ids."""

import argparse
from collections.abc import Sequence

from pcapids import __version__

# Codes de sortie, identiques à mini-siem (EF-11)
EXIT_OK = 0  # analyse terminée, aucune alerte
EXIT_ALERTS = 1  # analyse terminée, au moins une alerte
EXIT_USAGE = 2  # erreur d'utilisation (argparse utilise déjà ce code)
EXIT_UNREADABLE = 3  # capture illisible


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pcap-ids",
        description="Analyse des captures réseau (.pcap, .pcapng) et signale les attaques.",
    )
    parser.add_argument("files", nargs="*", metavar="CAPTURE", help="fichiers .pcap ou .pcapng")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.files:
        parser.error("indiquez au moins une capture")
    # L'analyse arrive lundi : pour l'instant, on vérifie seulement la chaîne complète.
    print(f"{len(args.files)} capture(s) à analyser (analyse pas encore implémentée)")
    return EXIT_OK
