#!/usr/bin/env python3
"""surveiller.py : affiche les jours restants avant expiration des certificats d'un dossier.

Usage : ./surveiller.py DOSSIER
Niveaux : OK (>= 30 jours), ALERTE (< 30 jours), CRITIQUE (< 7 jours).
Code de sortie : 0 tout est OK, 1 au moins une ALERTE, 2 au moins un CRITIQUE.
"""
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509

SEUIL_ALERTE, SEUIL_CRITIQUE = 30, 7


def niveau(jours: int) -> int:
    if jours < SEUIL_CRITIQUE:
        return 2
    if jours < SEUIL_ALERTE:
        return 1
    return 0


def main(dossier: str) -> int:
    maintenant = datetime.now(timezone.utc)
    pire = 0
    for chemin in sorted(Path(dossier).iterdir()):
        if chemin.suffix not in (".crt", ".pem") or not chemin.is_file():
            continue
        donnees = chemin.read_bytes()
        if b"BEGIN CERTIFICATE" not in donnees:     # CRL, cle... : ignore
            continue
        for cert in x509.load_pem_x509_certificates(donnees):
            jours = (cert.not_valid_after_utc - maintenant).days
            n = niveau(jours)
            pire = max(pire, n)
            print(f"{('OK', 'ALERTE', 'CRITIQUE')[n]:<9}{chemin.name:<22}"
                  f"{cert.subject.rfc4514_string():<45}{jours:>6} jours")
    return pire


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage : surveiller.py DOSSIER")
    sys.exit(main(sys.argv[1]))
