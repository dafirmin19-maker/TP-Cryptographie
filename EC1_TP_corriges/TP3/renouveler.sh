#!/usr/bin/env bash
# renouveler.sh : renouvelle le certificat du serveur s'il expire dans moins de 30 jours (TP 3, etape 6)
# PKI = dossier du TP 2 (inter.cnf, inter/, racine/), TLS = dossier des fichiers nginx
set -euo pipefail

PKI="${PKI:-/opt/pki}"
TLS="${TLS:-/etc/nginx/tls}"
SEUIL_JOURS="${SEUIL_JOURS:-30}"
NOM="www.tp.local"

# Ne renouveler que si le certificat expire dans moins de SEUIL_JOURS jours
if openssl x509 -in "$TLS/serveur_chaine.crt" -noout -checkend $((SEUIL_JOURS * 86400)); then
  echo "Certificat valide pour plus de $SEUIL_JOURS jours : rien a faire."
  exit 0
fi

travail="$(mktemp -d)"
trap 'rm -rf "$travail"' EXIT
umask 077
cd "$PKI"

# 1. Nouvelle cle et nouvelle demande
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$travail/serveur.key"
openssl req -new -key "$travail/serveur.key" -subj "/CN=$NOM" \
  -addext "subjectAltName=DNS:$NOM,DNS:tp.local" -out "$travail/serveur.csr"

# 2. Signature par l'AC intermediaire
openssl ca -batch -config inter.cnf -extensions ext_serveur -days 90 \
  -in "$travail/serveur.csr" -out "$travail/serveur.crt"

# 3. Verification de la chaine avant tout deploiement
openssl verify -CAfile racine/racine.crt -untrusted inter/inter.crt \
  -verify_hostname "$NOM" "$travail/serveur.crt"
cat "$travail/serveur.crt" inter/inter.crt > "$travail/serveur_chaine.crt"

# 5. Conserver l'ancien certificat et l'ancienne cle (pour revenir en arriere)
archive="$TLS/archive/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$archive"
cp -p "$TLS/serveur_chaine.crt" "$TLS/serveur.key" "$archive/"

# 4. Installer, tester la configuration, recharger sans interruption
install -m 600 "$travail/serveur.key" "$TLS/serveur.key"
install -m 644 "$travail/serveur_chaine.crt" "$TLS/serveur_chaine.crt"
nginx -t
nginx -s reload
echo "Renouvellement reussi. Ancienne version conservee dans $archive"
