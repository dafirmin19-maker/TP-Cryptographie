#!/usr/bin/env bash
# pki.sh : construit la PKI du TP 2, etapes 2 a 4 (racine, intermediaire, serveur, client alice)
# Usage : ./pki.sh   (a lancer dans le dossier qui contient racine.cnf et inter.cnf)
set -euo pipefail

cd "$(dirname "$0")"
umask 077                                   # les cles privees ne sont lisibles que par nous

# ---------- Arborescence ----------
for ac in racine inter; do
  mkdir -p "$ac"/{newcerts,crl}
  : > "$ac/index.txt"
  echo 1000 > "$ac/serial"
  echo 1000 > "$ac/crlnumber"
done

# ---------- Etape 2 : AC racine (P-384, 10 ans) ----------
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out racine/racine.key
openssl req -x509 -new -key racine/racine.key -sha384 -days 3650 \
  -subj "/C=BF/O=Universite TP/CN=Racine TP" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:1" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" \
  -addext "subjectKeyIdentifier=hash" -out racine/racine.crt

# ---------- Etape 3 : AC intermediaire (P-256, 5 ans) ----------
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out inter/inter.key
openssl req -new -key inter/inter.key \
  -subj "/C=BF/O=Universite TP/CN=Intermediaire TP" -out inter/inter.csr
openssl ca -batch -config racine.cnf -extensions ext_inter -days 1825 \
  -in inter/inter.csr -out inter/inter.crt

# ---------- Etape 4 : certificat de serveur ----------
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out serveur.key
openssl req -new -key serveur.key -subj "/CN=www.tp.local" \
  -addext "subjectAltName=DNS:www.tp.local,DNS:tp.local" -out serveur.csr
openssl ca -batch -config inter.cnf -extensions ext_serveur -days 90 \
  -in serveur.csr -out serveur.crt

# ---------- Etape 4 : certificat de client alice@tp.local ----------
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out alice.key
openssl req -new -key alice.key -subj "/CN=alice@tp.local" -out alice.csr
openssl ca -batch -config inter.cnf -extensions ext_client -days 90 \
  -in alice.csr -out alice.crt

echo "PKI construite : racine/racine.crt inter/inter.crt serveur.crt alice.crt"
