"""coffre.py : mini-coffre de fichiers chiffre par mot de passe (TP 1, EC1).

Format du fichier chiffre (version CFR1) :
    CFR1 (4) | t (4) | m (4) | p (4) | sel (16) | nonce (12) | chiffre + etiquette

Les 44 premiers octets (l'en-tete) puis le nom du fichier forment les
donnees associees (AAD) : ils sont authentifies sans etre chiffres.
"""
import os
import struct

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIE = b"CFR1"
T, M, P = 3, 128 * 1024, 4          # temps, memoire (Kio), parallelisme
TAILLE_SEL, TAILLE_NONCE = 16, 12
TAILLE_ENTETE = 4 + 12 + TAILLE_SEL + TAILLE_NONCE   # 44 octets


def cle_maitresse(mot_de_passe: str, sel: bytes, t: int = T, m: int = M,
                  p: int = P) -> bytes:
    """Argon2id -> 32 octets."""
    return hash_secret_raw(
        secret=mot_de_passe.encode("utf-8"), salt=sel,
        time_cost=t, memory_cost=m, parallelism=p,
        hash_len=32, type=Type.ID,
    )


def sous_cle(maitresse: bytes, usage: bytes) -> bytes:
    """HKDF-SHA256 avec info = b"coffre-v1|" + usage -> 32 octets."""
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None,
        info=b"coffre-v1|" + usage,
    ).derive(maitresse)


def _cle_chiffrement(mot_de_passe, sel, t, m, p) -> bytes:
    return sous_cle(cle_maitresse(mot_de_passe, sel, t, m, p), b"chiffrement")


def chiffrer(mot_de_passe: str, nom: str, donnees: bytes) -> bytes:
    """Chiffre `donnees` ; `nom` est lie au chiffre par les donnees associees."""
    sel = os.urandom(TAILLE_SEL)
    nonce = os.urandom(TAILLE_NONCE)
    entete = MAGIE + struct.pack(">III", T, M, P) + sel + nonce
    cle = _cle_chiffrement(mot_de_passe, sel, T, M, P)
    aad = entete + nom.encode("utf-8")
    return entete + AESGCM(cle).encrypt(nonce, donnees, aad)


def lire_entete(blob: bytes):
    """Rend (t, m, p, sel, nonce) ; refuse tout identifiant de format inconnu."""
    if len(blob) < TAILLE_ENTETE or blob[:4] != MAGIE:
        raise ValueError("format inconnu")
    t, m, p = struct.unpack(">III", blob[4:16])
    return t, m, p, blob[16:32], blob[32:44]


def dechiffrer(mot_de_passe: str, nom: str, blob: bytes) -> bytes:
    """Rend les donnees ou leve cryptography.exceptions.InvalidTag."""
    t, m, p, sel, nonce = lire_entete(blob)
    cle = _cle_chiffrement(mot_de_passe, sel, t, m, p)
    aad = blob[:TAILLE_ENTETE] + nom.encode("utf-8")
    return AESGCM(cle).decrypt(nonce, blob[TAILLE_ENTETE:], aad)


def rechiffrer(ancien_mdp: str, nouveau_mdp: str, nom: str, blob: bytes) -> bytes:
    """Change le mot de passe (et passe aux parametres courants T, M, P)."""
    return chiffrer(nouveau_mdp, nom, dechiffrer(ancien_mdp, nom, blob))
