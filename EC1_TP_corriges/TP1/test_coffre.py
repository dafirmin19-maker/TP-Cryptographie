"""Tests de securite du coffre (TP 1, etape 3). Lancer : pytest -v"""
import pytest
from cryptography.exceptions import InvalidTag

import coffre

MDP, NOM, DONNEES = "correct horse battery staple", "notes.txt", b"donnees secretes " * 50


@pytest.fixture(scope="module")
def blob():
    return coffre.chiffrer(MDP, NOM, DONNEES)


def test_aller_retour(blob):
    """Correction : on retrouve exactement les donnees."""
    assert coffre.dechiffrer(MDP, NOM, blob) == DONNEES


def test_chiffrement_probabiliste(blob):
    """Sel et nonce neufs : deux chiffrements du meme fichier different."""
    autre = coffre.chiffrer(MDP, NOM, DONNEES)
    assert autre != blob
    assert autre[16:32] != blob[16:32]      # sel
    assert autre[32:44] != blob[32:44]      # nonce


def test_mauvais_mot_de_passe(blob):
    with pytest.raises(InvalidTag):
        coffre.dechiffrer("mauvais mot de passe", NOM, blob)


@pytest.mark.parametrize("position", [coffre.TAILLE_ENTETE, 100, -1])
def test_octet_modifie(blob, position):
    """Integrite : un octet du chiffre ou de l'etiquette modifie est detecte."""
    b = bytearray(blob)
    b[position] ^= 0x01
    with pytest.raises(InvalidTag):
        coffre.dechiffrer(MDP, NOM, bytes(b))


def test_octet_modifie_dans_nonce(blob):
    """Le nonce fait partie de l'en-tete : sa modification est detectee."""
    b = bytearray(blob)
    b[35] ^= 0x01
    with pytest.raises(InvalidTag):
        coffre.dechiffrer(MDP, NOM, bytes(b))


def test_nom_echange(blob):
    """Liaison au contexte : le meme chiffre sous un autre nom est refuse."""
    with pytest.raises(InvalidTag):
        coffre.dechiffrer(MDP, "autre.txt", blob)


def test_format_inconnu(blob):
    with pytest.raises(ValueError):
        coffre.dechiffrer(MDP, NOM, b"XXXX" + blob[4:])


def test_rechiffrement(blob):
    nouveau = coffre.rechiffrer(MDP, "nouveau mdp", NOM, blob)
    assert coffre.dechiffrer("nouveau mdp", NOM, nouveau) == DONNEES
    with pytest.raises(InvalidTag):
        coffre.dechiffrer(MDP, NOM, nouveau)


def test_ancien_fichier_lisible_apres_durcissement(blob, monkeypatch):
    """Evolution : si T, M, P augmentent, les anciens fichiers restent lisibles
    car leurs parametres sont lus dans leur propre en-tete."""
    monkeypatch.setattr(coffre, "T", 4)
    monkeypatch.setattr(coffre, "M", 256 * 1024)
    assert coffre.dechiffrer(MDP, NOM, blob) == DONNEES
    neuf = coffre.chiffrer(MDP, NOM, DONNEES)
    assert int.from_bytes(neuf[4:8], "big") == 4
