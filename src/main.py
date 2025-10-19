#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# @author: Tiroveur
"""
Programme principal pour le chiffrement et le déchiffrement avec DES ou Triple DES.

Usage (non-interactif) :
    python main.py --algo des --mode encrypt --text "Hello world" --key "MaClefEx"
    python main.py --algo 3des --mode decrypt --text "..." --key1 "Clef1" --key2 "Clef2" --key3 "Clef3"

Ou simplement exécuter :
    python main.py
Un menu interactif s'affichera.
"""

import argparse
from DES import DES
from TripleDES import TripleDES

# =======================================
#             MENU INTERACTIF
# =======================================
def interactive_menu():
    print("=== MENU DE CHIFFREMENT ===")
    print("1. Utiliser DES")
    print("2. Utiliser Triple DES (3DES)")
    choix = input("Choisissez l'algorithme (1 ou 2) : ").strip()

    if choix == "1":
        algo = "des"
        key = input("Entrez la clé (8 caractères max conseillés) : ").strip()
        mode = input("Mode (encrypt / decrypt) : ").strip().lower()
        text = input("Texte à traiter : ").strip()
        args = argparse.Namespace(algo=algo, mode=mode, text=text, key=key,\
                                key1=None, key2=None, key3=None)
    elif choix == "2":
        algo = "3des"
        key1 = input("Clé 1 : ").strip()
        key2 = input("Clé 2 : ").strip()
        key3 = input("Clé 3 : ").strip()
        mode = input("Mode (encrypt / decrypt) : ").strip().lower()
        text = input("Texte à traiter : ").strip()
        args = argparse.Namespace(algo=algo, mode=mode, text=text, key=None,\
                                key1=key1, key2=key2, key3=key3)
    else:
        print("Choix invalide.")
        exit(1)

    return args


# ======================================
#                 MAIN
# ======================================
def main():
    parser = argparse.ArgumentParser(
        description="Programme de chiffrement/déchiffrement avec DES ou Triple DES.",
        epilog="Si aucun argument n'est fourni, un menu interactif s'ouvrira."
    )

    parser.add_argument("--algo", choices=["des", "3des"], help="Algorithme à utiliser : des ou 3des.")
    parser.add_argument("--mode", choices=["encrypt", "decrypt"], help="Mode d'opération.")
    parser.add_argument("--text", help="Texte à chiffrer ou déchiffrer.")
    parser.add_argument("--key", help="Clé unique pour DES.")
    parser.add_argument("--key1", help="Première clé pour Triple DES.")
    parser.add_argument("--key2", help="Deuxième clé pour Triple DES.")
    parser.add_argument("--key3", help="Troisième clé pour Triple DES.")

    args = parser.parse_args()

    # Si aucun argument n’a été donné -> menu interactif
    if not (args.algo or args.mode or args.text or args.key or args.key1 or args.key2 or args.key3):
        args = interactive_menu()

    # --- Sélection de l’algorithme ---
    if args.algo == "des":
        if not args.key:
            cipher = DES()
        else:
            cipher = DES(key=args.key)
    elif args.algo == "3des":
        if not (args.key1 and args.key2 and args.key3):
            cipher = TripleDES()
        else:
            cipher = TripleDES(key1=args.key1, key2=args.key2, key3=args.key3)
    else:
        parser.error("Algorithme non spécifié. Utilisez --algo des ou 3des.")

    # --- Exécution selon le mode ---
    if args.mode == "encrypt":
        bits_chiffres,char,keys = cipher.encrypt(args.text)
        print(f"\n Texte chiffré ({args.algo.upper()}): {char}")
    elif args.mode == "decrypt":
        char = cipher.decrypt(args.text)
        print(f"\n Texte déchiffré ({args.algo.upper()}): {char}")
    else:
        parser.error("Le mode doit être 'encrypt' ou 'decrypt'.")

if __name__ == "__main__":
    main()

# Exemple d'utilisation:
#  >>> python src/main.py --algo des --mode encrypt --text "Helloword" --key AZERTYUI
#  Texte chiffré (DES): ³5ºôíélX4sGfÈ
#
#  ! Il est forment recommendé de renvoyer une sortie binaire qui est plus fiables que les caracteres non imprimables ! 

