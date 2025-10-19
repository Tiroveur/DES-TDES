#bin/usr/bin/env python3
# -*- coding: utf-8 -*-
# @author: Tiroveur
from DES import DES
import numpy as np
import time
import unicodedata

class TripleDES:
    """
    La classe TripleDES
    """
    def __init__(self,\
                    key1: str | None = None,\
                    key2: str | None = None,\
                    key3: str | None = None):
        """
        initialisation possible avec des clefs
        """
        # Les 3 instances de DES necessaires
        self.d = DES()
        
        # tous les caracteres possibles 
        self.all_characters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,;:!?\"'()-_@#$%^&*+=/\\|<>[]{\\}~`"
        self.temps_chiffrement = (0,0)
        self.temps_dechiffrement = (0,0)   
        if (key1 == key2) and (key2 == key3) and key2 is not None:
            self.keys =(self._converion_string_en_bit_array(key1),\
                        self._converion_string_en_bit_array(key2),\
                        self._converion_string_en_bit_array(key3))
        else:
            self.keys = None
    
    """ ----------------- FONCTIONS Création texte clair -----------------------------------"""
    def create_plaintext(self, length: int) -> str:
        """
        Crée un texte clair aléatoire de la longueur spécifiée.
            args:
                length (int): La longueur du texte clair à générer.
            returns:
                str: Le texte clair généré.
        """
        return ''.join(np.random.choice(list(self.all_characters), size=length))

    def filter_printable(self,text: str) -> str:
        """
        Filtre les éléments pour savoir si ils sont printables ou pas.
            args:
                text (str) : Le texte à check.
            returns:
                str : le texte corrigé.
        """
        nettoye = ''.join(c for c in text if unicodedata.category(c)[0] != 'C')
        return nettoye
    
    def truncate(self,text: str, length: int = 50) -> str:
        """
        Retourne les `length` premiers caractères d'une chaîne, ajoute '...' si le texte est plus long.
            
            Args:
                text (str): Le texte à vérifier/tronquer.
                length (int): La longueur maximale à afficher.
                
            Returns:
                str: Le texte tronqué avec '...' si nécessaire.
        """
        return text[:length] + ("..." if len(text) > length else "")
    
    """------------------ FONCTIONS Gestion transformation str -> binaire et str <- binaire """
    def _converion_string_en_bit_array(self, text) -> np.ndarray:
        """
        convertit une chaîne de caractères en un tableau de bits (0 et 1).
            args:
                text (str): La chaîne de caractères à convertir.
            returns:
                np.ndarray: Un tableau numpy de bits (dtype=np.uint8).
        """
        # Pour chaque caractère, on prend son code ASCII (ord)
        # puis on le convertit en 8 bits binaires
        bits = [int(bit) for char in text for bit in format(ord(char), '08b')]
        return np.array(bits, dtype=np.uint8)
    
    """------------------ FONCTIONS Statistique de l'exécution -----------------------------"""
    def get_temps_chiffrement(self) -> tuple[int, int]:
        """
        Retourne le temps d'exécution du chiffrement.
            returns:
                tuple[int, int]: Le temps en secondes et millisecondes.
        """
        return self.temps_chiffrement
    
    def get_temps_dechiffrement(self) -> tuple[int, int]:
        """
        Retourne le temps d'exécution du déchiffrement.
            returns:
                tuple[int, int]: Le temps en secondes et millisecondes.
        """
        return self.temps_dechiffrement
    
    """------------------ FONCTIONS Principales d'encryptage et decryptage -----------------"""
    def encrypt(self, plaintext, keys:tuple[np.ndarray,np.ndarray,np.ndarray] | None=None) -> tuple[str, str, tuple[np.ndarray,np.ndarray,np.ndarray]]:
        """
        Encrypte le texte en clair avec l'algorithme DES.
            args:
                plaintext (str): Le texte en clair à encrypter.
            returns:
                str: Le texte chiffré version bianire.
                str: Le texte chiffré version plaintext.
                tuple: Les 3 clefs associés à l'encodage.
        """
        self.temps_init = time.time()
        if keys is None:
            if self.keys is None:
                des_key1 = self.d.generer_des_key()
                des_key2 = self.d.generer_des_key()
                des_key3 = self.d.generer_des_key()
                keys = (des_key1, des_key2, des_key3)
        
        
        bits_chiffres,_,_ = self.d.encrypt(plaintext,keys[0])
        res2 = self.d.decrypt(bits_chiffres, keys[1],est_texte_en_bits=True)
        bits_chiffres,char,_ = self.d.encrypt(res2,keys[2])
        
        self.temps_fin = time.time()
        delta = self.temps_fin - self.temps_init
        secondes = int(delta)
        millisecondes = int((delta-secondes) * 1000)
        self.temps_chiffrement = (secondes, millisecondes)
        return bits_chiffres,char,keys
    
    def decrypt(self, text:str, keys:tuple[np.ndarray,np.ndarray,np.ndarray], **keyargs) -> str:
        """
        Décrypte le texte chiffré avec l'algorithme DES.
            args:
                text (str): Le texte chiffré à décrypter.
                key (str): La clé de déchiffrement (doit mesurer 8 caractères).
            returns:
                str: Le texte en clair.
        """
        self.temps_init = time.time()
        
        if keys is None:
            keys = self.keys
        if keyargs.get("est_texte_en_bits") is None:  
            res1 = self.d.decrypt(text, keys[2])
        else:
            res1 = self.d.decrypt(text, keys[2], est_texte_en_bits=True)
            
        bits_temp, _, _ = self.d.encrypt(res1, keys[1])
        texte_final = self.d.decrypt(bits_temp, keys[0], est_texte_en_bits=True)
        
                
        self.temps_fin = time.time()
        delta = self.temps_fin - self.temps_init
        secondes = int(delta)
        millisecondes = int((delta-secondes) * 1000)
        
        self.temps_dechiffrement = (secondes, millisecondes)
        return texte_final

if __name__ == "__main__":
    triple_des = TripleDES()
    plaintext =  triple_des.create_plaintext(128)
    bits_chiffres,elt,key = triple_des.encrypt(plaintext)
    stat_chiff = triple_des.get_temps_chiffrement()
    res1 = triple_des.decrypt(elt, key)
    stat_dechiff1 = triple_des.get_temps_dechiffrement()
    res2 = triple_des.decrypt(bits_chiffres, key,est_texte_en_bits=True)
    stat_dechiff2 = triple_des.get_temps_dechiffrement()

    # Cadre autour des textes
    print("="*55)
    print("Résultat du chiffrement et déchiffrement TRIPLE DES".center(55))
    print("="*55)

    print(f"{'Texte clair:':40} {triple_des.truncate(plaintext,60)}")
    print(f"{'Texte chiffré:':40} {triple_des.truncate(triple_des.filter_printable(elt),60)}")
    print(f"{'Texte déchiffré version txt:':40} {triple_des.truncate(res1,60)}")
    print(f"{'Texte déchiffré version bit:':40} {triple_des.truncate(res2,60)}")

    if plaintext == res1:
        print("\nLe texte déchiffré version txt, correspond au texte original !")
    else:
        print("Le texte déchiffré version txt, ne correspond pas au texte original !")

    if plaintext == res2:
        print("Le texte déchiffré version bit, correspond au texte original !")
    else:
        print("Le texte déchiffré version bit, ne correspond pas au texte original !")

    print("\n" + "-"*50)
    print("Temps d'exécution".center(50))
    print("-"*50)
    print(f"{'Chiffrement:':30} {stat_chiff[0]} s et {stat_chiff[1]} ms")
    print(f"{'Déchiffrement méthode 1:':30} {stat_dechiff1[0]} s et {stat_dechiff1[1]} ms")
    print(f"{'Déchiffrement méthode 2:':30} {stat_dechiff2[0]} s et {stat_dechiff2[1]} ms")
    print("="*50)
