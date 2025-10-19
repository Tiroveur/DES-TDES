#bin/usr/bin/env python3
# -*- coding: utf-8 -*-
# @author: Tiroveur
""" 
Module DES algo. DES = DATA ENCRYPTION STANDARD
"""
import numpy as np
import time
import unicodedata

class DES:
    """
    La classe DES
    """
    def __init__(self,key=None):
        self.subkeys = []  # Liste des 16 sous-clés de 48 bits
        self._bite_text = None  # Texte en bits
        self._les_blocs_64_bits = []  # Liste des blocs de 64 bits
        self.liste_finale_de_blocs_chiffres = [] # liste qui contiendra les blocs chiffrés
        self.temps_init = 0 # variable pour mesurer le temps d'execution
        self.temps_fin = 0 # variable pour mesurer le temps d'execution
        
        if key is not None:
            self.key = self._converion_string_en_bit_array(key)
        else:
            self.key = None
        
        # Table IP (Initial Permutation) en 0-based cf https://csrc.nist.gov/files/pubs/fips/46-3/final/docs/fips46-3.pdf
        self.IP = np.array([
            58,50,42,34,26,18,10,2,
            60,52,44,36,28,20,12,4,
            62,54,46,38,30,22,14,6,
            64,56,48,40,32,24,16,8,
            57,49,41,33,25,17,9,1,
            59,51,43,35,27,19,11,3,
            61,53,45,37,29,21,13,5,
            63,55,47,39,31,23,15,7
        ]) - 1  # passage en 0-based pour Python/NumPy
        
        # TABLES IP-1 (Inverse Initial Permutation) en 0-based
        self.IP_inv = np.array([
            40, 8, 48, 16, 56, 24, 64, 32,
            39, 7, 47, 15, 55, 23, 63, 31,
            38, 6, 46, 14, 54, 22, 62, 30,
            37, 5, 45, 13, 53, 21, 61, 29,
            36, 4, 44, 12, 52, 20, 60, 28,
            35, 3, 43, 11, 51, 19, 59, 27,
            34, 2, 42, 10, 50, 18, 58, 26,
            33, 1, 41,  9, 49, 17, 57, 25
        ]) - 1 # 0-based pour Python
        
        #PC1 : permuted choice 1 pour les generations de sous-clefs
        self.PC1 = np.array([
            57,49,41,33,25,17,9,
            1,58,50,42,34,26,18,
            10,2,59,51,43,35,27,
            19,11,3,60,52,44,36,
            63,55,47,39,31,23,15,
            7,62,54,46,38,30,22,
            14,6,61,53,45,37,29,
            21,13,5,28,20,12,4
        ]) - 1  # 0-based pour Python
        
        # PC2 : permuted choice 2 pour les generations de sous-clefs
        self.PC2 = np.array([
            14,17,11,24,1,5,
            3,28,15,6,21,10,
            23,19,12,4,26,8,
            16,7,27,20,13,2,
            41,52,31,37,47,55,
            30,40,51,45,33,48,
            44,49,39,56,34,53,
            46,42,50,36,29,32
        ]) - 1
        
        # Nombre de rotations gauches pour chaque tour de generation de sous-clefs (16 tours)
        self.ROTATIONS = np.array([
            1,1,2,2,
            2,2,2,2,
            1,2,2,2,
            2,2,2,1
        ])
    
        # Table E BIT-SELECTION TABLE
        self.E = np.array([
            32,  1,  2,  3,  4,  5,
            4,  5,  6,  7,  8,  9,
            8,  9, 10, 11, 12, 13,
            12, 13, 14, 15, 16, 17,
            16, 17, 18, 19, 20, 21,
            20, 21, 22, 23, 24, 25,
            24, 25, 26, 27, 28, 29,
            28, 29, 30, 31, 32,  1
        ]) - 1 # 0-based pour Python

        # Table P PERMUTATION TABLE
        self.P = np.array([
            16,  7, 20, 21,
            29, 12, 28, 17,
            1, 15, 23, 26,
            5, 18, 31, 10,
            2,  8, 24, 14,
            32, 27,  3,  9,
            19, 13, 30,  6,
            22, 11,  4, 25
        ]) - 1
        
        # S-boxes S1 à S8 (8 boîtes de substitution pour la fonction de Feistel)
        self.S_boxes = [
            # S1
            np.array([
                [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],
                [0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],
                [4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],
                [15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13]
            ]),
            # S2
            np.array([
                [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10],
                [3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5],
                [0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15],
                [13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9]
            ]),
            # S3
            np.array([
                [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8],
                [13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1],
                [13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7],
                [1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12]
            ]),
            # S4
            np.array([
                [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15],
                [13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9],
                [10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4],
                [3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14]
            ]),
            # S5
            np.array([
                [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9],
                [14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6],
                [4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14],
                [11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3]
            ]),
            # S6
            np.array([
                [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11],
                [10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8],
                [9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6],
                [4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13]
            ]),
            # S7
            np.array([
                [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1],
                [13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6],
                [1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2],
                [6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12]
            ]),
            # S8
            np.array([
                [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7],
                [1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2],
                [7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8],
                [2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]
            ])
        ]

        # tous les caracteres possibles 
        self.all_characters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,;:!?\"'()-_@#$%^&*+=/\\|<>[]{\\}~`"
        self.temps_chiffrement = (0,0)
        self.temps_dechiffrement = (0,0)    
    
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
    
    """------------------ FONCTIONS Création d'une clef initiale ---------------------------"""
    def generer_des_key(self) -> np.ndarray:
        """
        Génère une clé DES aléatoire de 64 bits avec bits de parité.
            returns:
                np.ndarray: Un tableau numpy de 64 bits (dtype=int).
        """
        key = np.zeros(64, dtype=int) # initialisetion de la clé vide remplie de 0
        for i in range(8):
            bits = np.random.randint(0, 2, 7) # 7 bits aléatoires entro 0 et 1
            parite = 0 if np.sum(bits) % 2 else 1 # np.sum(bits) calcule le nombre de bits à 1 et si pair on met 0 sinon 1
            key[i*8:i*8+7] = bits # ajout des 7 bits
            key[i*8+7] = parite # ajout du bit de parité -> 8 bits par octet
        return key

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
    
    def _conversion_bit_array_en_string(self, bit_array: np.ndarray) -> str:
        """
        Convertit un tableau de bits (0 et 1) en une chaîne de caractères.\n
        attention certains caracteres ne sont pas imprimables donc cela peut poser des pb dans le terminal
            args:
                bit_array (np.ndarray): Un tableau numpy de bits (dtype=np.uint8).
            returns:
                str: La chaîne de caractères résultante.
        """
        chars = []
        for i in range(0, len(bit_array), 8):
            byte = bit_array[i:i+8]
            char = chr(int(''.join(map(str, byte)), 2))  # Convertit les 8 bits en un entier puis en caractère
            chars.append(char)
        return ''.join(chars) # attentions defois des caracteres non affichables
    
    """------------------ FONCTIONS Gestion des blocs de 64 bits ---------------------------"""
    def _blocs_64_bits(self, bit_array: np.ndarray) -> list[np.ndarray]:
        """
        Divise un tableau de bits en blocs de 64 bits.
            args:
                bit_array (np.ndarray): Un tableau numpy de bits (dtype=np.uint8).
            returns:
                list[np.ndarray]: Une liste de tableaux numpy, chacun mesurant 64 bits.
        """
        blocs = []
        for i in range(0, len(bit_array), 64):
            bloc = bit_array[i:i + 64]
            bloc = self._pad_block(bloc)  # Ajoute le padding si le bloc est incomplet
            blocs.append(bloc)
        return blocs
    
    def _pad_block(self, block: np.ndarray) -> np.ndarray:
        """
        Ajoute du padding à un bloc de bits pour qu'il mesure 64 bits.
            args:
                block (np.ndarray): Un tableau numpy de bits (dtype=np.uint8).
            returns:
                np.ndarray: Le bloc de 64 bits avec padding si nécessaire.
        """
        if block.size < 64:
            padding_length = 64 - block.size
            padding = np.zeros(padding_length, dtype=np.uint8)  # Padding avec des zéros
            return np.concatenate((block, padding))
        return block  # Si le bloc fait déjà 64 bits, on le retourne tel quel

    """------------------ FONCTIONS Gestion des permutations -------------------------------"""
    def _permutation_initiale(self, bloc64: np.ndarray) -> np.ndarray:
        """
        Applique la permutation initiale (IP) sur un bloc de 64 bits.
            args:
                bloc64 (np.ndarray): Un tableau numpy de 64 bits (dtype=np.uint8).
            returns:
                np.ndarray: Le bloc permuté selon IP.
        """
        if bloc64.size != 64:
            raise ValueError("Le bloc doit mesurer 64 bits.")
        return bloc64[self.IP]
    
    def _permutation_finale(self, bloc64: np.ndarray) -> np.ndarray:
        """
        Applique la permutation finale (IP-1) sur un bloc de 64 bits.
            args:
                bloc64 (np.ndarray): Un tableau numpy de 64 bits (dtype=np.uint8).
            returns:
                np.ndarray: Le bloc permuté selon IP-1.
        """
        if bloc64.size != 64:
            raise ValueError("Le bloc doit mesurer 64 bits.")
        return bloc64[self.IP_inv]
    
    def _left_rotate_28(self, half28: np.ndarray, n: int) -> np.ndarray:
        """
        Décalage circulaire gauche sur 28 bits.
            args:
                half28 (np.ndarray): Un tableau numpy de 28 bits (dtype=np.uint8).
                n (int): Le nombre de positions à décaler.
            returns:
                np.ndarray: Le tableau décalé circulairement.
        """
        return np.roll(half28, -n)
    
    """------------------ FONCTIONS Gestion des sous-clefs ---------------------------------"""
    def _generate_subkeys(self, key64: np.ndarray) -> list[np.ndarray]:
        """
        Génère les 16 sous-clés (48 bits chacune) à partir d'une clé de 64 bits.
            args:
                key64 (np.ndarray): La clé originale (64 bits, dtype=np.uint8).
            returns:
                list[np.ndarray]: Liste des 16 sous-clés (chacune de 48 bits).
        """
        if key64.size != 64:
            raise ValueError("La clé doit mesurer 64 bits.")
        
        # PC-1 : on réduit de 64 à 56 bits (on enleve les bits de parité)
        key56 = key64[self.PC1]
        
        # Séparation en deux moitiés de 28 bits C et D comme sur le schéma Fig 3
        C = key56[:28]  # entre 0 et 27
        D = key56[28:]  # entre 28 et 55
        
        subkeys = []
        
        # 16 tours de génération
        for n in self.ROTATIONS:
            # rotation circulaire gauche, attention on reprend les C et D du tour précédent pour les remodifier
            C = self._left_rotate_28(C, n)
            D = self._left_rotate_28(D, n)
            
            # concaténation
            CD = np.concatenate((C, D))
            
            # PC-2 : réduction à 48 bits
            K = CD[self.PC2]
            
            # stockage de la sous-clé
            subkeys.append(K)
        
        return subkeys
    
    """ ------------------FONCTION Tour de Feistel -----------------------------------------"""
    def _feistel(self, R: np.ndarray, subkey: np.ndarray) -> np.ndarray:
        """
        Fonction de Feistel pour un tour de DES.
            args:
                R (np.ndarray): La moitié droite du bloc (32 bits, dtype=np.uint8).
                subkey48 (np.ndarray): La sous-clé pour ce tour (48 bits, dtype=np.uint8).
            returns:
                np.ndarray: Le résultat de la fonction de Feistel (32 bits).
        """
        # Expansion de R de 32 à 48 bits (E-table)
        R_expanded = R[self.E]  # self.E à définir selon standard DES
        
        # XOR avec la sous-clé
        xor_result = np.bitwise_xor(R_expanded, subkey)
        
        # Passage dans les S-boxes pour réduire de 48 à 32 bits
        sbox_output = self._sbox_substitution(xor_result)  # fonction à créer
        
        # Permutation P de 32 bits
        permuted = sbox_output[self.P]  # self.P = table de permutation P
        
        return permuted
    
    def _sbox_substitution(self, input48: np.ndarray) -> np.ndarray:
        """
        Applique les S-boxes pour réduire de 48 à 32 bits.
            args:
                input48 (np.ndarray): Un tableau numpy de 48 bits (dtype=np.uint8).
            returns:
                np.ndarray: Un tableau numpy de 32 bits après substitution (dtype=np.uint8).
        """
        if input48.size != 48:
            raise ValueError("Le bloc d'entrée doit mesurer 48 bits.")
        
        output32 = np.zeros(32, dtype=np.uint8) # initialisation du tableau de sortie
        
        # Chaque S-box traite un bloc de 6 bits
        for i in range(8):
            block6 = input48[i*6:(i+1)*6] # Chaque S-box prend 6 bits à la fois (8*6=48) 
            
            # Pour déterminer la ligne dans la S-box, on prend le premier et le dernier bit du bloc de 6 bits
            row = (block6[0] << 1) | block6[5] # decalage a gauche du premier bit et "ou logique" avec le dernier bit
            
            # Pour déterminer la colonne dans la S-box, on prend les 4 bits du milieu (bits 2,3,4,5 de block6)
            col = (block6[1] << 3) | (block6[2] << 2) | (block6[3] << 1) | block6[4]
            
            # valeur S-box correspondante
            val = self.S_boxes[i][row, col]
            
            # conversion de la valeur en 4 bits
            bits4 = np.array([int(b) for b in format(val, '04b')], dtype=np.uint8) # format(val, '04b') donne une chaîne binaire de 4 caractères avec des zéros en tête.
            
            # stockage dans le bloc de sortie des 4 bits
            output32[i*4:(i+1)*4] = bits4
            
            #Stocke ces 4 bits dans le tableau de sortie de 32 bits.
            #Chaque S-box produit 4 bits, et on a 8 S-boxes --> 8x4 = 32 bits.

        return output32

    """------------------ FONCTIONS Principales d'encryptage et decryptage -----------------"""
    def encrypt(self, plaintext, key:str | None=None) -> tuple[str, str, np.ndarray]:
        """
        Encrypte le texte en clair avec l'algorithme DES.
            args:
                plaintext (str): Le texte en clair à encrypter.
                key (str : optionnel): La clef si déjà généré sinon elle sera généré par défaut 
            returns:
                str: Le texte chiffré version bianire.
                str: Le texte chiffré version plaintext.
                np.ndarray: La clef associée à l'encodage.
        """
        self.temps_init = time.time()
        
        self._bite_text = self._converion_string_en_bit_array(plaintext)
        self._les_blocs_64_bits = self._blocs_64_bits(self._bite_text)
        
        # A ce niveau on a un tableau de bits et une liste de blocs de 64 bits
        # On peut maintenant proceder a l'encryption de chaque bloc avec la clef
        
        # Partie gestions de la clef: verification de la clef:
        if key is None:
            if self.key is None:
                key = self.generer_des_key() # generation d'une clef aleatoire de 64 bits
            else:
                key = self.key
        else:
            if len(key) != 64:
                raise ValueError("La clé doit mesurer 8 caractères (64 bits).")
        self.subkeys = self._generate_subkeys(key) # generation des sous clefs
        
        liste_finale_de_blocs_chiffres = []
        # A ce niveau on a la clef et les sous clefs, le texte en bits dans des blocs de 64 bits
        for bloc in self._les_blocs_64_bits:
            # pour chaque bloc de 64 bits on applique la permutation initiale
            bloc_permute = self._permutation_initiale(bloc)
            L = bloc_permute[:32]  # Les 32 premiers bits
            R = bloc_permute[32:]  # Les 32 derniers bits

            # puis on applique les 16 tours de Feistel avec les sous clefs
            for i in range(16):
                new_L = R
                new_R = np.bitwise_xor(L, self._feistel(R, self.subkeys[i])) # L XOR Feistel(R, subkey)
                L, R = new_L, new_R # mise à jour de L et R pour le tour suivant, donc inversion de L et R
            # On recompose le bloc en inversant L et R
            concatenation = np.concatenate((R, L))  # Notez l'inversion de
            # puis on applique la permutation finale
            final_block = self._permutation_finale(concatenation)

            liste_finale_de_blocs_chiffres.append(final_block) # on ajoute le bloc chiffré à la liste des blocs chiffrés
        
        bits_chiffres = np.concatenate(liste_finale_de_blocs_chiffres) # on concatene tous les blocs chiffrés pour obtenir le texte chiffré final
        char = self._conversion_bit_array_en_string(bits_chiffres) # conversion en string du texte chiffré
        
        self.temps_fin = time.time()
        delta = self.temps_fin - self.temps_init
        secondes = int(delta)
        millisecondes = int((delta-secondes) * 1000)
        self.temps_chiffrement = (secondes, millisecondes)
        return bits_chiffres,char,key # version bianire, version string, clef utilisee pour le chiffrement

    def decrypt(self, text:str, key:str | None = None, **keyargs) -> str:
        """
        Décrypte le texte chiffré avec l'algorithme DES.
            args:
                text (str): Le texte chiffré à décrypter.
                key (str): La clé de déchiffrement (doit mesurer 8 caractères).
            returns:
                str: Le texte en clair.
        """
        self.temps_init = time.time()
        if keyargs.get("est_texte_en_bits") is None:  
            bit_array = self._converion_string_en_bit_array(text)
        else:
            bit_array = text
        
        if key is None:
            key = self.key
        
        # recreation des blocs de 64 bits à partir du texte chiffré
        blocs_de_64_bits_chiffres = self._blocs_64_bits(bit_array)
        
        # on recup les sous clefs à partir de la clef donnée
        subkeys = self._generate_subkeys(key)
        subkeys_inv = subkeys[::-1]  # inversion de l’ordre --> K16 à K1
    
        liste_finale_de_blocs_chiffres = []
        # A ce niveau on a la clef et les sous clefs, le texte chiffré en bits dans des blocs de 64 bits
        for bloc in blocs_de_64_bits_chiffres:
            # pour chaque bloc de 64 bits on applique la permutation initiale
            bloc_permute = self._permutation_initiale(bloc)
            L = bloc_permute[:32]  # Les 32 premiers bits
            R = bloc_permute[32:]  # Les 32 derniers bits

            # puis on applique les 16 tours de Feistel avec les sous clefs inversées
            for i in range(16):
                new_L = R
                new_R = np.bitwise_xor(L, self._feistel(R, subkeys_inv[i])) # L XOR Feistel(R, subkey)
                L, R = new_L, new_R # mise à jour de L et R pour le tour suivant, donc inversion de L et R
            # On recompose le bloc en inversant L et R
            concatenation = np.concatenate((R, L))  # Notez l'inversion de
            # puis on applique la permutation finale
            final_block = self._permutation_finale(concatenation)

            liste_finale_de_blocs_chiffres.append(final_block) # on ajoute le bloc déchiffré à la liste des blocs déchiffrés

        bits_dechiffres = np.concatenate(liste_finale_de_blocs_chiffres) # on concatene tous les blocs déchiffrés pour obtenir le texte déchiffré final
        char = self._conversion_bit_array_en_string(bits_dechiffres) # conversion en string
        
        self.temps_fin = time.time()
        delta = self.temps_fin - self.temps_init
        secondes = int(delta)
        millisecondes = int((delta-secondes) * 1000)
        
        self.temps_dechiffrement = (secondes, millisecondes)
        return char  # version string du texte déchiffré

if __name__ == "__main__":
    des = DES()
    plaintext =  des.create_plaintext(128)
    bits_chiffres,elt,key = des.encrypt(plaintext)
    stat_chiff = des.get_temps_chiffrement()
    res1 = des.decrypt(elt, key)
    stat_dechiff1 = des.get_temps_dechiffrement()
    res2 = des.decrypt(bits_chiffres, key,est_texte_en_bits=True)
    stat_dechiff2 = des.get_temps_dechiffrement()

    
    # Cadre autour des textes
    print("="*50)
    print("Résultat du chiffrement et déchiffrement DES".center(50))
    print("="*50)

    print(f"{'Texte clair:':40} {des.truncate(plaintext,60)}")
    print(f"{'Texte chiffré:':40} {des.truncate(des.filter_printable(elt),60)}")
    print(f"{'Texte déchiffré version txt:':40} {des.truncate(res1,60)}")
    print(f"{'Texte déchiffré version bit:':40} {des.truncate(res2,60)}")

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
