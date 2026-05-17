import hashlib
import hmac as _hmac
import secrets
import threading
import traceback

from PySide6.QtCore import QObject, QThread, Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QSplitter,
    QVBoxLayout,
    QWidget,
)

from gui_widgets import (
    CadreSection,
    ChampFormatte,
    ListeDeroulante,
    STYLE_PRINCIPAL,
    STYLE_SECONDAIRE,
    ZoneSortie,
)

MODES_AES: dict[str, dict] = {
    'ECB': {'iv': 0, 'padding': True},
    'CBC': {'iv': 16, 'padding': True},
    'CFB': {'iv': 16, 'padding': False},
    'OFB': {'iv': 16, 'padding': False},
    'CTR': {'iv': 8, 'padding': False},
    'GCM': {'iv': 12, 'padding': False, 'authenticated': True},
}


def _chiffrer_aes(mode: str, msg: bytes, cle: bytes, iv: bytes, padding: str) -> bytes:
    from symmetric.block import aes
    if mode == 'ECB':
        return aes.chiffrer_ecb(msg, cle, padding)
    if mode == 'CBC':
        return aes.chiffrer_cbc(msg, cle, iv, padding)
    if mode == 'CFB':
        return aes.chiffrer_cfb(msg, cle, iv)
    if mode == 'OFB':
        return aes.chiffrer_ofb(msg, cle, iv)
    if mode == 'CTR':
        return aes.chiffrer_ctr(msg, cle, iv)
    if mode == 'GCM':
        return aes.chiffrer_gcm(msg, cle, iv)
    raise ValueError(f'Mode AES inconnu : {mode}')


def _dechiffrer_aes(mode: str, blob: bytes, cle: bytes, iv: bytes, padding: str) -> bytes:
    from symmetric.block import aes
    if mode == 'ECB':
        return aes.dechiffrer_ecb(blob, cle, padding)
    if mode == 'CBC':
        return aes.dechiffrer_cbc(blob, cle, iv, padding)
    if mode == 'CFB':
        return aes.dechiffrer_cfb(blob, cle, iv)
    if mode == 'OFB':
        return aes.dechiffrer_ofb(blob, cle, iv)
    if mode == 'CTR':
        return aes.dechiffrer_ctr(blob, cle, iv)
    if mode == 'GCM':
        return aes.dechiffrer_gcm(blob, cle)
    raise ValueError(f'Mode AES inconnu : {mode}')


def _chiffrer_des(mode: str, msg: bytes, cle: bytes, iv: bytes, padding: str) -> bytes:
    from symmetric.block import des
    if len(cle) == 8:
        return des.chiffrer_cbc(msg, cle, iv)
    return des.chiffrer_3des_cbc(msg, cle, iv)


def _dechiffrer_des(mode: str, blob: bytes, cle: bytes, iv: bytes, padding: str) -> bytes:
    from symmetric.block import des
    if len(cle) == 8:
        return des.dechiffrer_cbc(blob, cle, iv)
    return des.dechiffrer_3des_cbc(blob, cle, iv)


def _chiffrer_rc4(mode: str, msg: bytes, cle: bytes, iv: bytes, padding: str) -> bytes:
    from symmetric.stream import rc4
    return rc4.chiffrer(cle, msg)


CONFIG_SYM = {
    'AES': {
        'modes': list(MODES_AES.keys()),
        'default_mode': 'CBC',
        'key_sizes': [16, 24, 32],
        'default_key_size': 16,
        'iv_size_fn': lambda mode: MODES_AES[mode]['iv'],
        'padding_fn': lambda mode: MODES_AES[mode]['padding'],
        'encrypt': _chiffrer_aes,
        'decrypt': _dechiffrer_aes,
    },
    'DES': {
        'modes': ['CBC'],
        'default_mode': 'CBC',
        'key_sizes': [8],
        'default_key_size': 8,
        'iv_size_fn': lambda mode: 8,
        'padding_fn': lambda mode: True,
        'encrypt': _chiffrer_des,
        'decrypt': _dechiffrer_des,
    },
    '3DES': {
        'modes': ['CBC'],
        'default_mode': 'CBC',
        'key_sizes': [16, 24],
        'default_key_size': 24,
        'iv_size_fn': lambda mode: 8,
        'padding_fn': lambda mode: True,
        'encrypt': _chiffrer_des,
        'decrypt': _dechiffrer_des,
    },
    'RC4': {
        'modes': ['Stream'],
        'default_mode': 'Stream',
        'key_sizes': [5, 16, 32],
        'default_key_size': 16,
        'iv_size_fn': lambda mode: 0,
        'padding_fn': lambda mode: False,
        'encrypt': _chiffrer_rc4,
        'decrypt': _chiffrer_rc4,
    },
}


class PontAsync(QObject):
    termine = Signal(object)
    echoue = Signal(str)


def executer_async(parent: QWidget, fn, on_done, on_failed=None):
    pont = PontAsync()
    pont.termine.connect(on_done)
    if on_failed is not None:
        pont.echoue.connect(on_failed)

    def _tache():
        try:
            resultat = fn()
            pont.termine.emit(resultat)
        except Exception as e:
            msg = f'{type(e).__name__}: {e}\n\n{traceback.format_exc()}'
            if on_failed is not None:
                pont.echoue.emit(msg)

    t = threading.Thread(target=_tache, daemon=True)
    t.start()
    if not hasattr(parent, '_ponts_async'):
        parent._ponts_async = []
    parent._ponts_async.append(pont)
    return t


class PanneauHachage(QWidget):
    ALGOS_HACHAGE = ('MD5', 'SHA-1', 'SHA-256', 'SHA-384', 'SHA-512', 'SHA3-256', 'SHA3-512')

    def __init__(self, algo_defaut: str = 'SHA-256', parent=None):
        super().__init__(parent)
        self.algo_defaut = algo_defaut
        self._construire()
        self._calculer()

    def _afficher_erreur(self, titre: str, msg: str):
        boite = QMessageBox(self)
        boite.setWindowTitle(titre)
        boite.setText(msg)
        boite.setIcon(QMessageBox.Icon.Warning)
        boite.exec()

    def _calculer(self):
        try:
            mapping = {
                'MD5': hashlib.md5, 'SHA-1': hashlib.sha1,
                'SHA-256': hashlib.sha256, 'SHA-384': hashlib.sha384,
                'SHA-512': hashlib.sha512,
                'SHA3-256': hashlib.sha3_256, 'SHA3-512': hashlib.sha3_512,
            }
            algo = self.choix_algo.valeur()
            donnees = self.entree_message.vers_octets()
            empreinte = mapping[algo](donnees).digest()
            self.sortie_empreinte.definir_octets(empreinte)
        except Exception as e:
            self._afficher_erreur('Erreur hash', str(e))

    def _construire(self):
        racine = QVBoxLayout(self)
        racine.setContentsMargins(8, 8, 8, 8)
        racine.setSpacing(8)

        titre = QLabel('Fonctions de hachage')
        titre.setStyleSheet('font-size: 18px; font-weight: 700; color: #003f91;')
        racine.addWidget(titre)

        section = CadreSection('Calculer une empreinte')
        self.entree_message = ChampFormatte(
            'Message', texte_defaut='Hello world', format_defaut='Texte', multiligne=True,
        )
        section.body.addWidget(self.entree_message)

        controles = QHBoxLayout()
        self.choix_algo = ListeDeroulante(
            'Algorithme :', list(self.ALGOS_HACHAGE), defaut=self.algo_defaut
        )
        self.choix_algo.changed.connect(lambda *_: self._calculer())
        controles.addWidget(self.choix_algo)

        bouton = QPushButton('Calculer')
        bouton.setStyleSheet(STYLE_PRINCIPAL)
        bouton.clicked.connect(self._calculer)
        controles.addWidget(bouton)
        controles.addStretch(1)
        section.body.addLayout(controles)

        self.sortie_empreinte = ZoneSortie('Empreinte', format_defaut='Hexa')
        section.body.addWidget(self.sortie_empreinte)

        note = QLabel(
            'Note : MD5 et SHA-1 sont casses (collisions connues).'
            ' Reservation a un usage pedagogique.'
        )
        note.setWordWrap(True)
        note.setStyleSheet('color: #92400e; font-size: 11px;')
        section.body.addWidget(note)
        section.body.addStretch(1)

        racine.addWidget(section)
        racine.addStretch(1)


class PanneauHMAC(QWidget):
    ALGOS_HACHAGE = ('MD5', 'SHA-1', 'SHA-256', 'SHA-384', 'SHA-512')

    def __init__(self, parent=None):
        super().__init__(parent)
        self._construire()
        self._calculer()

    def _afficher_erreur(self, titre: str, msg: str):
        boite = QMessageBox(self)
        boite.setWindowTitle(titre)
        boite.setText(msg)
        boite.setIcon(QMessageBox.Icon.Warning)
        boite.exec()

    def _calculer(self):
        try:
            algo = self.choix_algo.valeur().lower().replace('-', '')
            msg = self.entree_message.vers_octets()
            cle = self.entree_cle.vers_octets()
            tag = _hmac.new(cle, msg, algo).digest()
            self.sortie_tag.definir_octets(tag)
        except Exception as e:
            self._afficher_erreur('Erreur HMAC', str(e))

    def _construire(self):
        racine = QVBoxLayout(self)
        racine.setContentsMargins(8, 8, 8, 8)
        racine.setSpacing(8)

        titre = QLabel("HMAC - Code d'authentification de message")
        titre.setStyleSheet('font-size: 18px; font-weight: 700; color: #003f91;')
        racine.addWidget(titre)

        section = CadreSection('Calculer un HMAC')
        self.entree_message = ChampFormatte(
            'Message :', texte_defaut='Document confidentiel', format_defaut='Texte', multiligne=True,
        )
        section.body.addWidget(self.entree_message)

        self.entree_cle = ChampFormatte(
            'Cle secrete :', texte_defaut='', format_defaut='Hexa', taille_generation=32,
        )
        self.entree_cle.definir_octets(secrets.token_bytes(32))
        section.body.addWidget(self.entree_cle)

        controles = QHBoxLayout()
        self.choix_algo = ListeDeroulante(
            'Algorithme :', list(self.ALGOS_HACHAGE), defaut='SHA-256'
        )
        self.choix_algo.changed.connect(lambda *_: self._calculer())
        controles.addWidget(self.choix_algo)

        bouton = QPushButton('Calculer')
        bouton.setStyleSheet(STYLE_PRINCIPAL)
        bouton.clicked.connect(self._calculer)
        controles.addWidget(bouton)
        controles.addStretch(1)
        section.body.addLayout(controles)

        self.sortie_tag = ZoneSortie('HMAC (empreinte)', format_defaut='Hexa')
        section.body.addWidget(self.sortie_tag)
        section.body.addStretch(1)

        racine.addWidget(section)
        racine.addStretch(1)


class PanneauChiffrementClassique(QWidget):
    def __init__(self, algo: str, parent=None):
        super().__init__(parent)
        assert algo in ('Caesar', 'Vigenere', 'OTP', 'Hill')
        self.algo = algo
        self._construire()

    def _afficher_erreur(self, titre: str, msg: str):
        boite = QMessageBox(self)
        boite.setWindowTitle(titre)
        boite.setText(msg)
        boite.setIcon(QMessageBox.Icon.Warning)
        boite.exec()

    def _dechiffrer(self):
        try:
            if self.algo == 'Caesar':
                from classical import caesar
                blob = self.entree_chiffre.vers_octets()
                texte = blob.decode('utf-8', errors='replace')
                k = int(self.curseur_cesar.value())
                clair = caesar.dechiffrer(texte, k)
                self.sortie_clair.definir_texte(clair)
            elif self.algo == 'Vigenere':
                from classical import vigenere
                blob = self.entree_chiffre.vers_octets()
                texte = blob.decode('utf-8', errors='replace')
                cle = self.champ_cle_vigenere.text()
                clair = vigenere.dechiffrer(texte, cle)
                self.sortie_clair.definir_texte(clair)
            elif self.algo == 'OTP':
                from classical import otp
                blob = self.entree_chiffre.vers_octets()
                cle = self.entree_cle_otp.vers_octets()
                if len(cle) < len(blob):
                    raise ValueError(f'OTP : cle ({len(cle)} o) doit etre >= chiffre ({len(blob)} o)')
                clair = otp.dechiffrer(blob, cle[:len(blob)])
                self.sortie_clair.definir_octets(clair)
            elif self.algo == 'Hill':
                from classical import hill
                mat, n = self._analyser_matrice_hill()
                blob = self.entree_chiffre.vers_octets()
                texte = blob.decode('utf-8', errors='replace')
                clair = hill.dechiffrer(texte, mat, n)
                self.sortie_clair.definir_texte(clair)
        except Exception as e:
            self._afficher_erreur('Erreur dechiffrement', str(e))

    def _chiffrer(self):
        try:
            if self.algo == 'Caesar':
                from classical import caesar
                texte = self.entree_message.texte()
                k = int(self.curseur_cesar.value())
                chiffre = caesar.chiffrer(texte, k)
                self.sortie_chiffre.definir_octets(chiffre.encode('utf-8'))
            elif self.algo == 'Vigenere':
                from classical import vigenere
                texte = self.entree_message.texte()
                cle = self.champ_cle_vigenere.text()
                chiffre = vigenere.chiffrer(texte, cle)
                self.sortie_chiffre.definir_octets(chiffre.encode('utf-8'))
            elif self.algo == 'OTP':
                from classical import otp
                msg = self.entree_message.vers_octets()
                cle = self.entree_cle_otp.vers_octets()
                if len(cle) < len(msg):
                    raise ValueError(f'OTP : cle ({len(cle)} o) doit etre >= message ({len(msg)} o)')
                chiffre = otp.chiffrer(msg, cle[:len(msg)])
                self.sortie_chiffre.definir_octets(chiffre)
            elif self.algo == 'Hill':
                from classical import hill
                mat, n = self._analyser_matrice_hill()
                texte = self.entree_message.texte()
                chiffre = hill.chiffrer(texte, mat, n)
                self.sortie_chiffre.definir_octets(chiffre.encode('utf-8'))
        except Exception as e:
            self._afficher_erreur('Erreur chiffrement', str(e))

    def _generer_matrice_hill(self):
        from classical import hill
        n = int(self.choix_taille_hill.value())
        for _ in range(100):
            mat = [[secrets.randbelow(26) for _ in range(n)] for _ in range(n)]
            if hill.matrice_valide(mat, n):
                self.champ_matrice_hill.setText(';'.join(','.join(str(v) for v in row) for row in mat))
                return
        self._afficher_erreur('Hill', 'Impossible de generer une matrice inversible apres 100 essais.')

    def _analyser_matrice_hill(self):
        texte = self.champ_matrice_hill.text().strip()
        lignes = [r.strip() for r in texte.split(';') if r.strip()]
        mat = []
        for r in lignes:
            mat.append([int(x.strip()) for x in r.split(',')])
        n = int(self.choix_taille_hill.value())
        if len(mat) != n or any(len(row) != n for row in mat):
            raise ValueError(f'Matrice doit etre {n}x{n}')
        return mat, n

    def _construire_cote_dechiffrement(self) -> QWidget:
        cote = CadreSection('Dechiffrement')
        fmt_entree = 'Texte' if self.algo in ('Caesar', 'Vigenere', 'Hill') else 'Hexa'
        self.entree_chiffre = ChampFormatte(
            'Chiffre :', texte_defaut='', format_defaut=fmt_entree, multiligne=True,
        )
        cote.body.addWidget(self.entree_chiffre)

        bouton_copie = QPushButton('Copier le chiffre')
        bouton_copie.clicked.connect(lambda: self.entree_chiffre.definir_octets(self.sortie_chiffre.vers_octets()))
        cote.body.addWidget(bouton_copie)

        bouton = QPushButton('Déchiffrer')
        bouton.setStyleSheet(STYLE_PRINCIPAL)
        bouton.clicked.connect(self._dechiffrer)
        cote.body.addWidget(bouton)

        self.sortie_clair = ZoneSortie('Message dechiffre', format_defaut='Texte')
        cote.body.addWidget(self.sortie_clair)
        cote.body.addStretch(1)
        return cote

    def _construire_cote_chiffrement(self) -> QWidget:
        cote = CadreSection('Chiffrement')
        texte_defaut = (
            'Hello secret world' if self.algo != 'OTP'
            else 'Secret'
        )
        self.entree_message = ChampFormatte(
            'Message en clair', texte_defaut=texte_defaut, format_defaut='Texte', multiligne=True,
        )
        cote.body.addWidget(self.entree_message)
        bouton = QPushButton('Chiffrer')
        bouton.setStyleSheet(STYLE_PRINCIPAL)
        bouton.clicked.connect(self._chiffrer)
        cote.body.addWidget(bouton)

        fmt_sortie = 'Texte' if self.algo in ('Caesar', 'Vigenere', 'Hill') else 'Hexa'
        self.sortie_chiffre = ZoneSortie('Chiffre', format_defaut=fmt_sortie)
        cote.body.addWidget(self.sortie_chiffre)
        cote.body.addStretch(1)
        return cote

    def _construire(self):
        racine = QVBoxLayout(self)
        racine.setContentsMargins(8, 8, 8, 8)
        racine.setSpacing(8)

        titre = QLabel(f'{self.algo} - Chiffrement classique')
        titre.setStyleSheet('font-size: 18px; font-weight: 700; color: #003f91;')
        racine.addWidget(titre)

        section_cle = CadreSection('Cle')
        if self.algo == 'Caesar':
            ligne = QHBoxLayout()
            ligne.addWidget(QLabel('Decalage (0-25) :'))
            self.curseur_cesar = QSpinBox()
            self.curseur_cesar.setRange(0, 25)
            self.curseur_cesar.setValue(7)
            ligne.addWidget(self.curseur_cesar)
            ligne.addStretch(1)
            section_cle.body.addLayout(ligne)
        elif self.algo == 'Vigenere':
            ligne = QHBoxLayout()
            ligne.addWidget(QLabel('Cle (lettres) :'))
            self.champ_cle_vigenere = QLineEdit('CRYPTO')
            ligne.addWidget(self.champ_cle_vigenere, stretch=1)
            section_cle.body.addLayout(ligne)
        elif self.algo == 'OTP':
            self.entree_cle_otp = ChampFormatte(
                'Cle (meme longueur que le message, idealement aleatoire)',
                texte_defaut='', format_defaut='Hexa', taille_generation=16,
            )
            self.entree_cle_otp.definir_octets(secrets.token_bytes(16))
            section_cle.body.addWidget(self.entree_cle_otp)
        else:
            ligne1 = QHBoxLayout()
            ligne1.addWidget(QLabel('Taille de la matrice (n x n) :'))
            self.choix_taille_hill = QSpinBox()
            self.choix_taille_hill.setRange(2, 3)
            self.choix_taille_hill.setValue(2)
            ligne1.addWidget(self.choix_taille_hill)
            ligne1.addStretch(1)
            section_cle.body.addLayout(ligne1)

            ligne2 = QHBoxLayout()
            ligne2.addWidget(QLabel("Matrice (lignes separees par ';', valeurs par ',') :"))
            self.champ_matrice_hill = QLineEdit('3,3;2,5')
            ligne2.addWidget(self.champ_matrice_hill, stretch=1)
            section_cle.body.addLayout(ligne2)

            bouton_gen = QPushButton('Generer une matrice valide aleatoire')
            bouton_gen.clicked.connect(self._generer_matrice_hill)
            section_cle.body.addWidget(bouton_gen)

        racine.addWidget(section_cle)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self._construire_cote_chiffrement())
        splitter.addWidget(self._construire_cote_dechiffrement())
        splitter.setSizes([1, 1])
        racine.addWidget(splitter, stretch=1)


class PanneauEchangeCles(QWidget):
    def __init__(self, algo: str = 'DH', parent=None):
        super().__init__(parent)
        assert algo in ('DH', 'ECDH')
        self.algo = algo
        self._construire()

    def _afficher_erreur(self, titre: str, msg: str):
        boite = QMessageBox(self)
        boite.setWindowTitle(titre)
        boite.setText(msg)
        boite.setIcon(QMessageBox.Icon.Warning)
        boite.exec()

    def _effectuer_echange(self):
        self.etiquette_correspondance.setText('Generation en cours...')
        self.etiquette_correspondance.setStyleSheet(
            'font-size: 14px; font-weight: 600; padding: 8px;'
            ' background: #fef3c7; color: #92400e; border-radius: 4px;'
        )
        for partie in (self.alice, self.bob):
            partie['priv'].setPlainText('...')
            partie['pub'].setPlainText('...')
            partie['shared'].setPlainText('...')

        if self.algo == 'DH':
            bits = int(self.choix_bits.valeur())

            def work():
                from asymmetric import diffie_hellman as dh
                p, g = dh.generer_p_g(bits)
                a, b, A, B, Ka, Kb = dh.echange(p, g)
                return ('DH', p, g, a, b, A, B, Ka, Kb)
        else:
            nom_courbe = self.choix_courbe.valeur()

            def work():
                from cryptography.hazmat.primitives.asymmetric import ec
                courbes = {'P-256': ec.SECP256R1(), 'P-384': ec.SECP384R1(),
                           'P-521': ec.SECP521R1()}
                courbe = courbes[nom_courbe]
                sk_a = ec.generate_private_key(courbe)
                sk_b = ec.generate_private_key(courbe)
                pk_a = sk_a.public_key()
                pk_b = sk_b.public_key()
                shared_a = sk_a.exchange(ec.ECDH(), pk_b)
                shared_b = sk_b.exchange(ec.ECDH(), pk_a)
                return ('ECDH', sk_a, sk_b, pk_a, pk_b, shared_a, shared_b)

        def court(n):
            h = hex(n) if isinstance(n, int) else str(n)
            return h if len(h) <= 80 else h[:80] + '...'

        def on_done(resultat):
            if resultat[0] == 'DH':
                _, p, g, a, b, A, B, Ka, Kb = resultat
                self.alice['priv'].setPlainText(f'a = {court(a)}')
                self.alice['pub'].setPlainText(f'A = g^a mod p = {court(A)}')
                self.alice['shared'].setPlainText(f'Ka = B^a mod p = {court(Ka)}')
                self.bob['priv'].setPlainText(f'b = {court(b)}')
                self.bob['pub'].setPlainText(f'B = g^b mod p = {court(B)}')
                self.bob['shared'].setPlainText(f'Kb = A^b mod p = {court(Kb)}')
                ok = (Ka == Kb)
            else:
                _, sk_a, sk_b, pk_a, pk_b, shared_a, shared_b = resultat
                da = sk_a.private_numbers().private_value
                db = sk_b.private_numbers().private_value
                pa = pk_a.public_numbers()
                pb = pk_b.public_numbers()
                self.alice['priv'].setPlainText(f'd_A = {court(da)}')
                self.alice['pub'].setPlainText(
                    f'P_A = d_A * G\n  x = {court(pa.x)}\n  y = {court(pa.y)}'
                )
                self.alice['shared'].setPlainText(f'hex = {shared_a.hex()[:80]}...')
                self.bob['priv'].setPlainText(f'd_B = {court(db)}')
                self.bob['pub'].setPlainText(
                    f'P_B = d_B * G\n  x = {court(pb.x)}\n  y = {court(pb.y)}'
                )
                self.bob['shared'].setPlainText(f'hex = {shared_b.hex()[:80]}...')
                ok = (shared_a == shared_b)

            if ok:
                self.etiquette_correspondance.setText('Correspondance etablie')
                self.etiquette_correspondance.setStyleSheet(
                    'font-size: 14px; font-weight: 600; padding: 8px;'
                    ' background: #d1fae5; color: #065f46; border-radius: 4px;'
                )
            else:
                self.etiquette_correspondance.setText('Ecart detecte')
                self.etiquette_correspondance.setStyleSheet(
                    'font-size: 14px; font-weight: 600; padding: 8px;'
                    ' background: #fee2e2; color: #991b1b; border-radius: 4px;'
                )

        def on_failed(msg):
            self.etiquette_correspondance.setText('Erreur')
            self.etiquette_correspondance.setStyleSheet(
                'font-size: 14px; font-weight: 600; padding: 8px;'
                ' background: #fee2e2; color: #991b1b; border-radius: 4px;'
            )
            self._afficher_erreur('Erreur echange', msg)

        executer_async(self, work, on_done, on_failed)

    def _construire_participant(self, nom: str) -> dict:
        cadre = CadreSection(nom)
        widgets = {'frame': cadre}
        for etiquette, cle in [
            ('Cle privee (secrete)', 'priv'),
            ('Cle publique (envoyee)', 'pub'),
            ('Secret partage calcule', 'shared'),
        ]:
            ligne = QHBoxLayout()
            lbl = QLabel(etiquette + ' :')
            lbl.setMinimumWidth(180)
            ligne.addWidget(lbl)
            edition = QPlainTextEdit()
            edition.setReadOnly(True)
            edition.setMaximumHeight(60)
            edition.setStyleSheet('font-family: monospace; font-size: 11px;')
            ligne.addWidget(edition, stretch=1)
            cadre.body.addLayout(ligne)
            widgets[cle] = edition
        return widgets

    def _construire(self):
        racine = QVBoxLayout(self)
        racine.setContentsMargins(8, 8, 8, 8)
        racine.setSpacing(8)

        titre = QLabel(f'{self.algo} - Echange de cles')
        titre.setStyleSheet('font-size: 18px; font-weight: 700; color: #003f91;')
        racine.addWidget(titre)

        info = QLabel(
            'Alice et Bob negocient un secret partage sans jamais echanger directement la cle.'
            " Cliquez 'Executer' pour lancer l'echange."
        )
        info.setWordWrap(True)
        racine.addWidget(info)

        controles = QHBoxLayout()
        if self.algo == 'DH':
            self.choix_bits = ListeDeroulante(
                'Taille de p (bits) :', ['512', '1024', '2048'], defaut='512'
            )
            controles.addWidget(self.choix_bits)
        else:
            self.choix_courbe = ListeDeroulante(
                'Courbe :', ['P-256', 'P-384', 'P-521'], defaut='P-256'
            )
            controles.addWidget(self.choix_courbe)
        bouton = QPushButton("Executer l'echange")
        bouton.setStyleSheet(STYLE_PRINCIPAL)
        bouton.clicked.connect(self._effectuer_echange)
        controles.addWidget(bouton)
        controles.addStretch(1)
        racine.addLayout(controles)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.alice = self._construire_participant('Alice')
        self.bob = self._construire_participant('Bob')
        splitter.addWidget(self.alice['frame'])
        splitter.addWidget(self.bob['frame'])
        splitter.setSizes([1, 1])
        racine.addWidget(splitter, stretch=1)

        self.etiquette_correspondance = QLabel('Secret partage : ---')
        self.etiquette_correspondance.setStyleSheet(
            'font-size: 14px; font-weight: 600; padding: 8px;'
            ' background: #f1f5f9; border-radius: 4px;'
        )
        racine.addWidget(self.etiquette_correspondance)


class PanneauSignature(QWidget):
    def __init__(self, algo: str, parent=None):
        super().__init__(parent)
        self.algo = algo
        self._cle_privee = None
        self._cle_publique = None
        self._construire()
        self.affichage_cles.setPlainText(
            'Aucune cle generee. Cliquer \'Generer une nouvelle paire de cles\''
            ' pour commencer.'
        )

    def _afficher_erreur(self, titre: str, msg: str):
        boite = QMessageBox(self)
        boite.setWindowTitle(titre)
        boite.setText(msg)
        boite.setIcon(QMessageBox.Icon.Warning)
        boite.exec()

    def _verifier(self):
        try:
            if self._cle_publique is None:
                raise ValueError('Generer d\'abord une paire de cles (bouton en haut)')
            msg = self.entree_message_verif.vers_octets()
            sig = self.entree_signature.vers_octets()
            ok = False
            if self.algo == 'RSA-PKCS1v15':
                from signatures import rsa_signature
                ok = rsa_signature.verifier_pkcs1v15(self._cle_publique, msg, sig)
            elif self.algo == 'RSA-PSS':
                from signatures import rsa_signature
                ok = rsa_signature.verifier_pss(self._cle_publique, msg, sig)
            elif self.algo == 'DSA':
                from cryptography.exceptions import InvalidSignature
                from cryptography.hazmat.primitives import hashes
                try:
                    self._cle_publique.verify(sig, msg, hashes.SHA256())
                    ok = True
                except InvalidSignature:
                    ok = False
            elif self.algo.startswith('ECDSA'):
                from cryptography.exceptions import InvalidSignature
                from cryptography.hazmat.primitives import hashes
                from cryptography.hazmat.primitives.asymmetric import ec
                try:
                    self._cle_publique.verify(sig, msg, ec.ECDSA(hashes.SHA256()))
                    ok = True
                except InvalidSignature:
                    ok = False
            elif self.algo == 'ElGamal':
                from signatures import elgamal_sig
                p, g, y = self._cle_publique
                texte = sig.decode('ascii', errors='replace')
                rs, ss = texte.split(':')
                r = int(rs, 16)
                s = int(ss, 16)
                ok = elgamal_sig.verifier(p, g, y, msg, r, s)
            else:
                raise ValueError(f'Algo inconnu : {self.algo}')

            if ok:
                self.etiquette_resultat.setText('Resultat : VALIDE - signature authentique')
                self.etiquette_resultat.setStyleSheet(
                    'font-size: 14px; font-weight: 600; padding: 8px;'
                    ' background: #d1fae5; color: #065f46; border-radius: 4px;'
                )
            else:
                self.etiquette_resultat.setText('Resultat : INVALIDE - message ou signature modifiee')
                self.etiquette_resultat.setStyleSheet(
                    'font-size: 14px; font-weight: 600; padding: 8px;'
                    ' background: #fee2e2; color: #991b1b; border-radius: 4px;'
                )
        except Exception as e:
            self._afficher_erreur('Erreur verification', str(e))

    def _signer(self):
        try:
            if self._cle_privee is None:
                raise ValueError('Generer d\'abord une paire de cles (bouton en haut)')
            msg = self.entree_message_signe.vers_octets()
            if self.algo == 'RSA-PKCS1v15':
                from signatures import rsa_signature
                sig = rsa_signature.signer_pkcs1v15(self._cle_privee, msg)
            elif self.algo == 'RSA-PSS':
                from signatures import rsa_signature
                sig = rsa_signature.signer_pss(self._cle_privee, msg)
            elif self.algo == 'DSA':
                from cryptography.hazmat.primitives import hashes
                sig = self._cle_privee.sign(msg, hashes.SHA256())
            elif self.algo.startswith('ECDSA'):
                from cryptography.hazmat.primitives import hashes
                from cryptography.hazmat.primitives.asymmetric import ec
                sig = self._cle_privee.sign(msg, ec.ECDSA(hashes.SHA256()))
            elif self.algo == 'ElGamal':
                from signatures import elgamal_sig
                p, g, x = self._cle_privee
                r, s = elgamal_sig.signer(p, g, x, msg)
                sig = f'{hex(r)}:{hex(s)}'.encode('ascii')
            else:
                raise ValueError(f'Algo inconnu : {self.algo}')
            self.sortie_signature.definir_octets(sig)
        except Exception as e:
            self._afficher_erreur('Erreur signature', str(e))

    def _regenerer_cles(self):
        algo = self.algo
        self.affichage_cles.setPlainText(
            f'Generation de cles {algo} en cours...\n'
            f'(Les cles ElGamal peuvent prendre 30 a 90 secondes)'
        )

        def work():
            if algo.startswith('RSA'):
                from signatures import rsa_signature
                priv, pub = rsa_signature.generer_cles(2048)
                return ('RSA', priv, pub)
            elif algo == 'DSA':
                from cryptography.hazmat.primitives.asymmetric import dsa
                priv = dsa.generate_private_key(key_size=2048)
                return ('DSA', priv, priv.public_key())
            elif algo.startswith('ECDSA'):
                from cryptography.hazmat.primitives.asymmetric import ec
                courbes = {'ECDSA-P256': ec.SECP256R1(), 'ECDSA-P384': ec.SECP384R1(),
                           'ECDSA-P521': ec.SECP521R1()}
                priv = ec.generate_private_key(courbes[algo])
                return ('ECDSA', priv, priv.public_key())
            else:
                from signatures import elgamal_sig
                p, g, x, y = elgamal_sig.gen_cles(512)
                return ('ElGamal', (p, g, x), (p, g, y))

        def on_done(resultat):
            kind, priv, pub = resultat
            self._cle_privee, self._cle_publique = priv, pub

            def court(n):
                h = hex(n) if isinstance(n, int) else str(n)
                return h if len(h) <= 100 else h[:100] + '...'

            if kind == 'RSA':
                pub_nums = pub.public_numbers()
                priv_nums = priv.private_numbers()
                self.affichage_cles.setPlainText(
                    f'=== Cle publique RSA (n, e) ===\n'
                    f'n : {court(pub_nums.n)}\n'
                    f'e : {pub_nums.e}\n'
                    f'\n=== Cle privee (d) ===\n'
                    f'd : {court(priv_nums.d)}'
                )
            elif kind == 'DSA':
                params = pub.parameters().parameter_numbers()
                pub_nums = pub.public_numbers()
                priv_nums = priv.private_numbers()
                self.affichage_cles.setPlainText(
                    f'=== Parametres DSA (p, q, g) ===\n'
                    f'p : {court(params.p)}\n'
                    f'q : {court(params.q)}\n'
                    f'g : {court(params.g)}\n'
                    f'\n=== Cle publique y = g^x mod p ===\n'
                    f'y : {court(pub_nums.y)}\n'
                    f'\n=== Cle privee x ===\n'
                    f'x : {court(priv_nums.x)}'
                )
            elif kind == 'ECDSA':
                pub_nums = pub.public_numbers()
                priv_nums = priv.private_numbers()
                self.affichage_cles.setPlainText(
                    f'=== Cle publique (point sur {algo}) ===\n'
                    f'x : {court(pub_nums.x)}\n'
                    f'y : {court(pub_nums.y)}\n'
                    f'\n=== Cle privee (scalaire d) ===\n'
                    f'd : {court(priv_nums.private_value)}'
                )
            else:
                p, g, x = priv
                _, _, y = pub
                self.affichage_cles.setPlainText(
                    f'=== Cle publique (p, g, y) ===\n'
                    f'p : {court(p)}\n'
                    f'g : {g}\n'
                    f'y : {court(y)}\n'
                    f'\n=== Cle privee (x) ===\n'
                    f'x : {court(x)}'
                )

        def on_failed(msg):
            self.affichage_cles.setPlainText(f'Erreur generation cles :\n{msg}')

        self._thread_cles = executer_async(self, work, on_done, on_failed)

    def _copier_depuis_gauche(self):
        try:
            self.entree_message_verif.definir_octets(self.entree_message_signe.vers_octets())
            self.entree_signature.definir_octets(self.sortie_signature.vers_octets())
        except Exception as e:
            self._afficher_erreur('Copie', str(e))

    def _construire_cote_verification(self) -> QWidget:
        cote = CadreSection('Verifier (avec cle publique)')
        self.entree_message_verif = ChampFormatte(
            'Message recu', texte_defaut='Document confidentiel',
            format_defaut='Texte', multiligne=True,
        )
        cote.body.addWidget(self.entree_message_verif)
        self.entree_signature = ChampFormatte(
            'Signature :', texte_defaut='', format_defaut='Hexa', multiligne=True,
        )
        cote.body.addWidget(self.entree_signature)

        bouton_copie = QPushButton('Copier message et signature')
        bouton_copie.clicked.connect(self._copier_depuis_gauche)
        cote.body.addWidget(bouton_copie)

        bouton = QPushButton('Vérifier')
        bouton.setStyleSheet(STYLE_PRINCIPAL)
        bouton.clicked.connect(self._verifier)
        cote.body.addWidget(bouton)

        self.etiquette_resultat = QLabel('Resultat : ---')
        self.etiquette_resultat.setStyleSheet(
            'font-size: 14px; font-weight: 600; padding: 8px;'
            ' background: #f1f5f9; border-radius: 4px;'
        )
        cote.body.addWidget(self.etiquette_resultat)
        cote.body.addStretch(1)
        return cote

    def _construire_cote_signature(self) -> QWidget:
        cote = CadreSection('Signer (avec cle privee)')
        self.entree_message_signe = ChampFormatte(
            'Message a signer', texte_defaut='Document confidentiel',
            format_defaut='Texte', multiligne=True,
        )
        cote.body.addWidget(self.entree_message_signe)
        bouton = QPushButton('Signer')
        bouton.setStyleSheet(STYLE_PRINCIPAL)
        bouton.clicked.connect(self._signer)
        cote.body.addWidget(bouton)
        self.sortie_signature = ZoneSortie('Signature', format_defaut='Hexa')
        cote.body.addWidget(self.sortie_signature)
        cote.body.addStretch(1)
        return cote

    def _construire(self):
        racine = QVBoxLayout(self)
        racine.setContentsMargins(8, 8, 8, 8)
        racine.setSpacing(8)

        titre = QLabel(f'{self.algo} - Signature numerique')
        titre.setStyleSheet('font-size: 18px; font-weight: 700; color: #003f91;')
        racine.addWidget(titre)

        haut = CadreSection('Cles de signature')
        bouton = QPushButton('Generer une nouvelle paire de cles')
        bouton.setStyleSheet(STYLE_PRINCIPAL)
        bouton.clicked.connect(self._regenerer_cles)
        haut.body.addWidget(bouton)

        self.affichage_cles = QPlainTextEdit()
        self.affichage_cles.setReadOnly(True)
        self.affichage_cles.setMaximumHeight(140)
        self.affichage_cles.setStyleSheet('font-family: monospace; font-size: 12px;')
        haut.body.addWidget(self.affichage_cles)
        racine.addWidget(haut)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self._construire_cote_signature())
        splitter.addWidget(self._construire_cote_verification())
        splitter.setSizes([1, 1])
        racine.addWidget(splitter, stretch=1)


class PanneauChiffrementAsymetrique(QWidget):
    def __init__(self, algo: str, parent=None):
        super().__init__(parent)
        assert algo in ('RSA', 'ElGamal')
        self.algo = algo
        self._cle_privee = None
        self._cle_publique = None
        self._construire()
        self.affichage_cles.setPlainText(
            'Aucune cle generee. Cliquer \'Generer une nouvelle paire de cles\''
            ' pour commencer.'
        )

    def _afficher_erreur(self, titre: str, msg: str):
        boite = QMessageBox(self)
        boite.setWindowTitle(titre)
        boite.setText(msg)
        boite.setIcon(QMessageBox.Icon.Warning)
        boite.exec()

    def _dechiffrer(self):
        try:
            if self._cle_privee is None:
                raise ValueError('Generer d\'abord une paire de cles (bouton en haut)')
            if self.algo == 'RSA':
                from asymmetric import rsa as module_rsa
                blob = self.entree_chiffre.vers_octets()
                taille_rsa = self._cle_privee.key_size // 8
                if len(blob) == taille_rsa:
                    m = module_rsa.dechiffrer(self._cle_privee, blob)
                else:
                    m = module_rsa.dechiffrer_hybride(self._cle_privee, blob)
                self.sortie_clair.definir_octets(m)
            else:
                from asymmetric import elgamal
                p, g, x = self._cle_privee
                blob = self.entree_chiffre.vers_octets().decode('ascii', errors='replace')
                c1s, c2s = blob.split(':')
                c1 = int(c1s, 16)
                c2 = int(c2s, 16)
                M = elgamal.dechiffrer(p, x, c1, c2)
                self.sortie_clair.definir_texte(str(M))
        except Exception as e:
            self._afficher_erreur('Erreur dechiffrement', str(e))

    def _chiffrer(self):
        try:
            if self._cle_publique is None:
                raise ValueError('Generer d\'abord une paire de cles (bouton en haut)')
            if self.algo == 'RSA':
                from asymmetric import rsa as module_rsa
                msg = self.entree_message.vers_octets()
                if self.case_hybride.isChecked():
                    c = module_rsa.chiffrer_hybride(self._cle_publique, msg)
                else:
                    if len(msg) > self._limite_oaep:
                        raise ValueError(
                            f'RSA-OAEP-SHA256 plafonne a {self._limite_oaep} octets pour cette cle'
                            f' (message = {len(msg)} octets). Cochez \'Mode hybride\' pour passer'
                            f' la limite avec RSA + AES-GCM.'
                        )
                    c = module_rsa.chiffrer(self._cle_publique, msg)
                self.sortie_chiffre.definir_octets(c)
            else:
                from asymmetric import elgamal
                p, g, y = self._cle_publique
                txt = self.entree_message.texte()
                try:
                    M = int(txt)
                except ValueError:
                    raise ValueError('ElGamal : le message doit etre un entier 0 < M < p')
                if not (0 < M < p):
                    raise ValueError(f'ElGamal : M doit verifier 0 < M < p (p a ~{p.bit_length()} bits)')
                c1, c2 = elgamal.chiffrer(p, g, y, M)
                bloc = f'{hex(c1)}:{hex(c2)}'.encode('ascii')
                self.sortie_chiffre.definir_octets(bloc)
        except Exception as e:
            self._afficher_erreur('Erreur chiffrement', str(e))

    def _copier_chiffre(self):
        try:
            self.entree_chiffre.definir_octets(self.sortie_chiffre.vers_octets())
        except Exception as e:
            self._afficher_erreur('Copie', str(e))

    def _regenerer_cles(self):
        bits = int(self.choix_bits.valeur())
        algo = self.algo
        self.affichage_cles.setPlainText(
            f'Generation de cles {algo} {bits} bits en cours...\n'
            f'(Les cles ElGamal en 2048 bits peuvent prendre 30 a 90 secondes)'
        )

        def work():
            if algo == 'RSA':
                from asymmetric import rsa as module_rsa
                priv, pub = module_rsa.generer_cles(bits)
                return ('RSA', priv, pub)
            else:
                from asymmetric import elgamal
                p, g, x, y = elgamal.generer_cles(bits)
                return ('ElGamal', (p, g, x), (p, g, y))

        def on_done(resultat):
            kind, priv, pub = resultat
            self._cle_privee, self._cle_publique = priv, pub

            def court(n):
                h = hex(n) if isinstance(n, int) else str(n)
                return h if len(h) <= 100 else h[:100] + '...'

            if kind == 'RSA':
                pub_nums = pub.public_numbers()
                priv_nums = priv.private_numbers()
                self.affichage_cles.setPlainText(
                    f'=== Cle publique (n, e) ===\n'
                    f'n  : {court(pub_nums.n)}\n'
                    f'e  : {pub_nums.e}\n'
                    f'\n=== Cle privee (d, p, q) ===\n'
                    f'd  : {court(priv_nums.d)}\n'
                    f'p  : {court(priv_nums.p)}\n'
                    f'q  : {court(priv_nums.q)}'
                )
            else:
                p, g, x = priv
                _, _, y = pub
                self.affichage_cles.setPlainText(
                    f'=== Cle publique (p, g, y) ===\n'
                    f'p  : {court(p)}\n'
                    f'g  : {g}\n'
                    f'y  : {court(y)}  (= g^x mod p)\n'
                    f'\n=== Cle privee (x) ===\n'
                    f'x  : {court(x)}'
                )

        def on_failed(msg):
            self.affichage_cles.setPlainText(f'Erreur generation cles :\n{msg}')

        self._thread_cles = executer_async(self, work, on_done, on_failed)

    def _construire_cote_dechiffrement(self) -> QWidget:
        cote = CadreSection('Dechiffrement (avec cle privee)')
        self.entree_chiffre = ChampFormatte(
            'Chiffre :',
            texte_defaut='',
            format_defaut='Hexa',
            multiligne=True,
        )
        cote.body.addWidget(self.entree_chiffre)

        bouton_copie = QPushButton('Copier le chiffre')
        bouton_copie.clicked.connect(self._copier_chiffre)
        cote.body.addWidget(bouton_copie)

        bouton = QPushButton('Déchiffrer')
        bouton.setStyleSheet(STYLE_PRINCIPAL)
        bouton.clicked.connect(self._dechiffrer)
        cote.body.addWidget(bouton)

        self.sortie_clair = ZoneSortie('Message dechiffre', format_defaut='Texte')
        cote.body.addWidget(self.sortie_clair)
        cote.body.addStretch(1)
        return cote

    def _maj_limite_oaep(self, _=None):
        if self.algo != 'RSA':
            return
        from asymmetric.rsa import taille_max_oaep
        self._limite_oaep = taille_max_oaep(int(self.choix_bits.valeur()))
        self.case_hybride.setText(
            f'Mode hybride RSA + AES-GCM (necessaire au-dela de {self._limite_oaep} octets)'
        )

    def _construire_cote_chiffrement(self) -> QWidget:
        cote = CadreSection('Chiffrement (avec cle publique)')
        self.entree_message = ChampFormatte(
            'Message en clair',
            texte_defaut=('Hello RSA' if self.algo == 'RSA' else '12345'),
            format_defaut='Texte',
            multiligne=(self.algo == 'RSA'),
        )
        cote.body.addWidget(self.entree_message)

        if self.algo == 'RSA':
            from asymmetric.rsa import taille_max_oaep
            self._limite_oaep = taille_max_oaep(int(self.choix_bits.valeur()))
            self.case_hybride = QCheckBox(
                f'Mode hybride RSA + AES-GCM (necessaire au-dela de {self._limite_oaep} octets)'
            )
            self.case_hybride.setToolTip(
                'RSA-OAEP-SHA256 chiffre au plus \'taille_cle/8 - 66\' octets en un appel.\n'
                'Hybride : RSA chiffre une cle AES aleatoire, AES-GCM chiffre le message complet.'
            )
            cote.body.addWidget(self.case_hybride)
            self.choix_bits.changed.connect(self._maj_limite_oaep)

        bouton = QPushButton('Chiffrer')
        bouton.setStyleSheet(STYLE_PRINCIPAL)
        bouton.clicked.connect(self._chiffrer)
        cote.body.addWidget(bouton)

        self.sortie_chiffre = ZoneSortie('Chiffre', format_defaut='Hexa')
        cote.body.addWidget(self.sortie_chiffre)
        cote.body.addStretch(1)
        return cote

    def _appliquer_cles_manuelles(self):
        try:
            kv = self._analyser_texte_cles()
            if self.algo == 'RSA':
                if not all(k in kv for k in ('n', 'e', 'd')):
                    raise ValueError('RSA : n, e et d sont obligatoires')
                from cryptography.hazmat.primitives.asymmetric import rsa as crypto_rsa
                n, e, d = kv['n'], kv['e'], kv['d']
                p = kv.get('p')
                q = kv.get('q')
                if p is None or q is None:
                    raise ValueError(
                        'RSA : p et q sont aussi requis pour reconstruire la cle privee'
                        ' (la lib cryptography ne permet pas d\'importer juste (n,e,d)).'
                        ' Tu peux les obtenir en generant une cle avec \'Generer\' puis'
                        ' en copiant les valeurs affichees.'
                    )
                dmp1 = d % (p - 1)
                dmq1 = d % (q - 1)
                iqmp = pow(q, -1, p)
                pub_nums = crypto_rsa.RSAPublicNumbers(e=e, n=n)
                priv_nums = crypto_rsa.RSAPrivateNumbers(
                    p=p, q=q, d=d, dmp1=dmp1, dmq1=dmq1, iqmp=iqmp,
                    public_numbers=pub_nums,
                )
                self._cle_privee = priv_nums.private_key()
                self._cle_publique = pub_nums.public_key()
            else:
                if 'p' not in kv or 'g' not in kv:
                    raise ValueError('ElGamal : p et g sont obligatoires')
                p, g = kv['p'], kv['g']
                x = kv.get('x')
                y = kv.get('y')
                if x is None and y is None:
                    raise ValueError('ElGamal : x (privee) ou y (publique) requis')
                if y is None and x is not None:
                    y = pow(g, x, p)
                self._cle_privee = (p, g, x) if x is not None else None
                self._cle_publique = (p, g, y)

            self.affichage_cles.setPlainText(
                self.affichage_cles.toPlainText().rstrip()
                + '\n\n# Cles importees avec succes.'
            )
        except Exception as e:
            self._afficher_erreur('Import cles', str(e))

    def _analyser_texte_cles(self) -> dict:
        resultat = {}
        for raw in self.affichage_cles.toPlainText().splitlines():
            ligne = raw.split('#')[0].strip()
            if not ligne or '=' not in ligne:
                continue
            nom, val = [s.strip() for s in ligne.split('=', 1)]
            nom = nom.lower()
            val = val.strip()
            if not val or val.startswith('0x...'):
                continue
            base = 16 if val.lower().startswith('0x') else 10
            try:
                resultat[nom] = int(val, base)
            except ValueError as e:
                raise ValueError(f'Impossible de parser \'{nom}\' = \'{val}\' : {e}')
        return resultat

    def _basculer_manuel(self, coche: bool):
        self.affichage_cles.setReadOnly(not coche)
        self.bouton_appliquer.setVisible(coche)
        if coche and (self._cle_publique is None or 'Aucune cle' in self.affichage_cles.toPlainText()):
            if self.algo == 'RSA':
                self.affichage_cles.setPlainText(
                    'n = 0x...\n'
                    'e = 65537\n'
                    'd = 0x...\n'
                    'p = 0x...    # optionnel mais ameliore les perfs\n'
                    'q = 0x...    # optionnel'
                )
            else:
                self.affichage_cles.setPlainText(
                    'p = 0x...\n'
                    'g = 2\n'
                    'x = 0x...    # cle privee\n'
                    'y = 0x...    # cle publique (= g^x mod p, sera recalcule si absent)'
                )

    def _construire(self):
        racine = QVBoxLayout(self)
        racine.setContentsMargins(8, 8, 8, 8)
        racine.setSpacing(8)

        titre = QLabel(f'{self.algo} - Chiffrement asymetrique')
        titre.setStyleSheet('font-size: 18px; font-weight: 700; color: #003f91;')
        racine.addWidget(titre)

        haut = CadreSection('Cles')
        controles = QHBoxLayout()
        tailles = ['1024', '2048', '3072', '4096'] if self.algo == 'RSA' else ['512', '1024', '2048']
        defaut = '2048' if self.algo == 'RSA' else '512'
        self.choix_bits = ListeDeroulante('Taille (bits)', tailles, defaut=defaut)
        controles.addWidget(self.choix_bits)
        bouton = QPushButton('Generer une nouvelle paire de cles')
        bouton.setStyleSheet(STYLE_PRINCIPAL)
        bouton.clicked.connect(self._regenerer_cles)
        controles.addWidget(bouton)

        self.case_manuelle = QCheckBox('Editer manuellement (non securise)')
        self.case_manuelle.toggled.connect(self._basculer_manuel)
        controles.addWidget(self.case_manuelle)

        self.bouton_appliquer = QPushButton('Appliquer la cle saisie')
        self.bouton_appliquer.setVisible(False)
        self.bouton_appliquer.clicked.connect(self._appliquer_cles_manuelles)
        controles.addWidget(self.bouton_appliquer)

        controles.addStretch(1)
        haut.body.addLayout(controles)

        self.affichage_cles = QPlainTextEdit()
        self.affichage_cles.setReadOnly(True)
        self.affichage_cles.setMaximumHeight(300)
        self.affichage_cles.setStyleSheet('font-family: monospace; font-size: 12px;')
        haut.body.addWidget(self.affichage_cles)

        aide = QLabel(
            'Format manuel : une cle par ligne \'nom = valeur\' (decimal ou hexa avec 0x).'
            + (' Requis : n, e, d (pour dechiffrer). p, q optionnels.'
               if self.algo == 'RSA'
               else ' Requis : p, g, x (privee) ou p, g, y (publique).')
        )
        aide.setWordWrap(True)
        aide.setStyleSheet('color: #64748b; font-size: 11px;')
        haut.body.addWidget(aide)

        racine.addWidget(haut)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self._construire_cote_chiffrement())
        splitter.addWidget(self._construire_cote_dechiffrement())
        splitter.setSizes([1, 1])
        racine.addWidget(splitter, stretch=1)


class PanneauChiffrementSymetrique(QWidget):
    def __init__(self, algo: str, parent=None):
        super().__init__(parent)
        if algo not in CONFIG_SYM:
            raise ValueError(f'Algorithme symetrique inconnu : {algo}')
        self.algo = algo
        self.config = CONFIG_SYM[algo]
        self._construire()
        self._mode_modifie(self.config['default_mode'])

    def _afficher_erreur(self, titre: str, msg: str):
        boite = QMessageBox(self)
        boite.setWindowTitle(titre)
        boite.setText(msg)
        boite.setIcon(QMessageBox.Icon.Warning)
        boite.exec()

    def _dechiffrer(self):
        try:
            mode = self.choix_mode.valeur()
            blob = self.entree_chiffre.vers_octets()
            cle = self.entree_cle_dechiffre.vers_octets()
            taille_iv = self.config['iv_size_fn'](mode)
            iv = self.entree_iv_dechiffre.vers_octets() if taille_iv > 0 else b''
            padding = self.choix_padding.valeur() if self.config['padding_fn'](mode) else 'PKCS7'

            clair = self.config['decrypt'](mode, blob, cle, iv, padding)
            self.sortie_clair.definir_octets(clair)
        except Exception as e:
            self._afficher_erreur('Erreur dechiffrement', f'{e}\n\n{traceback.format_exc()}')

    def _chiffrer(self):
        try:
            mode = self.choix_mode.valeur()
            msg = self.entree_message.vers_octets()
            cle = self.entree_cle_chiffre.vers_octets()
            taille_iv = self.config['iv_size_fn'](mode)
            iv = self.entree_iv_chiffre.vers_octets() if taille_iv > 0 else b''
            padding = self.choix_padding.valeur() if self.config['padding_fn'](mode) else 'PKCS7'

            taille_attendue = int(self.choix_taille_cle.valeur())
            if len(cle) != taille_attendue:
                raise ValueError(f'Cle doit faire {taille_attendue} octets (recue {len(cle)})')
            if taille_iv and len(iv) != taille_iv:
                raise ValueError(f'IV/Nonce doit faire {taille_iv} octets (recu {len(iv)})')

            chiffre = self.config['encrypt'](mode, msg, cle, iv, padding)
            self.sortie_chiffre.definir_octets(chiffre)
        except Exception as e:
            self._afficher_erreur('Erreur chiffrement', f'{e}\n\n{traceback.format_exc()}')

    def _copier_depuis_chiffrement(self):
        try:
            self.entree_chiffre.definir_octets(self.sortie_chiffre.vers_octets())
            self.entree_cle_dechiffre.definir_octets(self.entree_cle_chiffre.vers_octets())
            self.entree_iv_dechiffre.definir_octets(self.entree_iv_chiffre.vers_octets())
        except Exception as e:
            self._afficher_erreur('Copie', str(e))

    def _taille_cle_modifiee(self, taille_str: str):
        taille = int(taille_str)
        self.entree_cle_chiffre._taille_gen = taille
        try:
            if len(self.entree_cle_chiffre.vers_octets()) != taille:
                self.entree_cle_chiffre.definir_octets(secrets.token_bytes(taille))
        except Exception:
            self.entree_cle_chiffre.definir_octets(secrets.token_bytes(taille))

    def _mode_modifie(self, mode: str):
        taille_iv = self.config['iv_size_fn'](mode)
        a_padding = self.config['padding_fn'](mode)
        self.entree_iv_chiffre.setVisible(taille_iv > 0)
        self.entree_iv_dechiffre.setVisible(taille_iv > 0)
        if taille_iv > 0:
            self.entree_iv_chiffre._taille_gen = taille_iv
            self.entree_iv_dechiffre._taille_gen = taille_iv
            for iv_field in (self.entree_iv_chiffre, self.entree_iv_dechiffre):
                try:
                    if len(iv_field.vers_octets()) != taille_iv:
                        iv_field.definir_octets(secrets.token_bytes(taille_iv))
                except Exception:
                    iv_field.definir_octets(secrets.token_bytes(taille_iv))
        self.choix_padding.setVisible(a_padding)

    def _construire_cote_dechiffrement(self) -> QWidget:
        cote = CadreSection('Dechiffrement')
        self.entree_chiffre = ChampFormatte(
            'Chiffre :', texte_defaut='', format_defaut='Hexa', multiligne=True,
        )
        cote.body.addWidget(self.entree_chiffre)

        self.entree_cle_dechiffre = ChampFormatte(
            'Cle (identique a gauche) :', texte_defaut='', format_defaut='Hexa',
            taille_generation=None,
        )
        cote.body.addWidget(self.entree_cle_dechiffre)

        self.entree_iv_dechiffre = ChampFormatte(
            'IV / Nonce (identique a gauche) :', texte_defaut='', format_defaut='Hexa',
            taille_generation=None,
        )
        cote.body.addWidget(self.entree_iv_dechiffre)

        bouton_dechiffrer = QPushButton('Déchiffrer')
        bouton_dechiffrer.setStyleSheet(STYLE_PRINCIPAL)
        bouton_dechiffrer.clicked.connect(self._dechiffrer)
        cote.body.addWidget(bouton_dechiffrer)

        bouton_copie = QPushButton('Copier chiffre, cle et IV')
        bouton_copie.clicked.connect(self._copier_depuis_chiffrement)
        cote.body.addWidget(bouton_copie)

        self.sortie_clair = ZoneSortie('Message dechiffre', format_defaut='Texte')
        cote.body.addWidget(self.sortie_clair)

        cote.body.addStretch(1)
        return cote

    def _construire_cote_chiffrement(self) -> QWidget:
        cote = CadreSection('Chiffrement')
        self.entree_message = ChampFormatte(
            'Message en clair', texte_defaut='Hello AES', format_defaut='Texte', multiligne=True,
        )
        cote.body.addWidget(self.entree_message)

        self.entree_cle_chiffre = ChampFormatte(
            'Cle secrete :', texte_defaut='', format_defaut='Hexa',
            taille_generation=self.config['default_key_size'],
        )
        self.entree_cle_chiffre.definir_octets(secrets.token_bytes(self.config['default_key_size']))
        cote.body.addWidget(self.entree_cle_chiffre)

        iv_size = self.config['iv_size_fn'](self.config['default_mode'])
        self.entree_iv_chiffre = ChampFormatte(
            'IV / Nonce :', texte_defaut='', format_defaut='Hexa',
            taille_generation=iv_size,
        )
        self.entree_iv_chiffre.definir_octets(secrets.token_bytes(iv_size))
        cote.body.addWidget(self.entree_iv_chiffre)

        bouton_chiffrer = QPushButton('Chiffrer')
        bouton_chiffrer.setStyleSheet(STYLE_PRINCIPAL)
        bouton_chiffrer.clicked.connect(self._chiffrer)
        cote.body.addWidget(bouton_chiffrer)

        self.sortie_chiffre = ZoneSortie('Chiffre', format_defaut='Hexa')
        cote.body.addWidget(self.sortie_chiffre)

        cote.body.addStretch(1)
        return cote

    def _construire(self):
        racine = QVBoxLayout(self)
        racine.setContentsMargins(8, 8, 8, 8)
        racine.setSpacing(8)

        titre = QLabel(f'{self.algo} - Chiffrement / dechiffrement')
        titre.setStyleSheet('font-size: 18px; font-weight: 700; color: #003f91;')
        racine.addWidget(titre)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.addWidget(self._construire_cote_chiffrement())
        splitter.addWidget(self._construire_cote_dechiffrement())
        splitter.setSizes([1, 1])
        racine.addWidget(splitter, stretch=1)

        bas = QHBoxLayout()
        bas.setSpacing(12)

        self.choix_mode = ListeDeroulante(
            'Mode :', self.config['modes'], defaut=self.config['default_mode']
        )
        self.choix_mode.changed.connect(self._mode_modifie)
        bas.addWidget(self.choix_mode)

        self.choix_taille_cle = ListeDeroulante(
            'Taille de la cle (octets) :',
            [str(k) for k in self.config['key_sizes']],
            defaut=str(self.config['default_key_size']),
        )
        self.choix_taille_cle.changed.connect(self._taille_cle_modifiee)
        bas.addWidget(self.choix_taille_cle)

        self.choix_padding = ListeDeroulante(
            'Padding :', ['PKCS7', 'Zero', 'None'], defaut='PKCS7'
        )
        bas.addWidget(self.choix_padding)
        bas.addStretch(1)

        racine.addLayout(bas)
