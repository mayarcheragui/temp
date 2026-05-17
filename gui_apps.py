import os
import socket
import threading

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (
    QComboBox,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)


class ColonneDiscussion(QWidget):

    def __init__(self, titre: str, accent: str):
        super().__init__()
        self.accent = accent
        self.setStyleSheet('QWidget { background-color: transparent; }')

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(8)

        header = QWidget()
        header.setObjectName('chatHeader')
        header.setStyleSheet(
            '#chatHeader {'
            '  background-color: #e5f4e3;'
            '  border: 1px solid #d6dde6;'
            '  border-bottom: none;'
            '  border-top-left-radius: 8px;'
            '  border-top-right-radius: 8px;'
            '}'
        )
        h = QHBoxLayout(header)
        h.setContentsMargins(14, 10, 14, 10)
        dot = QLabel()
        dot.setFixedSize(10, 10)
        dot.setStyleSheet(f'background-color: {accent}; border-radius: 5px;')
        h.addWidget(dot)
        h.addSpacing(8)
        titre_w = QLabel(titre)
        titre_w.setStyleSheet('font-weight: 600; color: #003f91; font-size: 13px; background: transparent;')
        h.addWidget(titre_w)
        h.addStretch(1)
        self._lbl_meta = QLabel('')
        self._lbl_meta.setStyleSheet('color: #5e6b80; font-size: 11px; background: transparent;')
        h.addWidget(self._lbl_meta)
        outer.addWidget(header)

        self._bubbles = QWidget()
        self._bubbles.setObjectName('chatBubbles')
        self._bubbles.setStyleSheet('#chatBubbles { background-color: #ffffff; }')
        self._bubbles_layout = QVBoxLayout(self._bubbles)
        self._bubbles_layout.setContentsMargins(12, 12, 12, 12)
        self._bubbles_layout.setSpacing(6)
        self._bubbles_layout.addStretch(1)

        self._scroll = QScrollArea()
        self._scroll.setWidget(self._bubbles)
        self._scroll.setWidgetResizable(True)
        self._scroll.setStyleSheet(
            'QScrollArea {'
            '  background-color: white;'
            '  border: 1px solid #e2e8f0;'
            '  border-top: none;'
            '  border-bottom-left-radius: 8px;'
            '  border-bottom-right-radius: 8px;'
            '}'
        )
        outer.addWidget(self._scroll, 1)

        input_row = QHBoxLayout()
        input_row.setSpacing(6)
        self._input = QLineEdit()
        self._input.setPlaceholderText('Tapez un message...')
        self._input.setEnabled(False)
        input_row.addWidget(self._input, 1)
        self._send = QPushButton('Envoyer')
        self._send.setProperty('primary', True)
        self._send.setMinimumWidth(96)
        self._send.setStyleSheet(
            'QPushButton {'
            '  background-color: #003f91; color: #ffffff;'
            '  border: 1px solid #003f91; border-radius: 6px;'
            '  padding: 8px 18px; font-weight: 600;'
            '}'
            'QPushButton:hover { background-color: #5da9e9; border-color: #5da9e9; }'
            'QPushButton:pressed { background-color: #002a66; }'
            'QPushButton:disabled { background-color: #b8c8e3; color: #ffffff;'
            ' border-color: #b8c8e3; }'
        )
        self._send.setEnabled(False)
        input_row.addWidget(self._send)
        outer.addLayout(input_row)

    # -- Public ------------------------------------------------------------

    def texte_input(self) -> str:
        return self._input.text()

    def tout_effacer(self):
        while self._bubbles_layout.count() > 1:
            item = self._bubbles_layout.takeAt(0)
            self._supprimer_item(item)

    def ajouter_bulle(self, texte: str, sortant: bool):
        bulle = QLabel(texte)
        bulle.setWordWrap(True)
        bulle.setMaximumWidth(420)
        bulle.setMinimumWidth(60)
        bulle.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        if sortant:
            bulle.setStyleSheet(
                f'background-color: {self.accent}; color: white; '
                'padding: 8px 14px; border-radius: 12px; font-size: 13px;'
                ' min-height: 18px;'
            )
        else:
            bulle.setStyleSheet(
                'background-color: #e5f4e3; color: #0f1e3a; '
                'padding: 8px 14px; border-radius: 12px; font-size: 13px;'
                ' min-height: 18px;'
            )
        ligne = QHBoxLayout()
        ligne.setContentsMargins(0, 0, 0, 0)
        if sortant:
            ligne.addStretch(1)
            ligne.addWidget(bulle)
        else:
            ligne.addWidget(bulle)
            ligne.addStretch(1)
        self._bubbles_layout.insertLayout(self._bubbles_layout.count() - 1, ligne)
        self._defiler()

    def ajouter_systeme(self, texte: str):
        bulle = QLabel(texte)
        bulle.setStyleSheet(
            'color: #5da9e9; font-style: italic; font-size: 11px; padding: 2px;'
        )
        bulle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        bulle.setWordWrap(True)
        self._bubbles_layout.insertWidget(self._bubbles_layout.count() - 1, bulle)
        self._defiler()

    def lier_envoi(self, callback):
        self._input.returnPressed.connect(callback)
        self._send.clicked.connect(callback)

    def effacer_saisie(self):
        self._input.clear()

    def activer_saisie(self, oui: bool):
        self._input.setEnabled(oui)
        self._send.setEnabled(oui)
        if oui:
            self._input.setFocus()

    def definir_meta(self, texte: str):
        self._lbl_meta.setText(texte)

    # -- Interne ----------------------------------------------------------

    def _defiler(self):
        QTimer.singleShot(
            0,
            lambda: self._scroll.verticalScrollBar().setValue(
                self._scroll.verticalScrollBar().maximum()
            ),
        )

    def _supprimer_item(self, item):
        if item is None:
            return
        w = item.widget()
        if w is not None:
            w.deleteLater()
            return
        layout = item.layout()
        if layout is not None:
            while layout.count():
                self._supprimer_item(layout.takeAt(0))


class PanneauChatTCP(QWidget):

    DESCRIPTION = (
        'Session TCP locale client <-> serveur avec handshake RSA-OAEP, '
        'chiffrement AES + HMAC-SHA256. Les deux extremites tournent dans '
        'le meme processus : tapez depuis le client OU le serveur, '
        'les messages traversent le canal chiffre.'
    )

    signal_recu_client = Signal(str)
    signal_recu_serveur = Signal(str)
    signal_etat = Signal(str)
    signal_pret = Signal()
    signal_arrete = Signal()
    signal_journal = Signal(str)

    def __init__(self):
        super().__init__()
        self._arret = threading.Event()
        self._listen_sock = None
        self._sock_client = None
        self._sock_serveur = None
        self._canal_client = None
        self._canal_serveur = None
        self._port_ecoute = None

        layout = QVBoxLayout(self)
        layout.setSpacing(14)

        info = QLabel(self.DESCRIPTION)
        info.setProperty('role', 'subtitle')
        info.setWordWrap(True)
        layout.addWidget(info)

        ctl = QHBoxLayout()
        ctl.setSpacing(8)
        self._b_start = QPushButton('Lancer la session')
        self._b_start.setProperty('primary', True)
        self._b_start.clicked.connect(self._demarrer)
        ctl.addWidget(self._b_start)
        self._b_stop = QPushButton('Arreter')
        self._b_stop.setProperty('danger', True)
        self._b_stop.clicked.connect(self._arreter)
        self._b_stop.setEnabled(False)
        ctl.addWidget(self._b_stop)
        ctl.addStretch(1)
        self._lbl_etat = QLabel('Inactif')
        self._lbl_etat.setProperty('role', 'subtitle')
        ctl.addWidget(self._lbl_etat)
        layout.addLayout(ctl)

        cols = QHBoxLayout()
        cols.setSpacing(14)
        self._col_client = ColonneDiscussion('Client', accent='#003f91')
        self._col_serveur = ColonneDiscussion('Serveur', accent='#5da9e9')
        self._col_client.lier_envoi(self._envoyer_client)
        self._col_serveur.lier_envoi(self._envoyer_serveur)
        cols.addWidget(self._col_client, 1)
        cols.addWidget(self._col_serveur, 1)
        layout.addLayout(cols, 1)

        self.signal_recu_client.connect(
            lambda t: self._col_client.ajouter_bulle(t, sortant=False)
        )
        self.signal_recu_serveur.connect(
            lambda t: self._col_serveur.ajouter_bulle(t, sortant=False)
        )
        self.signal_etat.connect(self._lbl_etat.setText)
        self.signal_pret.connect(self._sur_pret)
        self.signal_arrete.connect(self._sur_arrete)
        self.signal_journal.connect(self._sur_journal)

    # -- Cycle de vie ------------------------------------------------------

    def _demarrer(self):
        self._arret = threading.Event()
        self._b_start.setEnabled(False)
        self._b_stop.setEnabled(True)
        self._col_client.tout_effacer()
        self._col_serveur.tout_effacer()
        self.signal_etat.emit('Initialisation...')
        threading.Thread(target=self._initialiser, daemon=True).start()

    def _arreter(self):
        self._arret.set()
        for s in (self._sock_client, self._sock_serveur, self._listen_sock):
            try:
                if s is not None:
                    s.close()
            except Exception:
                pass
        self._sock_client = None
        self._sock_serveur = None
        self._listen_sock = None
        self._canal_client = None
        self._canal_serveur = None
        self._port_ecoute = None
        self.signal_arrete.emit()

    def _initialiser(self):
        try:
            from applications.secure_channel import (
                client_handshake,
                serveur_handshake,
            )
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(('127.0.0.1', 0))
            sock.listen(1)
            sock.settimeout(3.0)
            self._listen_sock = sock
            self._port_ecoute = sock.getsockname()[1]
            self.signal_journal.emit(f'Serveur ecoute sur 127.0.0.1:{self._port_ecoute}')

            client_done = threading.Event()

            def connect_client():
                try:
                    sc = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sc.connect(('127.0.0.1', self._port_ecoute))
                    self._sock_client = sc
                    self._canal_client = client_handshake(sc)
                    self.signal_journal.emit('Handshake client : OK')
                except Exception as e:
                    self.signal_journal.emit(f'[client] {type(e).__name__}: {e}')
                finally:
                    client_done.set()

            threading.Thread(target=connect_client, daemon=True).start()

            try:
                conn, _ = sock.accept()
            except socket.timeout:
                self.signal_journal.emit('Timeout accept (pas de connexion entrante)')
                self.signal_etat.emit('Echec')
                self.signal_arrete.emit()
                return

            self._sock_serveur = conn
            self._canal_serveur = serveur_handshake(conn)
            self.signal_journal.emit('Handshake serveur : OK')

            client_done.wait(timeout=5.0)
            if self._canal_client is None:
                self.signal_etat.emit('Echec : handshake client incomplet')
                self.signal_arrete.emit()
                return

            threading.Thread(target=self._lire, args=('client',), daemon=True).start()
            threading.Thread(target=self._lire, args=('serveur',), daemon=True).start()

            self._col_client.definir_meta(f'127.0.0.1:{self._port_ecoute}')
            self._col_serveur.definir_meta(f'127.0.0.1:{self._port_ecoute}')
            self.signal_etat.emit(f'Connecte - 127.0.0.1:{self._port_ecoute}')
            self.signal_pret.emit()
        except Exception as e:
            self.signal_journal.emit(f'[init] {type(e).__name__}: {e}')
            self.signal_etat.emit('Erreur')
            self.signal_arrete.emit()

    def _lire(self, kind):
        canal = self._canal_client if kind == 'client' else self._canal_serveur
        while not self._arret.is_set() and canal is not None:
            try:
                data = canal.recevoir()
            except (ConnectionError, ValueError, OSError):
                return
            except Exception as e:
                self.signal_journal.emit(f'[reader-{kind}] {type(e).__name__}: {e}')
                return
            texte = data.decode('utf-8', errors='replace')
            if kind == 'client':
                self.signal_recu_client.emit(texte)
            else:
                self.signal_recu_serveur.emit(texte)

    def _envoyer_client(self):
        if self._canal_client is None:
            return
        texte = self._col_client.texte_input()
        if not texte:
            return
        try:
            self._canal_client.envoyer(texte.encode('utf-8'))
            self._col_client.ajouter_bulle(texte, sortant=True)
            self._col_client.effacer_saisie()
        except Exception as e:
            self.signal_journal.emit(f'[client-send] {type(e).__name__}: {e}')

    def _envoyer_serveur(self):
        if self._canal_serveur is None:
            return
        texte = self._col_serveur.texte_input()
        if not texte:
            return
        try:
            self._canal_serveur.envoyer(texte.encode('utf-8'))
            self._col_serveur.ajouter_bulle(texte, sortant=True)
            self._col_serveur.effacer_saisie()
        except Exception as e:
            self.signal_journal.emit(f'[serveur-send] {type(e).__name__}: {e}')

    # -- Reactions UI ------------------------------------------------------

    def _sur_pret(self):
        self._col_client.activer_saisie(True)
        self._col_serveur.activer_saisie(True)

    def _sur_arrete(self):
        self._col_client.activer_saisie(False)
        self._col_serveur.activer_saisie(False)
        self._b_start.setEnabled(True)
        self._b_stop.setEnabled(False)
        self._lbl_etat.setText('Inactif')
        self._col_client.definir_meta('')
        self._col_serveur.definir_meta('')

    def _sur_journal(self, msg):
        self._col_client.ajouter_systeme(msg)
        self._col_serveur.ajouter_systeme(msg)


class PanneauChatBluetooth(QWidget):

    DESCRIPTION = (
        'Session Bluetooth (RFCOMM) avec handshake RSA-OAEP + chiffrement '
        'AES-CTR + HMAC-SHA256. Necessite Bluetooth et une carte BLE.'
    )

    signal_recu_serveur = Signal(str)
    signal_recu_client = Signal(str)
    signal_etat_serveur = Signal(str)
    signal_etat_client = Signal(str)
    signal_journal_serveur = Signal(str)
    signal_journal_client = Signal(str)
    signal_pret_serveur = Signal()
    signal_pret_client = Signal()
    signal_arrete_serveur = Signal()
    signal_arrete_client = Signal()

    def __init__(self):
        super().__init__()
        self._arret_serveur = threading.Event()
        self._arret_client = threading.Event()
        self._transport_serveur = None
        self._transport_client = None
        self._canal_serveur = None
        self._canal_client = None

        layout = QVBoxLayout(self)
        layout.setSpacing(12)

        info = QLabel(self.DESCRIPTION)
        info.setProperty('role', 'subtitle')
        info.setWordWrap(True)
        layout.addWidget(info)

        from applications import ble_secure as ble_mod
        self._ble_mod = ble_mod
        self._central_ok = ble_mod.disponible_central()
        self._peripheral_ok = ble_mod.disponible_peripheral()

        if not (self._central_ok and self._peripheral_ok):
            manquant = []
            if not self._central_ok:
                manquant.append('bleak (client)')
            if not self._peripheral_ok:
                manquant.append('bless (serveur, necessite VS Build Tools sur Windows)')
            warning = QLabel(
                'Dependances Bluetooth manquantes : '
                + ', '.join(manquant)
                + '. Installez les avec : pip install bleak bless. '
                'Sur Windows, bless necessite Visual Studio Build Tools '
                '(aka.ms/vs/17/release/vs_buildtools.exe). '
                'Le client BLE (bleak) est deja operationnel.'
            )
            warning.setWordWrap(True)
            warning.setStyleSheet(
                'background-color: #fee2e2; color: #991b1b; padding: 12px;'
                ' border-radius: 6px; font-weight: 600;'
            )
            layout.addWidget(warning)

        params = QHBoxLayout()
        params.setSpacing(8)
        params.addWidget(QLabel('Nom du service :'))
        self._nom = QLineEdit('SecureChannelBLE')
        self._nom.setMinimumWidth(220)
        params.addWidget(self._nom)
        params.addStretch(1)
        layout.addLayout(params)

        cols = QHBoxLayout()
        cols.setSpacing(14)

        serveur_box = QVBoxLayout()
        serveur_ctl = QHBoxLayout()
        self._b_start_s = QPushButton('Lancer le serveur')
        self._b_start_s.setProperty('primary', True)
        self._b_start_s.clicked.connect(self._demarrer_serveur)
        serveur_ctl.addWidget(self._b_start_s)
        self._b_stop_s = QPushButton('Arreter')
        self._b_stop_s.setProperty('danger', True)
        self._b_stop_s.setEnabled(False)
        self._b_stop_s.clicked.connect(self._arreter_serveur)
        serveur_ctl.addWidget(self._b_stop_s)
        serveur_ctl.addStretch(1)
        self._lbl_etat_s = QLabel('Inactif')
        self._lbl_etat_s.setProperty('role', 'subtitle')
        serveur_ctl.addWidget(self._lbl_etat_s)
        serveur_box.addLayout(serveur_ctl)
        self._col_serveur = ColonneDiscussion('Serveur', accent='#003f91')
        self._col_serveur.lier_envoi(self._envoyer_serveur)
        self._col_serveur.activer_saisie(False)
        serveur_box.addWidget(self._col_serveur, 1)
        serveur_widget = QWidget()
        serveur_widget.setLayout(serveur_box)
        cols.addWidget(serveur_widget, 1)

        client_box = QVBoxLayout()
        client_ctl = QHBoxLayout()
        self._b_start_c = QPushButton('Connecter le client')
        self._b_start_c.setProperty('primary', True)
        self._b_start_c.clicked.connect(self._demarrer_client)
        client_ctl.addWidget(self._b_start_c)
        self._b_stop_c = QPushButton('Arreter')
        self._b_stop_c.setProperty('danger', True)
        self._b_stop_c.setEnabled(False)
        self._b_stop_c.clicked.connect(self._arreter_client)
        client_ctl.addWidget(self._b_stop_c)
        client_ctl.addStretch(1)
        self._lbl_etat_c = QLabel('Inactif')
        self._lbl_etat_c.setProperty('role', 'subtitle')
        client_ctl.addWidget(self._lbl_etat_c)
        client_box.addLayout(client_ctl)
        self._col_client = ColonneDiscussion('Client', accent='#5da9e9')
        self._col_client.lier_envoi(self._envoyer_client)
        self._col_client.activer_saisie(False)
        client_box.addWidget(self._col_client, 1)
        client_widget = QWidget()
        client_widget.setLayout(client_box)
        cols.addWidget(client_widget, 1)

        layout.addLayout(cols, 1)

        if not self._peripheral_ok:
            self._b_start_s.setEnabled(False)
        if not self._central_ok:
            self._b_start_c.setEnabled(False)

        self.signal_recu_serveur.connect(
            lambda t: self._col_serveur.ajouter_bulle(t, sortant=False)
        )
        self.signal_recu_client.connect(
            lambda t: self._col_client.ajouter_bulle(t, sortant=False)
        )
        self.signal_etat_serveur.connect(self._lbl_etat_s.setText)
        self.signal_etat_client.connect(self._lbl_etat_c.setText)
        self.signal_journal_serveur.connect(self._col_serveur.ajouter_systeme)
        self.signal_journal_client.connect(self._col_client.ajouter_systeme)
        self.signal_pret_serveur.connect(lambda: self._col_serveur.activer_saisie(True))
        self.signal_pret_client.connect(lambda: self._col_client.activer_saisie(True))
        self.signal_arrete_serveur.connect(self._sur_arrete_serveur)
        self.signal_arrete_client.connect(self._sur_arrete_client)

    # -- Serveur -----------------------------------------------------------

    def _demarrer_serveur(self):
        if not self._peripheral_ok:
            return
        self._arret_serveur = threading.Event()
        self._b_start_s.setEnabled(False)
        self._b_stop_s.setEnabled(True)
        self._col_serveur.tout_effacer()
        self.signal_etat_serveur.emit('En attente du client...')
        threading.Thread(target=self._executer_serveur, daemon=True).start()

    def _executer_serveur(self):
        try:
            nom = self._nom.text().strip() or 'SecureChannelBLE'
            self.signal_journal_serveur.emit(
                f'Advertise GATT SecureChannelBLE (nom={nom})'
            )
            transport = self._ble_mod.serveur_ble(nom)
            self._transport_serveur = transport
            self.signal_journal_serveur.emit('Central connecte. Handshake en cours...')
            canal, _ = self._ble_mod.accepter(transport)
            self._canal_serveur = canal
            self.signal_journal_serveur.emit('Handshake OK.')
            self.signal_etat_serveur.emit('Connecte')
            self.signal_pret_serveur.emit()
            self._lire_serveur()
        except Exception as e:
            self.signal_journal_serveur.emit(f'[peripheral] {type(e).__name__}: {e}')
            self.signal_etat_serveur.emit('Erreur')
            self.signal_arrete_serveur.emit()

    def _arreter_serveur(self):
        self._arret_serveur.set()
        try:
            if self._transport_serveur is not None:
                self._transport_serveur.close()
        except Exception:
            pass
        self._transport_serveur = None
        self._canal_serveur = None
        self.signal_arrete_serveur.emit()

    def _lire_serveur(self):
        while not self._arret_serveur.is_set() and self._canal_serveur is not None:
            try:
                data = self._canal_serveur.recevoir()
            except (ConnectionError, ValueError, OSError):
                return
            except Exception as e:
                self.signal_journal_serveur.emit(f'[reader] {type(e).__name__}: {e}')
                return
            self.signal_recu_serveur.emit(data.decode('utf-8', errors='replace'))

    def _envoyer_serveur(self):
        if self._canal_serveur is None:
            return
        texte = self._col_serveur.texte_input()
        if not texte:
            return
        try:
            self._canal_serveur.envoyer(texte.encode('utf-8'))
            self._col_serveur.ajouter_bulle(texte, sortant=True)
            self._col_serveur.effacer_saisie()
        except Exception as e:
            self.signal_journal_serveur.emit(f'[send] {type(e).__name__}: {e}')

    def _sur_arrete_serveur(self):
        self._col_serveur.activer_saisie(False)
        self._b_start_s.setEnabled(self._peripheral_ok)
        self._b_stop_s.setEnabled(False)
        self._lbl_etat_s.setText('Inactif')

    # -- Client ------------------------------------------------------------

    def _demarrer_client(self):
        if not self._central_ok:
            return
        self._arret_client = threading.Event()
        self._b_start_c.setEnabled(False)
        self._b_stop_c.setEnabled(True)
        self._col_client.tout_effacer()
        nom = self._nom.text().strip() or 'SecureChannelBLE'
        self.signal_etat_client.emit(f'Recherche de {nom!r}...')
        threading.Thread(target=self._executer_client, args=(nom,), daemon=True).start()

    def _executer_client(self, nom: str):
        try:
            canal, transport = self._ble_mod.client_ble(nom, timeout_scan=30.0)
            self._transport_client = transport
            self._canal_client = canal
            self.signal_journal_client.emit(f'Connecte a {nom!r} + handshake OK')
            self.signal_etat_client.emit('Connecte')
            self.signal_pret_client.emit()
            self._lire_client()
        except Exception as e:
            self.signal_journal_client.emit(f'[central] {type(e).__name__}: {e}')
            self.signal_etat_client.emit('Erreur')
            self.signal_arrete_client.emit()

    def _lire_client(self):
        while not self._arret_client.is_set() and self._canal_client is not None:
            try:
                data = self._canal_client.recevoir()
            except (ConnectionError, ValueError, OSError):
                return
            except Exception as e:
                self.signal_journal_client.emit(f'[reader] {type(e).__name__}: {e}')
                return
            self.signal_recu_client.emit(data.decode('utf-8', errors='replace'))

    def _envoyer_client(self):
        if self._canal_client is None:
            return
        texte = self._col_client.texte_input()
        if not texte:
            return
        try:
            self._canal_client.envoyer(texte.encode('utf-8'))
            self._col_client.ajouter_bulle(texte, sortant=True)
            self._col_client.effacer_saisie()
        except Exception as e:
            self.signal_journal_client.emit(f'[send] {type(e).__name__}: {e}')

    def _arreter_client(self):
        self._arret_client.set()
        try:
            if self._transport_client is not None:
                self._transport_client.close()
        except Exception:
            pass
        self._transport_client = None
        self._canal_client = None
        self.signal_arrete_client.emit()

    def _sur_arrete_client(self):
        self._col_client.activer_saisie(False)
        self._b_start_c.setEnabled(self._central_ok)
        self._b_stop_c.setEnabled(False)
        self._lbl_etat_c.setText('Inactif')


class PanneauChatUDP(QWidget):

    DESCRIPTION = (
        'Session UDP locale client <-> serveur avec AES-CTR + HMAC-SHA256 '
        'par paquet. Cles symetriques generees a la connexion.'
    )

    signal_recu_client = Signal(str)
    signal_recu_serveur = Signal(str)
    signal_etat = Signal(str)
    signal_pret = Signal()
    signal_arrete = Signal()
    signal_journal = Signal(str)

    def __init__(self):
        super().__init__()
        self._arret = threading.Event()
        self._sock_client = None
        self._sock_serveur = None
        self._addr_client = None
        self._addr_serveur = None
        self._cle_aes = None
        self._cle_hmac = None

        layout = QVBoxLayout(self)
        layout.setSpacing(14)

        info = QLabel(self.DESCRIPTION)
        info.setProperty('role', 'subtitle')
        info.setWordWrap(True)
        layout.addWidget(info)

        ctl = QHBoxLayout()
        ctl.setSpacing(8)
        self._b_start = QPushButton('Lancer la session')
        self._b_start.setProperty('primary', True)
        self._b_start.clicked.connect(self._demarrer)
        ctl.addWidget(self._b_start)
        self._b_stop = QPushButton('Arreter')
        self._b_stop.setProperty('danger', True)
        self._b_stop.clicked.connect(self._arreter)
        self._b_stop.setEnabled(False)
        ctl.addWidget(self._b_stop)
        ctl.addStretch(1)
        self._lbl_etat = QLabel('Inactif')
        self._lbl_etat.setProperty('role', 'subtitle')
        ctl.addWidget(self._lbl_etat)
        layout.addLayout(ctl)

        cols = QHBoxLayout()
        cols.setSpacing(14)
        self._col_client = ColonneDiscussion('Client', accent='#003f91')
        self._col_serveur = ColonneDiscussion('Serveur', accent='#5da9e9')
        self._col_client.lier_envoi(self._envoyer_client)
        self._col_serveur.lier_envoi(self._envoyer_serveur)
        cols.addWidget(self._col_client, 1)
        cols.addWidget(self._col_serveur, 1)
        layout.addLayout(cols, 1)

        self.signal_recu_client.connect(
            lambda t: self._col_client.ajouter_bulle(t, sortant=False)
        )
        self.signal_recu_serveur.connect(
            lambda t: self._col_serveur.ajouter_bulle(t, sortant=False)
        )
        self.signal_etat.connect(self._lbl_etat.setText)
        self.signal_pret.connect(self._sur_pret)
        self.signal_arrete.connect(self._sur_arrete)
        self.signal_journal.connect(self._sur_journal)

    # -- Cycle de vie ------------------------------------------------------

    def _demarrer(self):
        self._arret = threading.Event()
        self._b_start.setEnabled(False)
        self._b_stop.setEnabled(True)
        self._col_client.tout_effacer()
        self._col_serveur.tout_effacer()
        self.signal_etat.emit('Initialisation...')
        threading.Thread(target=self._initialiser, daemon=True).start()

    def _arreter(self):
        self._arret.set()
        for s in (self._sock_client, self._sock_serveur):
            try:
                if s is not None:
                    s.close()
            except Exception:
                pass
        self._sock_client = None
        self._sock_serveur = None
        self._addr_client = None
        self._addr_serveur = None
        self._cle_aes = None
        self._cle_hmac = None
        self.signal_arrete.emit()

    def _initialiser(self):
        try:
            from applications.udp_chat import AES_KEY_SIZE, HMAC_KEY_SIZE
            self._cle_aes = os.urandom(AES_KEY_SIZE)
            self._cle_hmac = os.urandom(HMAC_KEY_SIZE)

            sock_s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock_s.bind(('127.0.0.1', 0))
            sock_s.settimeout(0.5)
            self._sock_serveur = sock_s
            self._addr_serveur = sock_s.getsockname()

            sock_c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock_c.bind(('127.0.0.1', 0))
            sock_c.settimeout(0.5)
            self._sock_client = sock_c
            self._addr_client = sock_c.getsockname()

            self.signal_journal.emit(
                f'Client {self._addr_client[1]} <-> Serveur {self._addr_serveur[1]}'
            )
            self.signal_journal.emit(f'Cle AES (hex)  : {self._cle_aes.hex()[:24]}...')
            self.signal_journal.emit(f'Cle HMAC (hex) : {self._cle_hmac.hex()[:24]}...')

            threading.Thread(target=self._lire, args=('client',), daemon=True).start()
            threading.Thread(target=self._lire, args=('serveur',), daemon=True).start()

            self._col_client.definir_meta(f'127.0.0.1:{self._addr_client[1]}')
            self._col_serveur.definir_meta(f'127.0.0.1:{self._addr_serveur[1]}')
            self.signal_etat.emit('Connecte (UDP)')
            self.signal_pret.emit()
        except Exception as e:
            self.signal_journal.emit(f'[init] {type(e).__name__}: {e}')
            self.signal_etat.emit('Erreur')
            self.signal_arrete.emit()

    def _lire(self, kind):
        from applications.udp_chat import dechiffrer_paquet
        sock = self._sock_client if kind == 'client' else self._sock_serveur
        while not self._arret.is_set() and sock is not None:
            try:
                data, _ = sock.recvfrom(65536)
            except socket.timeout:
                continue
            except (ConnectionError, OSError):
                return
            try:
                clair = dechiffrer_paquet(data, self._cle_aes, self._cle_hmac)
            except ValueError as e:
                self.signal_journal.emit(f'[{kind}] paquet rejete : {e}')
                continue
            texte = clair.decode('utf-8', errors='replace')
            if kind == 'client':
                self.signal_recu_client.emit(texte)
            else:
                self.signal_recu_serveur.emit(texte)

    def _envoyer_client(self):
        from applications.udp_chat import chiffrer_paquet
        if self._sock_client is None or self._addr_serveur is None:
            return
        texte = self._col_client.texte_input()
        if not texte:
            return
        try:
            paquet = chiffrer_paquet(
                texte.encode('utf-8'), self._cle_aes, self._cle_hmac
            )
            self._sock_client.sendto(paquet, self._addr_serveur)
            self._col_client.ajouter_bulle(texte, sortant=True)
            self._col_client.effacer_saisie()
        except Exception as e:
            self.signal_journal.emit(f'[client-send] {type(e).__name__}: {e}')

    def _envoyer_serveur(self):
        from applications.udp_chat import chiffrer_paquet
        if self._sock_serveur is None or self._addr_client is None:
            return
        texte = self._col_serveur.texte_input()
        if not texte:
            return
        try:
            paquet = chiffrer_paquet(
                texte.encode('utf-8'), self._cle_aes, self._cle_hmac
            )
            self._sock_serveur.sendto(paquet, self._addr_client)
            self._col_serveur.ajouter_bulle(texte, sortant=True)
            self._col_serveur.effacer_saisie()
        except Exception as e:
            self.signal_journal.emit(f'[serveur-send] {type(e).__name__}: {e}')

    # -- Reactions UI ------------------------------------------------------

    def _sur_pret(self):
        self._col_client.activer_saisie(True)
        self._col_serveur.activer_saisie(True)

    def _sur_arrete(self):
        self._col_client.activer_saisie(False)
        self._col_serveur.activer_saisie(False)
        self._b_start.setEnabled(True)
        self._b_stop.setEnabled(False)
        self._lbl_etat.setText('Inactif')
        self._col_client.definir_meta('')
        self._col_serveur.definir_meta('')

    def _sur_journal(self, msg):
        self._col_client.ajouter_systeme(msg)
        self._col_serveur.ajouter_systeme(msg)


def _mono(w):
    w.setFont(QFont('Menlo', 11))
    return w


class PanneauVote(QWidget):

    DESCRIPTION = (
        'Vote homomorphique ElGamal : chaque bulletin (0 ou 1) est chiffre '
        'individuellement. Les ciphertexts sont multiplies pour obtenir le '
        'chiffre du total. Seule l autorite (cle privee x) peut '
        'dechiffrer le total.'
    )

    def __init__(self):
        super().__init__()
        self._election = None
        self._chiffres = []
        self._votes_clair = []

        layout = QVBoxLayout(self)
        info = QLabel(self.DESCRIPTION)
        info.setProperty('role', 'subtitle')
        info.setWordWrap(True)
        layout.addWidget(info)

        form = QFormLayout()
        self._bits = QSpinBox()
        self._bits.setRange(64, 256)
        self._bits.setValue(96)
        form.addRow('Taille p (bits)', self._bits)
        layout.addLayout(form)

        boutons = QHBoxLayout()
        b_init = QPushButton('Initialiser l election')
        b_init.setProperty('primary', True)
        b_init.clicked.connect(self._init_election)
        boutons.addWidget(b_init)
        b_reset = QPushButton('Reinitialiser')
        b_reset.clicked.connect(self._reinitialiser)
        boutons.addWidget(b_reset)
        boutons.addStretch(1)
        layout.addLayout(boutons)

        self._statut = QLabel('Election non initialisee.')
        self._statut.setProperty('role', 'subtitle')
        layout.addWidget(self._statut)

        ligne = QHBoxLayout()
        ligne.addWidget(QLabel('Vote :'))
        self._vote = QComboBox()
        self._vote.addItems(['0 (NON)', '1 (OUI)'])
        ligne.addWidget(self._vote)
        b_voter = QPushButton('Ajouter')
        b_voter.clicked.connect(self._ajouter_vote)
        ligne.addWidget(b_voter)
        ligne.addStretch(1)
        layout.addLayout(ligne)

        self._sortie = _mono(QPlainTextEdit())
        self._sortie.setReadOnly(True)
        layout.addWidget(self._sortie, 1)

        b_compter = QPushButton('Compter')
        b_compter.setProperty('primary', True)
        b_compter.clicked.connect(self._depouiller)
        layout.addWidget(b_compter)

    # -- Election ----------------------------------------------------------

    def _init_election(self):
        try:
            from applications.voting import generer_election
            self._election = generer_election(self._bits.value())
            p, g, y, x = self._election
            self._chiffres = []
            self._votes_clair = []
            self._statut.setText(
                f'Election initialisee. p : {p.bit_length()} bits, g = {g}.'
            )
            self._sortie.clear()
            self._sortie.appendPlainText(f'p (hex)        : {hex(p)[:60]}...')
            self._sortie.appendPlainText(f'g              : {g}')
            self._sortie.appendPlainText(f'y publique     : {hex(y)[:60]}...')
            self._sortie.appendPlainText(f'x privee (hex) : {hex(x)[:60]}...')
            self._sortie.appendPlainText('')
        except Exception as e:
            self._sortie.appendPlainText(f'[ERREUR] {type(e).__name__}: {e}')

    def _reinitialiser(self):
        self._chiffres = []
        self._votes_clair = []
        self._sortie.appendPlainText('[Bulletins reinitialises]')

    def _ajouter_vote(self):
        if self._election is None:
            self._sortie.appendPlainText('[Election non initialisee]')
            return
        try:
            from applications.voting import chiffrer_vote
            p, g, y, _x = self._election
            v = 1 if self._vote.currentIndex() == 1 else 0
            c1, c2 = chiffrer_vote(p, g, y, v)
            self._chiffres.append((c1, c2))
            self._votes_clair.append(v)
            self._sortie.appendPlainText(
                f'Bulletin #{len(self._chiffres)} (vote={v}) -> '
                f'c1 {hex(c1)[:20]}... | c2 {hex(c2)[:20]}...'
            )
        except Exception as e:
            self._sortie.appendPlainText(f'[ERREUR] {type(e).__name__}: {e}')

    def _depouiller(self):
        if self._election is None or not self._chiffres:
            self._sortie.appendPlainText('[Aucun bulletin]')
            return
        try:
            from applications.voting import decompter
            p, g, _y, x = self._election
            total = decompter(
                p, g, x, self._chiffres, max_votants=len(self._chiffres)
            )
            self._sortie.appendPlainText('')
            self._sortie.appendPlainText(
                f'Total OUI : {total} / {len(self._chiffres)} bulletins'
            )
            self._sortie.appendPlainText(
                f'Match clair (verif) : {total == sum(self._votes_clair)}'
            )
        except Exception as e:
            self._sortie.appendPlainText(f'[ERREUR] {type(e).__name__}: {e}')
