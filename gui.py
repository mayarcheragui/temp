"""Desktop GUI for the cryptography demos (PySide6).

Two views per module:
- 'Scenario' tab : runs the module's hard-coded demo() and displays stdout.
- 'Tester avec mes valeurs' tab : interactive form (or custom widget for the
  application demos) that lets the user supply their own inputs.
"""
import importlib
import io
import sys
from contextlib import redirect_stdout

from PySide6.QtCore import QObject, QThread, Qt, Signal
from PySide6.QtGui import QAction, QFont
from PySide6.QtWidgets import QApplication, QComboBox, QFormLayout, QFrame
from PySide6.QtWidgets import QHBoxLayout, QLabel, QLineEdit, QMainWindow, QMenu
from PySide6.QtWidgets import QPlainTextEdit, QProgressBar, QPushButton, QSpinBox
from PySide6.QtWidgets import QStackedWidget, QStatusBar, QTabWidget
from PySide6.QtWidgets import QVBoxLayout, QWidget

from gui_specs import CHOIX, INT, MULTILIGNE, OCTETS_HEX, OCTETS_UTF8
from gui_specs import FORMULAIRES, TEXT, ChampFormulaire, DescriptionFormulaire
from gui_panels import PanneauChiffrementAsymetrique, PanneauChiffrementClassique, PanneauHMAC, PanneauHachage
from gui_panels import PanneauEchangeCles, PanneauSignature, PanneauChiffrementSymetrique
from gui_apps import PanneauChatBluetooth, PanneauChatTCP, PanneauChatUDP, PanneauVote
from main import MODULES, THEME_ORDER, THEMES

PANELS_PERSO = {
    # Applications
    'applications.tcp_secure': PanneauChatTCP,
    'applications.udp_chat': PanneauChatUDP,
    'applications.bluetooth_secure': PanneauChatBluetooth,
    'applications.voting': PanneauVote,
    # Classical
    'classical.caesar': lambda: PanneauChiffrementClassique('Caesar'),
    'classical.vigenere': lambda: PanneauChiffrementClassique('Vigenere'),
    'classical.otp': lambda: PanneauChiffrementClassique('OTP'),
    'classical.hill': lambda: PanneauChiffrementClassique('Hill'),
    # Symmetric
    'symmetric.stream.rc4': lambda: PanneauChiffrementSymetrique('RC4'),
    'symmetric.block.des': lambda: PanneauChiffrementSymetrique('DES'),
    'symmetric.block.aes': lambda: PanneauChiffrementSymetrique('AES'),
    # Asymmetric
    'asymmetric.rsa': lambda: PanneauChiffrementAsymetrique('RSA'),
    'asymmetric.elgamal': lambda: PanneauChiffrementAsymetrique('ElGamal'),
    'asymmetric.diffie_hellman': lambda: PanneauEchangeCles('DH'),
    'asymmetric.ecc': lambda: PanneauEchangeCles('ECDH'),
    # Hashing
    'hashing.md5': lambda: PanneauHachage('MD5'),
    'hashing.sha256': lambda: PanneauHachage('SHA-256'),
    'hashing.sha512': lambda: PanneauHachage('SHA-512'),
    'hashing.hmac': lambda: PanneauHMAC(),
    # Signatures
    'signatures.rsa_signature': lambda: PanneauSignature('RSA-PSS'),
    'signatures.elgamal_sig': lambda: PanneauSignature('ElGamal'),
    'signatures.dsa_ecdsa': lambda: PanneauSignature('ECDSA-P256'),
}


FEUILLE_STYLE = '''
* {
    font-family: "Segoe UI", "Inter", sans-serif;
    font-size: 13px;
}

QMainWindow, QWidget {
    color: #4a1d3a;
    background-color: #fdf2f8;
}

QTabWidget::pane {
    border: none;
}

QTabBar::tab {
    color: #831843;
    padding: 12px 24px;
    margin-right: 6px;
    font-weight: 600;
    border-radius: 10px;
    background: #fce7f3;
}

QTabBar::tab:hover {
    background: #fbcfe8;
}

QTabBar::tab:selected {
    color: white;
    font-weight: bold;
    background: #d47ba0;
}

QLineEdit,
QPlainTextEdit,
QSpinBox,
QComboBox {
    color: #4a1d3a;
    border: 1px solid #f9a8d4;
    padding: 10px;
    border-radius: 10px;
    background-color: #ffffff;
}

QLineEdit:focus,
QPlainTextEdit:focus,
QSpinBox:focus,
QComboBox:focus {
    border: 2px solid #e8a0bf;
}

QPushButton {
    color: white;
    border: none;
    font-weight: bold;
    padding: 10px 18px;
    border-radius: 10px;
    background-color: #d47ba0;
}

QPushButton:hover {
    background-color: #c06088;
}

QPushButton:pressed {
    background-color: #a84a72;
}

QLabel {
    color: #4a1d3a;
}

QLabel[role="title"] {
    font-size: 24px;
    font-weight: bold;
    color: #4a1d3a;
}

QLabel[role="subtitle"] {
    color: #831843;
}

QPlainTextEdit {
    border: 1px solid #f9a8d4;
    padding: 14px;
    border-radius: 10px;
    background-color: #ffffff;
}

QStatusBar {
    color: #831843;
    border-top: 1px solid #f9a8d4;
    background-color: #fce7f3;
}

QScrollBar:vertical {
    width: 8px;
    background: transparent;
}

QScrollBar::handle:vertical {
    background: #f9a8d4;
    border-radius: 4px;
}

QScrollBar::handle:vertical:hover {
    background: #e8a0bf;
}
'''


class ExecuteurScenario(QObject):
    sortie = Signal(str)
    erreur = Signal(str)
    fini = Signal()

    def __init__(self, chemin: str) -> None:
        super().__init__()
        self.chemin = chemin

    def demarrer(self) -> None:
        try:
            module = importlib.import_module(self.chemin)
            if not hasattr(module, 'demo'):
                self.sortie.emit(f'{self.chemin} : pas de fonction demo()')
                return
            buf = io.StringIO()
            with redirect_stdout(buf):
                module.demo()
            self.sortie.emit(buf.getvalue())
        except Exception as e:
            self.erreur.emit(f'{type(e).__name__}: {e}')
        finally:
            self.fini.emit()


class PanneauFormulaire(QWidget):
    def __init__(self, spec: DescriptionFormulaire, etiquette: str):
        super().__init__()
        self._specification = spec
        self._champs: dict = {}

        conteneur = QVBoxLayout(self)
        conteneur.setContentsMargins(28, 24, 28, 24)
        conteneur.setSpacing(12)

        titre_panneau = QLabel(etiquette)
        _definir_role(titre_panneau, 'title')
        conteneur.addWidget(titre_panneau)

        sous_titre = QLabel(
            'Configurez les parametres ci-dessous et executez l\'algorithme.'
        )
        _definir_role(sous_titre, 'subtitle')
        conteneur.addWidget(sous_titre)

        conteneur.addWidget(_fabriquer_separateur())

        section_parametres = QLabel('Parametres')
        _definir_role(section_parametres, 'card-label')
        conteneur.addWidget(section_parametres)

        formulaire = QFormLayout()
        formulaire.setLabelAlignment(Qt.AlignmentFlag.AlignLeft)
        formulaire.setSpacing(10)
        formulaire.setContentsMargins(0, 4, 0, 4)
        for champ in spec.champs:
            widget = self._fabriquer_champ(champ)
            self._champs[champ.id_champ] = widget
            etiquette_champ = QLabel(champ.label)
            if champ.aide:
                etiquette_champ.setText(f'{champ.label}\n{champ.aide}')
            formulaire.addRow(etiquette_champ, widget)
        conteneur.addLayout(formulaire)

        rangee_boutons = QHBoxLayout()
        rangee_boutons.setSpacing(8)
        bouton_executer = QPushButton('Executer le test')
        bouton_executer.setProperty('primary', True)
        bouton_executer.clicked.connect(self._executer)
        rangee_boutons.addWidget(bouton_executer)
        rangee_boutons.addStretch(1)
        conteneur.addLayout(rangee_boutons)

        conteneur.addSpacing(4)
        section_resultat = QLabel('Resultat')
        _definir_role(section_resultat, 'card-label')
        conteneur.addWidget(section_resultat)

        self._affichage = QPlainTextEdit()
        self._affichage.setReadOnly(True)
        self._affichage.setFont(QFont('Menlo', 12))
        self._affichage.setPlaceholderText(
            'Les resultats d\'execution apparaitront ici.'
        )
        conteneur.addWidget(self._affichage, 1)

    def _fabriquer_champ(self, champ: ChampFormulaire) -> QWidget:
        type_champ = champ.type_donnees
        if type_champ == TEXT:
            widget = QLineEdit()
            widget.setText(str(champ.valeur_defaut))
            return widget
        if type_champ in (MULTILIGNE, OCTETS_UTF8):
            widget = QPlainTextEdit()
            widget.setPlainText(str(champ.valeur_defaut))
            widget.setMaximumHeight(110)
            return widget
        if type_champ == INT:
            widget = QSpinBox()
            widget.setRange(int(champ.minimum), int(champ.maximum))
            widget.setValue(int(champ.valeur_defaut) if champ.valeur_defaut != '' else 0)
            return widget
        if type_champ == OCTETS_HEX:
            widget = QLineEdit()
            widget.setText(str(champ.valeur_defaut))
            widget.setFont(QFont('Menlo', 12))
            return widget
        if type_champ == CHOIX:
            widget = QComboBox()
            widget.addItems(list(champ.options))
            if champ.valeur_defaut in champ.options:
                widget.setCurrentText(str(champ.valeur_defaut))
            return widget
        raise ValueError(f'Type de champ inconnu : {type_champ}')

    def _lire_entree(self, champ: ChampFormulaire):
        widget = self._champs[champ.id_champ]
        type_champ = champ.type_donnees
        if type_champ == TEXT:
            return widget.text()
        if type_champ == MULTILIGNE:
            return widget.toPlainText()
        if type_champ == OCTETS_UTF8:
            return widget.toPlainText().encode('utf-8')
        if type_champ == INT:
            return widget.value()
        if type_champ == OCTETS_HEX:
            texte = widget.text().strip().replace(' ', '')
            if not texte:
                return b''
            return bytes.fromhex(texte)
        if type_champ == CHOIX:
            return widget.currentText()
        raise ValueError(f'Type de champ inconnu : {type_champ}')

    def _executer(self):
        try:
            valeurs = {c.id_champ: self._lire_entree(c) for c in self._specification.champs}
        except ValueError as e:
            self._affichage.setPlainText(f'[ERREUR ENTREE] {e}')
            return
        try:
            res = self._specification.runner(valeurs)
        except Exception as e:
            res = f'[ERREUR EXECUTION] {type(e).__name__}: {e}'
        self._affichage.setPlainText(res)


class FenetreCryptographie(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle('Crypto - Laboratoire de cryptographie')
        self.resize(1280, 820)

        widget_central = QWidget()
        disposition_centrale = QVBoxLayout(widget_central)
        disposition_centrale.setContentsMargins(0, 0, 0, 0)
        disposition_centrale.setSpacing(0)

        # --- Header ---
        entete = QWidget()
        entete.setObjectName('entete')
        entete.setStyleSheet(
            '#entete { background-color: #e8a0bf; padding: 0px; }'
        )
        disposition_entete = QHBoxLayout(entete)
        disposition_entete.setContentsMargins(20, 8, 20, 8)
        titre_marque = QLabel('🔐  Cryptographie')
        titre_marque.setStyleSheet(
            'QLabel { color: #4a1d3a; font-size: 20px; font-weight: 700;'
            ' background: transparent; border: none; }'
        )
        disposition_entete.addWidget(titre_marque)
        disposition_entete.addStretch(1)

        btn_exec = QPushButton('▶  Lancer')
        btn_exec.setShortcut('Ctrl+R')
        btn_exec.setStyleSheet(
            'QPushButton { background: rgba(255,255,255,0.3); color: #4a1d3a;'
            ' border: 1px solid rgba(74,29,58,0.2); border-radius: 8px;'
            ' padding: 6px 16px; font-weight: 600; }'
            'QPushButton:hover { background: rgba(255,255,255,0.5); }'
        )
        btn_exec.clicked.connect(self._executer_sel)
        disposition_entete.addWidget(btn_exec)

        btn_eff = QPushButton('✕  Effacer')
        btn_eff.setShortcut('Ctrl+L')
        btn_eff.setStyleSheet(
            'QPushButton { background: rgba(255,255,255,0.3); color: #4a1d3a;'
            ' border: 1px solid rgba(74,29,58,0.2); border-radius: 8px;'
            ' padding: 6px 16px; font-weight: 600; }'
            'QPushButton:hover { background: rgba(255,255,255,0.5); }'
        )
        btn_eff.clicked.connect(self._vider_sortie)
        disposition_entete.addWidget(btn_eff)

        self._action_executer = QAction('Lancer scenario', self)
        self._action_executer.setShortcut('Ctrl+R')
        self._action_executer.triggered.connect(self._executer_sel)
        self._action_effacer = QAction('Effacer la sortie', self)
        self._action_effacer.setShortcut('Ctrl+L')
        self._action_effacer.triggered.connect(self._vider_sortie)
        self.addAction(self._action_executer)
        self.addAction(self._action_effacer)

        disposition_centrale.addWidget(entete)

        # --- Theme buttons ---
        zone_themes = QWidget()
        zone_themes.setStyleSheet('background: #fdf2f8;')
        disposition_themes = QHBoxLayout(zone_themes)
        disposition_themes.setContentsMargins(16, 10, 16, 6)
        disposition_themes.setSpacing(8)
        self._boutons_themes: dict[str, QPushButton] = {}
        self._theme_courant = THEME_ORDER[0]
        self._modules_par_theme: dict[str, list[tuple[str, str, str]]] = {}
        for (t, _slug), (chemin, label) in MODULES.items():
            self._modules_par_theme.setdefault(t, []).append((chemin, label, _slug))

        style_theme = (
            'QPushButton { background: #fce7f3; color: #831843;'
            ' border: 1px solid #f9a8d4; border-radius: 20px;'
            ' padding: 8px 20px; font-weight: 600; font-size: 12px; }'
            'QPushButton:hover { background: #fbcfe8; }'
        )
        style_theme_actif = (
            'QPushButton { background: #d47ba0; color: white;'
            ' border-color: #d47ba0; }'
        )
        style_menu = (
            'QMenu { background: #ffffff; border: 1px solid #f9a8d4;'
            ' border-radius: 10px; padding: 6px; }'
            'QMenu::item { padding: 8px 24px; border-radius: 8px;'
            ' color: #4a1d3a; }'
            'QMenu::item:selected { background: #fce7f3; }'
        )

        for theme in THEME_ORDER:
            btn = QPushButton(THEMES[theme])
            btn.setStyleSheet(style_theme)
            menu = QMenu(btn)
            menu.setStyleSheet(style_menu)
            for chemin, label, _slug in self._modules_par_theme.get(theme, []):
                action = QAction(label, menu)
                action.setData(chemin)
                action.triggered.connect(
                    lambda checked, c=chemin, l=label: self._activer_module(c, l)
                )
                menu.addAction(action)
            btn.setMenu(menu)
            disposition_themes.addWidget(btn)
            self._boutons_themes[theme] = btn

        self._boutons_themes[self._theme_courant].setStyleSheet(style_theme + style_theme_actif)

        disposition_themes.addStretch(1)
        disposition_centrale.addWidget(zone_themes)

        # --- Content area: tabs ---
        self.onglets = QTabWidget()
        self.onglets.setDocumentMode(True)
        self.onglets.setTabPosition(QTabWidget.TabPosition.North)

        widget_scenario = QWidget()
        disposition_scenario = QVBoxLayout(widget_scenario)
        disposition_scenario.setContentsMargins(24, 20, 24, 20)
        disposition_scenario.setSpacing(10)

        titre_scenario = QLabel('Sortie du scenario')
        _definir_role(titre_scenario, 'title')
        disposition_scenario.addWidget(titre_scenario)

        sous_titre_scenario = QLabel(
            'Lancez le scenario pre-defini d\'un module en cliquant sur'
            ' "Lancer" ou en choisissant un module dans les menus des themes.'
        )
        _definir_role(sous_titre_scenario, 'subtitle')
        sous_titre_scenario.setWordWrap(True)
        disposition_scenario.addWidget(sous_titre_scenario)

        disposition_scenario.addWidget(_fabriquer_separateur())

        self.affichage = QPlainTextEdit()
        self.affichage.setReadOnly(True)
        self.affichage.setFont(QFont('Menlo', 12))
        self.affichage.setPlaceholderText(
            'Selectionnez un module puis cliquez sur Lancer.'
        )
        disposition_scenario.addWidget(self.affichage, 1)

        self.pile_perso = QStackedWidget()
        self._indice_par_chemin: dict = {}
        widget_defaut = QWidget()
        disposition_defaut = QVBoxLayout(widget_defaut)
        disposition_defaut.setContentsMargins(24, 40, 24, 24)
        disposition_defaut.setSpacing(8)
        titre_defaut = QLabel('Selectionnez un module')
        _definir_role(titre_defaut, 'title')
        titre_defaut.setAlignment(Qt.AlignmentFlag.AlignCenter)
        disposition_defaut.addWidget(titre_defaut)
        sous_titre_defaut = QLabel(
            'Choisissez un algorithme dans le menu des themes ci-dessus.'
        )
        _definir_role(sous_titre_defaut, 'subtitle')
        sous_titre_defaut.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sous_titre_defaut.setWordWrap(True)
        disposition_defaut.addWidget(sous_titre_defaut)
        disposition_defaut.addStretch(1)
        self.pile_perso.addWidget(widget_defaut)
        for _cle, (chemin, label) in MODULES.items():
            panel = self._construire_panel_perso(chemin, label)
            idx = self.pile_perso.addWidget(panel)
            self._indice_par_chemin[chemin] = idx
        self.onglets.addTab(self.pile_perso, 'Tester avec mes valeurs')
        self.onglets.addTab(widget_scenario, 'Scenario')

        disposition_centrale.addWidget(self.onglets, 1)

        self.setCentralWidget(widget_central)

        self.setStatusBar(QStatusBar())
        self._indicateur_statut = QLabel('  Prêt')
        _definir_role(self._indicateur_statut, 'status-idle')
        self.statusBar().addWidget(self._indicateur_statut)

        self._barre_progression = QProgressBar()
        self._barre_progression.setRange(0, 0)
        self._barre_progression.setMaximumWidth(160)
        self._barre_progression.hide()
        self.statusBar().addPermanentWidget(self._barre_progression)

        self._statut_module = QLabel('')
        _definir_role(self._statut_module, 'subtitle')
        self.statusBar().addPermanentWidget(self._statut_module)

        self._fil: QThread | None = None
        self._executeur: ExecuteurScenario | None = None
        self._chemin_courant: str | None = None

    def _construire_panel_perso(self, chemin: str, label: str) -> QWidget:
        if chemin in PANELS_PERSO:
            return self._encapsuler_panel(PANELS_PERSO[chemin](), label)
        if chemin in FORMULAIRES:
            return PanneauFormulaire(FORMULAIRES[chemin], label)
        return self._panneau_indisponible(label)

    def _encapsuler_panel(self, panel: QWidget, label: str) -> QWidget:
        from PySide6.QtWidgets import QScrollArea
        contenant = QWidget()
        disposition = QVBoxLayout(contenant)
        disposition.setContentsMargins(28, 24, 28, 24)
        disposition.setSpacing(12)
        titre = QLabel(label)
        _definir_role(titre, 'title')
        disposition.addWidget(titre)
        sous = QLabel(
            'Mode interactif. Demarrez le serveur, puis envoyez des messages.'
        )
        _definir_role(sous, 'subtitle')
        disposition.addWidget(sous)
        disposition.addWidget(_fabriquer_separateur())

        defilement = QScrollArea()
        defilement.setWidgetResizable(True)
        defilement.setWidget(panel)
        defilement.setStyleSheet(
            'QScrollArea { background: transparent; border: none; }'
        )
        disposition.addWidget(defilement, 1)
        return contenant

    def _panneau_indisponible(self, label: str) -> QWidget:
        widget = QWidget()
        disposition = QVBoxLayout(widget)
        disposition.setContentsMargins(28, 60, 28, 28)
        disposition.setSpacing(8)
        titre = QLabel(label)
        _definir_role(titre, 'title')
        titre.setAlignment(Qt.AlignmentFlag.AlignCenter)
        disposition.addWidget(titre)
        message = QLabel(
            'Pas de saisie personnalisee pour ce module.\n'
            'Lancez le scenario pre-defini via la barre d\'outils (Ctrl+R).'
        )
        _definir_role(message, 'subtitle')
        message.setAlignment(Qt.AlignmentFlag.AlignCenter)
        message.setWordWrap(True)
        disposition.addWidget(message)
        disposition.addStretch(1)
        return widget

    def _vider_sortie(self):
        self.affichage.clear()
        self._indicateur_statut.setText('  Prêt')

    def _activer_module(self, chemin: str, label: str):
        self._module_courant = chemin
        for theme, modules in self._modules_par_theme.items():
            for c, _l, _s in modules:
                if c == chemin:
                    self._theme_courant = theme
                    break

        style_base = (
            'QPushButton { background: #fce7f3; color: #831843;'
            ' border: 1px solid #f9a8d4; border-radius: 20px;'
            ' padding: 8px 20px; font-weight: 600; font-size: 12px; }'
            'QPushButton:hover { background: #fbcfe8; }'
        )
        style_actif = (
            'QPushButton { background: #d47ba0; color: white;'
            ' border-color: #d47ba0; }'
        )
        for t, btn in self._boutons_themes.items():
            btn.setStyleSheet(style_base + (style_actif if t == self._theme_courant else ''))

        if chemin in self._indice_par_chemin:
            self.pile_perso.setCurrentIndex(self._indice_par_chemin[chemin])
        self._statut_module.setText(f'  {label}')

    def _executer_sel(self) -> None:
        if self._module_courant:
            self._executer(self._module_courant)
        elif self._modules_par_theme.get(self._theme_courant):
            chemin = self._modules_par_theme[self._theme_courant][0][0]
            self._executer(chemin)

    def _est_actif(self) -> bool:
        if self._fil is None:
            return False
        try:
            return self._fil.isRunning()
        except RuntimeError:
            self._fil = None
            self._executeur = None
            return False

    def _actualiser_statut(self, en_cours: bool, chemin: str = '') -> None:
        self._action_executer.setEnabled(not en_cours)
        if en_cours:
            self._indicateur_statut.setText('  En cours')
            _definir_role(self._indicateur_statut, 'status-active')
            self._indicateur_statut.style().polish(self._indicateur_statut)
            self._statut_module.setText(f'  {chemin}')
            self._barre_progression.show()
        else:
            self._indicateur_statut.setText('  Prêt')
            _definir_role(self._indicateur_statut, 'status-idle')
            self._indicateur_statut.style().polish(self._indicateur_statut)
            self._statut_module.setText('')
            self._barre_progression.hide()

    def _executer(self, chemin: str) -> None:
        if self._est_actif():
            self.statusBar().showMessage(
                'Occupe : veuillez attendre la fin de l\'execution.', 2500
            )
            return
        self.onglets.setCurrentIndex(1)
        self.affichage.appendPlainText(f'\n=== {chemin} ===')
        self._chemin_courant = chemin
        self._actualiser_statut(True, chemin)

        self._executeur = ExecuteurScenario(chemin)
        self._fil = QThread()
        worker = self._executeur
        fil = self._fil
        worker.moveToThread(fil)
        fil.started.connect(worker.demarrer)
        worker.sortie.connect(self.affichage.appendPlainText)
        worker.erreur.connect(
            lambda msg: self.affichage.appendPlainText(f'\n[ERREUR] {msg}')
        )
        worker.fini.connect(fil.quit)
        fil.finished.connect(lambda: self._quand_thread_fini(fil, worker))
        fil.finished.connect(worker.deleteLater)
        fil.finished.connect(fil.deleteLater)
        fil.start()

    def _quand_thread_fini(self, fil, worker) -> None:
        if self._fil is fil:
            self._fil = None
        if self._executeur is worker:
            self._executeur = None
        self._chemin_courant = None
        self._actualiser_statut(False)


def _fabriquer_separateur() -> QFrame:
    cadre = QFrame()
    cadre.setProperty('role', 'divider')
    cadre.setFrameShape(QFrame.Shape.HLine)
    return cadre


def _definir_role(widget, role):
    widget.setProperty('role', role)
    return widget


def main() -> None:
    app = QApplication(sys.argv)
    app.setStyle('Fusion')
    app.setStyleSheet(FEUILLE_STYLE)
    fenetre = FenetreCryptographie()
    fenetre.show()
    sys.exit(app.exec())


if __name__ == '__main__':
    main()
