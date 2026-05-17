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
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QStatusBar,
    QTabWidget,
    QToolBar,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from gui_apps import BluetoothChatPanel, TcpChatPanel, UdpChatPanel, VotingPanel
from gui_panels import (
    AsymmetricEncryptPanel,
    ClassicalPanel,
    HMACPanel,
    HashPanel,
    KeyExchangePanel,
    SignaturePanel,
    SymmetricCipherPanel,
)
from gui_specs import (
    BYTES_HEX,
    BYTES_UTF8,
    CHOICE,
    INT,
    MULTILINE,
    SPECS,
    TEXT,
    Champ,
    Spec,
)
from main import MODULES, THEME_ORDER, THEMES

PANELS_PERSO = {
    # Applications
    "applications.tcp_secure": TcpChatPanel,
    "applications.udp_chat": UdpChatPanel,
    "applications.bluetooth_secure": BluetoothChatPanel,
    "applications.voting": VotingPanel,
    # Classical
    "classical.caesar": lambda: ClassicalPanel("Caesar"),
    "classical.vigenere": lambda: ClassicalPanel("Vigenere"),
    "classical.otp": lambda: ClassicalPanel("OTP"),
    "classical.hill": lambda: ClassicalPanel("Hill"),
    # Symmetric
    "symmetric.stream.rc4": lambda: SymmetricCipherPanel("RC4"),
    "symmetric.block.des": lambda: SymmetricCipherPanel("DES"),
    "symmetric.block.aes": lambda: SymmetricCipherPanel("AES"),
    # Asymmetric
    "asymmetric.rsa": lambda: AsymmetricEncryptPanel("RSA"),
    "asymmetric.elgamal": lambda: AsymmetricEncryptPanel("ElGamal"),
    "asymmetric.diffie_hellman": lambda: KeyExchangePanel("DH"),
    "asymmetric.ecc": lambda: KeyExchangePanel("ECDH"),
    # Hashing
    "hashing.md5": lambda: HashPanel("MD5"),
    "hashing.sha256": lambda: HashPanel("SHA-256"),
    "hashing.sha512": lambda: HashPanel("SHA-512"),
    "hashing.hmac": lambda: HMACPanel(),
    # Signatures
    "signatures.rsa_signature": lambda: SignaturePanel("RSA-PSS"),
    "signatures.elgamal_sig": lambda: SignaturePanel("ElGamal"),
    "signatures.dsa_ecdsa": lambda: SignaturePanel("ECDSA-P256"),
}


STYLESHEET = """

* {
    font-family: "Segoe UI", "Inter", sans-serif;
    font-size: 13px;
}

QMainWindow, QWidget {
    background-color: #0b1020;
    color: #e2e8f0;
}

QTreeWidget {
    background-color: #121a2b;
    border: none;
    border-right: 1px solid #1f2937;
    padding: 10px;
    color: white;
}

QTreeWidget::item {
    padding: 8px;
    border-radius: 10px;
    margin: 3px;
}

QTreeWidget::item:hover {
    background-color: #1e293b;
}

QTreeWidget::item:selected {
    background-color: #00c2ff;
    color: black;
    font-weight: bold;
}

QToolBar {
    background-color: #0f172a;
    border: none;
    padding: 10px;
}

QToolBar QPushButton {
    background-color: #00c2ff;
    color: black;
    border: none;
    border-radius: 12px;
    padding: 10px 20px;
    font-weight: bold;
}

QToolBar QPushButton:hover {
    background-color: #38dfff;
}

QTabWidget::pane {
    border: none;
}

QTabBar::tab {
    background: #121a2b;
    color: #94a3b8;
    padding: 12px 24px;
    border-radius: 10px;
    margin-right: 6px;
}

QTabBar::tab:selected {
    background: #00c2ff;
    color: black;
    font-weight: bold;
}

QLineEdit,
QPlainTextEdit,
QSpinBox,
QComboBox {
    background-color: #111827;
    border: 1px solid #334155;
    border-radius: 12px;
    padding: 10px;
    color: white;
}

QLineEdit:focus,
QPlainTextEdit:focus,
QSpinBox:focus,
QComboBox:focus {
    border: 1px solid #00c2ff;
}

QPushButton {
    background-color: #00c2ff;
    color: black;
    border: none;
    border-radius: 12px;
    padding: 10px 18px;
    font-weight: bold;
}

QPushButton:hover {
    background-color: #38dfff;
}

QPushButton:pressed {
    background-color: #0891b2;
}

QLabel {
    color: #f8fafc;
}

QLabel[role="title"] {
    font-size: 24px;
    font-weight: bold;
    color: white;
}

QLabel[role="subtitle"] {
    color: #94a3b8;
}

QPlainTextEdit {
    background-color: #0f172a;
    border-radius: 14px;
    padding: 14px;
}

QStatusBar {
    background-color: #0f172a;
    color: #94a3b8;
    border-top: 1px solid #1f2937;
}

QScrollBar:vertical {
    background: transparent;
    width: 10px;
}

QScrollBar::handle:vertical {
    background: #334155;
    border-radius: 5px;
}

QScrollBar::handle:vertical:hover {
    background: #00c2ff;
}

"""


def _divider() -> QFrame:
    f = QFrame()
    f.setProperty("role", "divider")
    f.setFrameShape(QFrame.Shape.HLine)
    return f


def _set_role(widget, role):
    widget.setProperty("role", role)
    return widget


class DemoWorker(QObject):
    sortie = Signal(str)
    erreur = Signal(str)
    fini = Signal()

    def __init__(self, chemin: str) -> None:
        super().__init__()
        self.chemin = chemin

    def run(self) -> None:
        try:
            module = importlib.import_module(self.chemin)
            if not hasattr(module, "demo"):
                self.sortie.emit(f"{self.chemin} : pas de fonction demo()")
                return
            buf = io.StringIO()
            with redirect_stdout(buf):
                module.demo()
            self.sortie.emit(buf.getvalue())
        except Exception as e:
            self.erreur.emit(f"{type(e).__name__}: {e}")
        finally:
            self.fini.emit()


class FormPanel(QWidget):
    """Generic input form built from a Spec: title, fields, primary Run, output."""

    def __init__(self, spec: Spec, label: str):
        super().__init__()
        self._spec = spec
        self._widgets: dict = {}

        outer = QVBoxLayout(self)
        outer.setContentsMargins(28, 24, 28, 24)
        outer.setSpacing(12)

        titre = QLabel(label)
        _set_role(titre, "title")
        outer.addWidget(titre)

        sous = QLabel("Configure the parameters below and execute the algorithm.")
        _set_role(sous, "subtitle")
        outer.addWidget(sous)

        outer.addWidget(_divider())

        section = QLabel("Parametres")
        _set_role(section, "card-label")
        outer.addWidget(section)

        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft)
        form.setSpacing(10)
        form.setContentsMargins(0, 4, 0, 4)
        for champ in spec.champs:
            w = self._creer_widget(champ)
            self._widgets[champ.cle] = w
            label_w = QLabel(champ.label)
            if champ.note:
                label_w.setText(f"{champ.label}\n{champ.note}")
            form.addRow(label_w, w)
        outer.addLayout(form)

        ligne = QHBoxLayout()
        ligne.setSpacing(8)
        bouton = QPushButton("Run Custom Test")
        bouton.setProperty("primary", True)
        bouton.clicked.connect(self._lancer)
        ligne.addWidget(bouton)
        ligne.addStretch(1)
        outer.addLayout(ligne)

        outer.addSpacing(4)
        section_out = QLabel("Resultat")
        _set_role(section_out, "card-label")
        outer.addWidget(section_out)

        self._sortie = QPlainTextEdit()
        self._sortie.setReadOnly(True)
        self._sortie.setFont(QFont("Menlo", 12))
        self._sortie.setPlaceholderText("Execution results will appear here.")
        outer.addWidget(self._sortie, 1)

    def _creer_widget(self, champ: Champ) -> QWidget:
        t = champ.type
        if t == TEXT:
            w = QLineEdit()
            w.setText(str(champ.defaut))
            return w
        if t in (MULTILINE, BYTES_UTF8):
            w = QPlainTextEdit()
            w.setPlainText(str(champ.defaut))
            w.setMaximumHeight(110)
            return w
        if t == INT:
            w = QSpinBox()
            w.setRange(int(champ.minimum), int(champ.maximum))
            w.setValue(int(champ.defaut) if champ.defaut != "" else 0)
            return w
        if t == BYTES_HEX:
            w = QLineEdit()
            w.setText(str(champ.defaut))
            w.setFont(QFont("Menlo", 12))
            return w
        if t == CHOICE:
            w = QComboBox()
            w.addItems(list(champ.options))
            if champ.defaut in champ.options:
                w.setCurrentText(str(champ.defaut))
            return w
        raise ValueError(f"Type de champ inconnu : {t}")

    def _lire_valeur(self, champ: Champ):
        w = self._widgets[champ.cle]
        t = champ.type
        if t == TEXT:
            return w.text()
        if t == MULTILINE:
            return w.toPlainText()
        if t == BYTES_UTF8:
            return w.toPlainText().encode("utf-8")
        if t == INT:
            return w.value()
        if t == BYTES_HEX:
            txt = w.text().strip().replace(" ", "")
            if not txt:
                return b""
            return bytes.fromhex(txt)
        if t == CHOICE:
            return w.currentText()
        raise ValueError(f"Type de champ inconnu : {t}")

    def _lancer(self):
        try:
            valeurs = {c.cle: self._lire_valeur(c) for c in self._spec.champs}
        except ValueError as e:
            self._sortie.setPlainText(f"[ERREUR ENTREE] {e}")
            return
        try:
            res = self._spec.runner(valeurs)
        except Exception as e:
            res = f"[ERREUR EXECUTION] {type(e).__name__}: {e}"
        self._sortie.setPlainText(res)


class CryptoFenetre(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("secureCrypt Suite")
        self.resize(1320, 840)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setHandleWidth(1)

        # ----- Left sidebar -----
        sidebar = QWidget()
        sidebar.setMinimumWidth(280)
        sidebar.setMaximumWidth(380)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(0, 0, 0, 0)
        sidebar_layout.setSpacing(0)

        self.arbre = QTreeWidget()
        self.arbre.setHeaderHidden(True)
        self.arbre.setIndentation(14)
        for theme in THEME_ORDER:
            theme_item = QTreeWidgetItem([THEMES[theme]])
            f = theme_item.font(0)
            f.setBold(True)
            f.setPointSize(11)
            theme_item.setFont(0, f)
            theme_item.setFlags(theme_item.flags() & ~Qt.ItemFlag.ItemIsSelectable)
            for (t, _slug), (chemin, label) in MODULES.items():
                if t == theme:
                    feuille = QTreeWidgetItem([label])
                    feuille.setData(0, Qt.ItemDataRole.UserRole, chemin)
                    theme_item.addChild(feuille)
            self.arbre.addTopLevelItem(theme_item)
            theme_item.setExpanded(True)
        self.arbre.itemDoubleClicked.connect(self._sur_double_clic)
        self.arbre.currentItemChanged.connect(self._sur_changement_selection)
        sidebar_layout.addWidget(self.arbre, 1)
        splitter.addWidget(sidebar)

        # ----- Right side: tabs -----
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.setTabPosition(QTabWidget.TabPosition.North)

        # Scenario tab
        scenar_widget = QWidget()
        scenar_layout = QVBoxLayout(scenar_widget)
        scenar_layout.setContentsMargins(28, 24, 28, 24)
        scenar_layout.setSpacing(12)

        titre_sc = QLabel("Sortie du scenario")
        _set_role(titre_sc, "title")
        scenar_layout.addWidget(titre_sc)

        sous_sc = QLabel(
            "Lancez le scenario pre-defini d'un module pour voir la sortie complete "
            "(Ctrl+R ou double-clic dans la barre laterale)."
        )
        _set_role(sous_sc, "subtitle")
        sous_sc.setWordWrap(True)
        scenar_layout.addWidget(sous_sc)

        scenar_layout.addWidget(_divider())

        self.sortie = QPlainTextEdit()
        self.sortie.setReadOnly(True)
        self.sortie.setFont(QFont("Menlo", 12))
        self.sortie.setPlaceholderText("Selectionnez un module et lancez le scenario.")
        scenar_layout.addWidget(self.sortie, 1)

        # Custom-values tab : QStackedWidget (now FIRST tab, default view)
        self.custom_stack = QStackedWidget()
        self._index_par_chemin: dict = {}
        defaut_widget = QWidget()
        dl = QVBoxLayout(defaut_widget)
        dl.setContentsMargins(28, 60, 28, 28)
        dl.setSpacing(8)
        dl_titre = QLabel("Selectionnez un module")
        _set_role(dl_titre, "title")
        dl_titre.setAlignment(Qt.AlignmentFlag.AlignCenter)
        dl.addWidget(dl_titre)
        dl_sous = QLabel(
            "Choisissez un algorithme dans la barre laterale pour le tester avec "
            "vos propres valeurs."
        )
        _set_role(dl_sous, "subtitle")
        dl_sous.setAlignment(Qt.AlignmentFlag.AlignCenter)
        dl_sous.setWordWrap(True)
        dl.addWidget(dl_sous)
        dl.addStretch(1)
        self.custom_stack.addWidget(defaut_widget)
        for _cle, (chemin, label) in MODULES.items():
            panel = self._creer_panel_perso(chemin, label)
            idx = self.custom_stack.addWidget(panel)
            self._index_par_chemin[chemin] = idx
        self.tabs.addTab(self.custom_stack, "Tester avec mes valeurs")

        # Scenario tab (second now)
        self.tabs.addTab(scenar_widget, "Scenario")

        splitter.addWidget(self.tabs)
        splitter.setSizes([300, 1020])
        splitter.setCollapsible(0, False)
        splitter.setCollapsible(1, False)
        self.setCentralWidget(splitter)

        # ----- Toolbar (with brand on the left) -----
        toolbar = QToolBar("Actions")
        toolbar.setMovable(False)
        toolbar.setIconSize(toolbar.iconSize())

        # Brand block on the LEFT of the toolbar (fixed width = sidebar width)
        brand_widget = QWidget()
        brand_widget.setObjectName("brand")
        brand_widget.setFixedWidth(300)  # align with sidebar splitter size
        brand_layout = QHBoxLayout(brand_widget)
        brand_layout.setContentsMargins(28, 0, 8, 0)
        brand_layout.setSpacing(8)
        titre_marque = QLabel(" SecureCrypt")
        titre_marque.setStyleSheet(
            "QLabel { color: #ffffff; font-size: 22px; font-weight: 700;"
            " background-color: transparent; border: none;"
            " letter-spacing: 0.3px; }"
        )
        brand_layout.addWidget(titre_marque)
        brand_layout.addStretch(1)
        toolbar.addWidget(brand_widget)

        # Action buttons aligned with the tabs below them.
        # Tabs sit left-aligned in the right pane, so the buttons hug the left
        # of the toolbar area right after the brand block.
        def _action_btn(label: str, shortcut: str, slot) -> QPushButton:
            btn = QPushButton(label)
            btn.setShortcut(shortcut)
            btn.clicked.connect(slot)
            btn.setStyleSheet(
                "QPushButton { background: transparent; color: #ffffff;"
                " border: 1px solid transparent; border-radius: 6px;"
                " padding: 6px 14px; font-weight: 600; }"
                "QPushButton:hover { background: rgba(255,255,255,0.15); }"
                "QPushButton:pressed { background: rgba(255,255,255,0.25); }"
                "QPushButton:disabled { color: rgba(255,255,255,0.4); }"
            )
            return btn

        # Left padding so the run button aligns with tab text indent.
        spacer_left = QWidget()
        spacer_left.setFixedWidth(40)
        spacer_left.setStyleSheet("background: transparent;")
        toolbar.addWidget(spacer_left)

        self._action_run_btn = _action_btn(
            "Lancer scenario", "Ctrl+R", self._lancer_selectionne
        )
        toolbar.addWidget(self._action_run_btn)

        # Gap between the two buttons (mirrors the gap between tabs)
        gap = QWidget()
        gap.setFixedWidth(20)
        gap.setStyleSheet("background: transparent;")
        toolbar.addWidget(gap)

        self._action_clear_btn = _action_btn(
            "Effacer", "Ctrl+L", self.sortie.clear
        )
        toolbar.addWidget(self._action_clear_btn)

        # Keep QAction stubs for compatibility with _maj_etat & shortcuts
        self._action_run = QAction("Lancer scenario", self)
        self._action_run.setShortcut("Ctrl+R")
        self._action_run.triggered.connect(self._lancer_selectionne)
        self._action_clear = QAction("Effacer", self)
        self._action_clear.setShortcut("Ctrl+L")
        self._action_clear.triggered.connect(self.sortie.clear)
        self.addAction(self._action_run)
        self.addAction(self._action_clear)

        self.addToolBar(toolbar)

        # ----- Status bar -----
        self.setStatusBar(QStatusBar())
        self._statut_indicateur = QLabel(" Pret")
        _set_role(self._statut_indicateur, "status-idle")
        self.statusBar().addWidget(self._statut_indicateur)

        self._progress = QProgressBar()
        self._progress.setRange(0, 0)  # indeterminate
        self._progress.setMaximumWidth(180)
        self._progress.hide()
        self.statusBar().addPermanentWidget(self._progress)

        self._statut_module = QLabel("")
        _set_role(self._statut_module, "subtitle")
        self.statusBar().addPermanentWidget(self._statut_module)

        self._thread: QThread | None = None
        self._worker: DemoWorker | None = None
        self._chemin_actif: str | None = None

    # ----- Panel creation -----
    def _creer_panel_perso(self, chemin: str, label: str) -> QWidget:
        if chemin in PANELS_PERSO:
            return self._envelopper_panel(PANELS_PERSO[chemin](), label)
        if chemin in SPECS:
            return FormPanel(SPECS[chemin], label)
        return self._panel_indisponible(label)

    def _envelopper_panel(self, panel: QWidget, label: str) -> QWidget:
        """Ajoute un titre standard au-dessus d'un panel custom.

        Le panel est encapsule dans une QScrollArea pour que les controles du
        bas (input chat, boutons) restent toujours accessibles meme si la
        fenetre est trop petite pour afficher tout le contenu d'un coup.
        """
        from PySide6.QtWidgets import QScrollArea
        contenant = QWidget()
        layout = QVBoxLayout(contenant)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(12)
        titre = QLabel(label)
        _set_role(titre, "title")
        layout.addWidget(titre)
        sous = QLabel("Mode interactif. Demarrez le serveur, puis envoyez des messages.")
        _set_role(sous, "subtitle")
        layout.addWidget(sous)
        layout.addWidget(_divider())

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(panel)
        scroll.setStyleSheet(
            "QScrollArea { background: transparent; border: none; }"
        )
        layout.addWidget(scroll, 1)
        return contenant

    def _panel_indisponible(self, label: str) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        layout.setContentsMargins(28, 60, 28, 28)
        layout.setSpacing(8)
        titre = QLabel(label)
        _set_role(titre, "title")
        titre.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(titre)
        msg = QLabel(
            "Pas de saisie personnalisee pour ce module.\n"
            "Lancez le scenario pre-defini via la barre d'outils (Ctrl+R)."
        )
        _set_role(msg, "subtitle")
        msg.setAlignment(Qt.AlignmentFlag.AlignCenter)
        msg.setWordWrap(True)
        layout.addWidget(msg)
        layout.addStretch(1)
        return w

    # ----- Tree interactions -----
    def _sur_changement_selection(self, item, _prev):
        if item is None:
            return
        chemin = item.data(0, Qt.ItemDataRole.UserRole)
        if chemin and chemin in self._index_par_chemin:
            self.custom_stack.setCurrentIndex(self._index_par_chemin[chemin])
        else:
            self.custom_stack.setCurrentIndex(0)

    def _sur_double_clic(self, item: QTreeWidgetItem, _col: int) -> None:
        chemin = item.data(0, Qt.ItemDataRole.UserRole)
        if chemin:
            self._lancer(chemin)

    def _lancer_selectionne(self) -> None:
        item = self.arbre.currentItem()
        if item is None:
            return
        chemin = item.data(0, Qt.ItemDataRole.UserRole)
        if chemin:
            self._lancer(chemin)

    # ----- Run state -----
    def _est_occupe(self) -> bool:
        if self._thread is None:
            return False
        try:
            return self._thread.isRunning()
        except RuntimeError:
            self._thread = None
            self._worker = None
            return False

    def _maj_etat(self, en_cours: bool, chemin: str = "") -> None:
        self._action_run.setEnabled(not en_cours)
        self._action_run_btn.setEnabled(not en_cours)
        if en_cours:
            self._statut_indicateur.setText(" En cours")
            _set_role(self._statut_indicateur, "status-active")
            self._statut_indicateur.style().polish(self._statut_indicateur)
            self._statut_module.setText(f"  {chemin}")
            self._progress.show()
        else:
            self._statut_indicateur.setText(" Pret")
            _set_role(self._statut_indicateur, "status-idle")
            self._statut_indicateur.style().polish(self._statut_indicateur)
            self._statut_module.setText("")
            self._progress.hide()

    def _lancer(self, chemin: str) -> None:
        if self._est_occupe():
            self.statusBar().showMessage("Occupe : attendez la fin du run.", 2500)
            return
        # Switch to Scenario tab (now index 1) to show the demo output
        self.tabs.setCurrentIndex(1)
        self.sortie.appendPlainText(f"\n=== {chemin} ===")
        self._chemin_actif = chemin
        self._maj_etat(True, chemin)

        self._worker = DemoWorker(chemin)
        self._thread = QThread()
        worker = self._worker
        thread = self._thread
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.sortie.connect(self.sortie.appendPlainText)
        worker.erreur.connect(
            lambda msg: self.sortie.appendPlainText(f"\n[ERREUR] {msg}")
        )
        worker.fini.connect(thread.quit)
        thread.finished.connect(lambda: self._sur_thread_fini(thread, worker))
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        thread.start()

    def _sur_thread_fini(self, thread, worker) -> None:
        if self._thread is thread:
            self._thread = None
        if self._worker is worker:
            self._worker = None
        self._chemin_actif = None
        self._maj_etat(False)


def main() -> None:
    app = QApplication(sys.argv)
    # Force Fusion: macOS native style ignores parts of QSS (e.g. QTabBar bg)
    # which causes dark strips behind the tabs in dark-mode systems.
    app.setStyle("Fusion")
    app.setStyleSheet(STYLESHEET)
    fenetre = CryptoFenetre()
    fenetre.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
