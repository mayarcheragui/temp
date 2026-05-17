import base64
import os

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QButtonGroup,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListView,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

FORMATS_AFFICHAGE = ('Texte', 'Hexa', 'Base64')

STYLE_POPUP = (
    'QListView {'
    '  background-color: #ffffff;'
    '  color: #0f1e3a;'
    '  border: 1px solid #e2e8f0;'
    '  border-radius: 6px;'
    '  padding: 4px;'
    '  outline: none;'
    '}'
    'QListView::item {'
    '  background-color: #ffffff;'
    '  color: #0f1e3a;'
    '  padding: 6px 12px;'
    '  min-height: 22px;'
    '  border: none;'
    '}'
    'QListView::item:hover {'
    '  background-color: #fce7f3;'
    '  color: #d47ba0;'
    '}'
    'QListView::item:selected {'
    '  background-color: #d47ba0;'
    '  color: #ffffff;'
    '}'
)

STYLE_PRINCIPAL = (
    'QPushButton {'
    '  background-color: #d47ba0;'
    '  color: #ffffff;'
    '  border: 1px solid #d47ba0;'
    '  border-radius: 10px;'
    '  padding: 12px 20px;'
    '  font-weight: 700;'
    '  font-size: 14px;'
    '}'
    'QPushButton:hover { background-color: #c06088; border-color: #c06088; }'
    'QPushButton:pressed { background-color: #a84a72; }'
    'QPushButton:disabled { background-color: #f9a8d4; border-color: #f9a8d4; }'
    'QPushButton:focus { outline: none; }'
)

STYLE_SECONDAIRE = (
    'QPushButton {'
    '  background-color: #ffffff;'
    '  color: #831843;'
    '  border: 1px solid #f9a8d4;'
    '  border-radius: 8px;'
    '  padding: 7px 14px;'
    '  font-weight: 600;'
    '}'
    'QPushButton:hover { border-color: #d47ba0; }'
    'QPushButton:focus { outline: none; }'
)

STYLE_BOUTONS = (
    'QPushButton {'
    '  background-color: #ffffff;'
    '  color: #831843;'
    '  border: 1px solid #f9a8d4;'
    '  border-radius: 8px;'
    '  padding: 6px 14px;'
    '  font-weight: 600;'
    '}'
    'QPushButton:hover { border-color: #d47ba0; }'
    'QPushButton:checked {'
    '  background-color: #d47ba0;'
    '  color: #ffffff;'
    '  border-color: #d47ba0;'
    '}'
    'QPushButton:focus { outline: none; }'
)


def encoder_octets(texte, fmt):
    if fmt == 'Texte':
        return texte.encode('utf-8')
    if fmt == 'Hexa':
        return bytes.fromhex(texte.replace(' ', '').replace(':', ''))
    if fmt == 'Base64':
        return base64.b64decode(texte)
    raise ValueError(f'Format inconnu : {fmt}')


def decoder_texte(donnees, fmt):
    if fmt == 'Texte':
        try:
            return donnees.decode('utf-8')
        except UnicodeDecodeError:
            return donnees.decode('utf-8', errors='replace')
    if fmt == 'Hexa':
        return donnees.hex()
    if fmt == 'Base64':
        return base64.b64encode(donnees).decode('ascii')
    raise ValueError(f'Format inconnu : {fmt}')


class BoutonsExclusifs(QWidget):
    changed = Signal(str)

    def __init__(self, options, defaut=None, parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        self._groupe = QButtonGroup(self)
        self._groupe.setExclusive(True)
        self._boutons = {}

        for opt in options:
            btn = QPushButton(opt)
            btn.setCheckable(True)
            btn.setStyleSheet(STYLE_BOUTONS)
            btn.setCursor(self.cursor())
            self._groupe.addButton(btn)
            self._boutons[opt] = btn
            btn.toggled.connect(self._quand_bascule)
            layout.addWidget(btn)

        layout.addStretch(1)

        if defaut is not None and defaut in self._boutons:
            self._boutons[defaut].setChecked(True)
        elif options:
            self._boutons[options[0]].setChecked(True)

    def _quand_bascule(self, coche):
        if coche:
            self.changed.emit(self.valeur())

    def valeur(self):
        for opt, btn in self._boutons.items():
            if btn.isChecked():
                return opt
        return next(iter(self._boutons))

    def definir_valeur(self, opt):
        if opt in self._boutons:
            self._boutons[opt].setChecked(True)

    def definir_options(self, options, garder=True):
        courant = self.valeur() if garder else None

        for btn in list(self._boutons.values()):
            self._groupe.removeButton(btn)
            btn.setParent(None)
            btn.deleteLater()

        self._boutons.clear()
        layout = self.layout()

        for opt in options:
            btn = QPushButton(opt)
            btn.setCheckable(True)
            btn.setStyleSheet(STYLE_BOUTONS)
            self._groupe.addButton(btn)
            self._boutons[opt] = btn
            btn.toggled.connect(self._quand_bascule)
            layout.insertWidget(layout.count() - 1, btn)

        if courant and courant in self._boutons:
            self._boutons[courant].setChecked(True)
        elif options:
            self._boutons[options[0]].setChecked(True)


class SelecteurFormat(BoutonsExclusifs):
    def __init__(self, defaut='Texte', parent=None):
        super().__init__(list(FORMATS_AFFICHAGE), defaut=defaut, parent=parent)


class ZoneSortie(QWidget):
    def __init__(self, label, format_defaut='Hexa', parent=None):
        super().__init__(parent)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(2)

        entete = QHBoxLayout()
        entete.addWidget(QLabel(label))
        entete.addStretch(1)

        self._copier = QPushButton('Copier')
        self._copier.setMaximumWidth(80)
        self._copier.clicked.connect(self._copier_texte)
        entete.addWidget(self._copier)
        outer.addLayout(entete)

        self._saisie = QPlainTextEdit()
        self._saisie.setReadOnly(True)
        self._saisie.setMaximumHeight(200)
        outer.addWidget(self._saisie)

        ligne_format = QHBoxLayout()
        ligne_format.setSpacing(6)
        ligne_format.addWidget(QLabel('Format :'))
        self._selecteur = SelecteurFormat(defaut=format_defaut)
        self._selecteur.changed.connect(self._changement_format)
        ligne_format.addWidget(self._selecteur)
        outer.addLayout(ligne_format)

        self._brut = None
        self._fmt = format_defaut

    def _copier_texte(self):
        from PySide6.QtGui import QGuiApplication
        QGuiApplication.clipboard().setText(self._saisie.toPlainText())

    def _changement_format(self, fmt):
        self._fmt = fmt
        if self._brut is not None:
            self._saisie.setPlainText(decoder_texte(self._brut, fmt))

    def definir_octets(self, donnees):
        self._brut = donnees
        self._saisie.setPlainText(decoder_texte(donnees, self._fmt))

    def definir_texte(self, texte):
        self._brut = texte.encode('utf-8', errors='replace')
        self._saisie.setPlainText(texte)

    def vers_octets(self):
        return self._brut or b''

    def texte(self):
        return self._saisie.toPlainText()

    def format(self):
        return self._fmt


class ChampFormatte(QWidget):
    def __init__(
        self,
        label,
        texte_defaut='',
        format_defaut='Hexa',
        taille_generation=None,
        multiligne=False,
        parent=None,
    ):
        super().__init__(parent)
        self._taille_gen = taille_generation

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(2)

        entete = QHBoxLayout()
        entete.setSpacing(8)
        entete.addWidget(QLabel(label))
        entete.addStretch(1)

        if taille_generation is not None:
            self._btn_gen = QPushButton('Générer')
            self._btn_gen.setMaximumWidth(90)
            self._btn_gen.clicked.connect(self._generer)
            entete.addWidget(self._btn_gen)

        outer.addLayout(entete)

        if multiligne:
            self._saisie = QPlainTextEdit()
            self._saisie.setPlainText(texte_defaut)
            self._saisie.setMaximumHeight(120)
        else:
            self._saisie = QLineEdit(texte_defaut)

        outer.addWidget(self._saisie)

        ligne_format = QHBoxLayout()
        ligne_format.setSpacing(6)
        ligne_format.addWidget(QLabel('Format :'))
        self._selecteur = SelecteurFormat(defaut=format_defaut)
        self._selecteur.changed.connect(self._changement_format)
        ligne_format.addWidget(self._selecteur)
        outer.addLayout(ligne_format)

        self._fmt = format_defaut

    def _generer(self):
        if self._taille_gen is None:
            return
        brut = os.urandom(self._taille_gen)
        self.definir_octets(brut)

    def _changement_format(self, nouveau_fmt):
        texte_courant = self.texte()
        try:
            donnees = encoder_octets(texte_courant, self._fmt)
            nouveau_texte = decoder_texte(donnees, nouveau_fmt)
            self.definir_texte(nouveau_texte)
        except Exception:
            pass
        self._fmt = nouveau_fmt

    def texte(self):
        if isinstance(self._saisie, QPlainTextEdit):
            return self._saisie.toPlainText()
        return self._saisie.text()

    def definir_texte(self, texte):
        if isinstance(self._saisie, QPlainTextEdit):
            self._saisie.setPlainText(texte)
        else:
            self._saisie.setText(texte)

    def vers_octets(self):
        return encoder_octets(self.texte(), self._fmt)

    def definir_octets(self, donnees):
        self.definir_texte(decoder_texte(donnees, self._fmt))

    def format(self):
        return self._fmt


class ListeDeroulante(QWidget):
    changed = Signal(str)

    def __init__(self, label, options, defaut=None, parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        layout.addWidget(QLabel(label))

        self._liste = QComboBox()
        self._liste.addItems(options)

        if defaut is not None and defaut in options:
            self._liste.setCurrentText(defaut)

        self._liste.currentTextChanged.connect(self.changed.emit)
        self._liste.setView(QListView())
        self._liste.view().setStyleSheet(STYLE_POPUP)
        self._liste.setMaxVisibleItems(8)
        self._liste.setMinimumWidth(140)
        self._liste.setMinimumHeight(28)
        layout.addWidget(self._liste, stretch=1)

    def valeur(self):
        return self._liste.currentText()

    def definir_valeur(self, v):
        self._liste.setCurrentText(v)

    def definir_options(self, options, garder=True):
        courant = self._liste.currentText() if garder else None
        self._liste.blockSignals(True)
        self._liste.clear()
        self._liste.addItems(options)
        if courant and courant in options:
            self._liste.setCurrentText(courant)
        self._liste.blockSignals(False)


class CadreSection(QFrame):
    def __init__(self, titre, parent=None):
        super().__init__(parent)
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self.setObjectName('CadreSection')
        self.setStyleSheet(
            '#CadreSection { background: #ffffff; border: 1px solid #e2e8f0;'
            ' border-radius: 8px; padding: 16px; }'
        )

        outer = QVBoxLayout(self)
        outer.setContentsMargins(10, 10, 10, 10)
        outer.setSpacing(8)

        lbl_titre = QLabel(titre)
        lbl_titre.setStyleSheet('font-weight: 600; color: #1e293b;')
        outer.addWidget(lbl_titre)

        self.body = QVBoxLayout()
        self.body.setSpacing(10)
        outer.addLayout(self.body)
