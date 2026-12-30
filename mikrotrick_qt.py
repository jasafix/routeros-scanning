"""PyQt6 desktop GUI for the MikroTrick pre-auth RouterOS bypass tool."""
from __future__ import annotations

import html
import sys
from pathlib import Path

from PyQt6.QtCore import QThread, Qt, pyqtSignal
from PyQt6.QtGui import QFont, QFontDatabase
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDoubleSpinBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from mikrotrick_runner import run_action  # noqa: E402


STYLE = """
* { font-size: 13px; }
QWidget { color: #dce8f5; }
QWidget#root {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 #07101c, stop:0.55 #081421, stop:1 #050b12);
}
QFrame#header { background: transparent; }
QLabel#brandMark {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #22c55e, stop:1 #06b6d4);
    color: #04110b; border-radius: 12px; font-size: 18px; font-weight: 900;
}
QLabel#title { color: #f8fbff; font-size: 24px; font-weight: 800; }
QLabel#subtitle { color: #7f97ae; font-size: 11px; font-weight: 600; }
QLabel#statusPill {
    background: #102033; color: #8fb2cc; border: 1px solid #1d3550;
    border-radius: 13px; padding: 6px 13px; font-size: 11px; font-weight: 800;
}
QLabel#statusPill[state="ok"] {
    background: #062f24; color: #34d399; border-color: #0f5c48;
}
QLabel#statusPill[state="bad"] {
    background: #35131a; color: #fb7185; border-color: #6b2432;
}
QLabel#statusPill[state="busy"] {
    background: #2d2715; color: #fbbf24; border-color: #5b4a20;
}
QFrame#card {
    background: rgba(11, 23, 38, 0.92);
    border: 1px solid #1a3048;
    border-radius: 15px;
}
QFrame#logCard {
    background: rgba(4, 11, 19, 0.96);
    border: 1px solid #1b3a50;
    border-radius: 15px;
}
QLabel#cardTitle { color: #edf6ff; font-size: 14px; font-weight: 800; }
QLabel#cardHint { color: #7891a8; font-size: 11px; }
QLabel#fieldLabel { color: #8ca6be; font-size: 11px; font-weight: 700; }
QLabel#outputTitle { color: #bfe8df; font-size: 12px; font-weight: 800; letter-spacing: 1.2px; }
QLabel#safeNote { color: #5fd3a6; font-size: 10px; font-weight: 600; }
QLabel#writeNote { color: #fbbf24; font-size: 10px; font-weight: 600; }

QLineEdit, QSpinBox, QDoubleSpinBox {
    background: #071421; border: 1px solid #223d57; border-radius: 9px;
    padding: 8px 10px; color: #e6f1fb;
    selection-background-color: #0ea5e9; selection-color: #031019;
}
QLineEdit:hover, QSpinBox:hover, QDoubleSpinBox:hover { border-color: #315779; }
QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus {
    border-color: #22d3ee; background: #081827;
}
QLineEdit:disabled, QSpinBox:disabled, QDoubleSpinBox:disabled {
    color: #60798f; background: #09131f; border-color: #162a3d;
}
QSpinBox::up-button, QDoubleSpinBox::up-button,
QSpinBox::down-button, QDoubleSpinBox::down-button { width: 16px; }

QPushButton {
    background: #0e2134; color: #cfe1f2; border: 1px solid #25445f;
    border-radius: 9px; padding: 8px 12px; font-weight: 700;
}
QPushButton:hover { background: #132b43; border-color: #356287; color: #ffffff; }
QPushButton:pressed { background: #0b1a2a; }
QPushButton:disabled { color: #50697f; background: #0a1725; border-color: #172d42; }
QPushButton#primary {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #16a36a, stop:1 #0891b2);
    color: #f4fffd; border: 1px solid #22d3a5; font-weight: 800;
}
QPushButton#primary:hover { background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #1fc082, stop:1 #0aa7cc); }
QPushButton#primary:disabled { background: #163a35; border-color: #1d4a43; color: #6e948e; }
QPushButton#danger {
    background: #2b1018; color: #fda4af; border-color: #5a2230;
}
QPushButton#danger:hover { background: #3a1520; border-color: #8a3347; color: #ffe4e8; }
QPushButton#ghost { padding: 5px 9px; font-size: 11px; background: #0b1b2b; color: #8cabc4; }
QCheckBox { color: #9db4ca; font-size: 11px; spacing: 7px; }
QCheckBox::indicator {
    width: 15px; height: 15px; border: 1px solid #2d4d69; border-radius: 4px;
    background: #071421;
}
QCheckBox::indicator:checked { background: #18a878; border-color: #3de0ad; }
QCheckBox:disabled { color: #526a80; }

QTextEdit#logView {
    background: transparent; border: none; color: #d7e6f4;
    selection-background-color: #123d50; selection-color: #eaffff;
    padding: 2px;
}
QProgressBar {
    background: #0a1a29; border: none; border-radius: 2px; max-height: 4px; min-height: 4px;
}
QProgressBar::chunk {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #22c55e, stop:1 #22d3ee);
    border-radius: 2px;
}
QScrollArea { background: transparent; border: none; }
QScrollArea > QWidget > QWidget { background: transparent; }
QScrollBar:vertical { background: #071320; width: 10px; margin: 0; }
QScrollBar::handle:vertical { background: #24435c; border-radius: 5px; min-height: 28px; }
QScrollBar::handle:vertical:hover { background: #35617f; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar:horizontal { background: #071320; height: 10px; margin: 0; }
QScrollBar::handle:horizontal { background: #24435c; border-radius: 5px; min-width: 28px; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }
QToolTip { background: #0c1f31; color: #dcebf8; border: 1px solid #2a4e6d; padding: 5px; }
"""


class ActionThread(QThread):
    log = pyqtSignal(str)
    result = pyqtSignal(int)

    def __init__(self, action: str, params: dict):
        super().__init__()
        self.action = action
        self.params = params
        self.setObjectName(f"action-{action}")

    def run(self) -> None:  # noqa: D401
        code = run_action(self.action, self.params, self.log.emit)
        self.result.emit(code)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("MikroTrick Bypass")
        self.setMinimumSize(1040, 680)
        self.resize(1180, 860)
        self.thread: ActionThread | None = None
        self._inputs: list[QWidget] = []
        self._buttons: list[QPushButton] = []

        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)

        layout.addWidget(self._build_header())
        layout.addWidget(self._build_target_card())

        body = QHBoxLayout()
        body.setSpacing(14)
        left = QVBoxLayout()
        left.setSpacing(14)
        left.addWidget(self._build_audit_card())
        left.addWidget(self._build_webfig_card())
        left.addWidget(self._build_command_card())
        left.addWidget(self._build_user_card())
        left.addStretch(1)
        left_wrap = QWidget()
        left_wrap.setLayout(left)
        left_wrap.setFixedWidth(440)
        left_scroll = QScrollArea()
        left_scroll.setWidgetResizable(True)
        left_scroll.setFrameShape(QFrame.Shape.NoFrame)
        left_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        left_scroll.setWidget(left_wrap)
        left_scroll.setFixedWidth(456)
        body.addWidget(left_scroll)
        body.addWidget(self._build_log_card(), 1)
        layout.addLayout(body, 1)

        self._refresh_status_style()

    # ------------------------------------------------------------------ UI
    def _build_header(self) -> QFrame:
        frame = QFrame()
        frame.setObjectName("header")
        row = QHBoxLayout(frame)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(12)

        mark = QLabel("MT")
        mark.setObjectName("brandMark")
        mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
        mark.setFixedSize(46, 46)
        row.addWidget(mark)

        titles = QVBoxLayout()
        titles.setSpacing(2)
        title = QLabel("MikroTrick Bypass")
        title.setObjectName("title")
        sub = QLabel("Pre-auth RouterOS console  •  CVE-2026-67279 + 86060  •  CVE-2026-89035 token replay")
        sub.setObjectName("subtitle")
        titles.addWidget(title)
        titles.addWidget(sub)
        row.addLayout(titles)
        row.addStretch(1)

        self.status_pill = QLabel("READY")
        self.status_pill.setObjectName("statusPill")
        row.addWidget(self.status_pill)
        return frame

    def _field(self, label: str, widget: QWidget) -> QVBoxLayout:
        box = QVBoxLayout()
        box.setSpacing(4)
        lbl = QLabel(label)
        lbl.setObjectName("fieldLabel")
        box.addWidget(lbl)
        box.addWidget(widget)
        self._inputs.append(widget)
        return box

    def _build_target_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        outer = QVBoxLayout(card)
        outer.setContentsMargins(16, 12, 16, 14)
        outer.setSpacing(10)

        row = QHBoxLayout()
        row.setSpacing(10)

        self.host_edit = QLineEdit("192.168.1.5")
        self.host_edit.setPlaceholderText("IP / hostname router")
        self.ssh_spin = QSpinBox()
        self.ssh_spin.setRange(1, 65535)
        self.ssh_spin.setValue(22)
        self.webfig_spin = QSpinBox()
        self.webfig_spin.setRange(1, 65535)
        self.webfig_spin.setValue(80)
        self.winbox_spin = QSpinBox()
        self.winbox_spin.setRange(1, 65535)
        self.winbox_spin.setValue(8291)
        self.timeout_spin = QDoubleSpinBox()
        self.timeout_spin.setRange(1.0, 120.0)
        self.timeout_spin.setDecimals(1)
        self.timeout_spin.setValue(12.0)

        row.addLayout(self._field("TARGET HOST", self.host_edit), 3)
        row.addLayout(self._field("SSH", self.ssh_spin), 1)
        row.addLayout(self._field("WEBFIG", self.webfig_spin), 1)
        row.addLayout(self._field("WINBOX", self.winbox_spin), 1)
        row.addLayout(self._field("TIMEOUT (s)", self.timeout_spin), 1)

        self.public_check = QCheckBox("Izinkan IP publik")
        self.public_check.setToolTip("Default-nya tool menolak target IP publik demi keamanan.")
        self._inputs.append(self.public_check)
        row.addWidget(self.public_check, 0, Qt.AlignmentFlag.AlignBottom)
        outer.addLayout(row)
        return card

    def _card_header(self, title: str, hint: str | None = None) -> QVBoxLayout:
        box = QVBoxLayout()
        box.setSpacing(3)
        lbl = QLabel(title)
        lbl.setObjectName("cardTitle")
        box.addWidget(lbl)
        if hint:
            h = QLabel(hint)
            h.setObjectName("cardHint")
            h.setWordWrap(True)
            box.addWidget(h)
        return box

    def _build_audit_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        box = QVBoxLayout(card)
        box.setContentsMargins(16, 13, 16, 14)
        box.setSpacing(10)
        box.addLayout(self._card_header("1 · Audit pre-auth", "Cek CVE SSH dan attack surface WebFig tanpa kredensial."))

        row = QHBoxLayout()
        row.setSpacing(8)
        self.btn_detect = QPushButton("Detect")
        self.btn_detect.setObjectName("primary")
        self.btn_detect.setToolTip("Differential test CVE-2026-67279 (read-only).")
        self.btn_report = QPushButton("Report")
        self.btn_report.setToolTip("Detect + WebFig probe + identitas router (read-only).")
        self.btn_webfig = QPushButton("WebFig")
        self.btn_webfig.setToolTip("Probe /jsproxy WebFig (read-only, tidak crash).")
        for btn, action in (
            (self.btn_detect, "detect"),
            (self.btn_report, "report"),
            (self.btn_webfig, "webfig"),
        ):
            row.addWidget(btn)
            btn.clicked.connect(lambda _=False, a=action: self.start_action(a))
            self._buttons.append(btn)
        box.addLayout(row)

        note = QLabel("● detect / report / webfig = read-only, tidak mengubah config router")
        note.setObjectName("safeNote")
        box.addWidget(note)
        return card

    def _build_webfig_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        box = QVBoxLayout(card)
        box.setContentsMargins(16, 13, 16, 14)
        box.setSpacing(9)
        box.addLayout(self._card_header(
            "2 · WebFig token replay",
            "CVE-2026-89035 — replay token s2d lintas sesi ECDH baru (masih hidup di 7.24.8 / 7.25).",
        ))

        tok_lbl = QLabel("TOKEN s2d (OPSIONAL)")
        tok_lbl.setObjectName("fieldLabel")
        self.webfig_token_edit = QLineEdit()
        self.webfig_token_edit.setPlaceholderText("kosongkan untuk capture via password di bawah")
        self._inputs.append(self.webfig_token_edit)
        box.addWidget(tok_lbl)
        box.addWidget(self.webfig_token_edit)

        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(4)
        lbl_user = QLabel("CAPTURE USER")
        lbl_user.setObjectName("fieldLabel")
        lbl_pass = QLabel("CAPTURE PASSWORD")
        lbl_pass.setObjectName("fieldLabel")
        self.webfig_user_edit = QLineEdit("admin")
        self.webfig_pass_edit = QLineEdit()
        self.webfig_pass_edit.setPlaceholderText("hanya dipakai untuk capture token")
        self._inputs.extend([self.webfig_user_edit, self.webfig_pass_edit])
        grid.addWidget(lbl_user, 0, 0)
        grid.addWidget(lbl_pass, 0, 1)
        grid.addWidget(self.webfig_user_edit, 1, 0)
        grid.addWidget(self.webfig_pass_edit, 1, 1)
        box.addLayout(grid)

        checks = QHBoxLayout()
        self.webfig_plant = QCheckBox("Plant user")
        self.webfig_plant.setToolTip("Buat user full-admin sementara via sesi replay (pakai USERNAME/PASSWORD kartu 4).")
        self.webfig_cleanup = QCheckBox("Cleanup")
        self.webfig_cleanup.setToolTip("Hapus user sementara via sesi replay.")
        self.webfig_winbox = QCheckBox("Verifikasi WinBox")
        self.webfig_winbox.setChecked(True)
        self.webfig_cleanup_after = QCheckBox("Cleanup WinBox")
        self.webfig_cleanup_after.setToolTip("Hapus user setelah jendela WinBox ditutup.")
        for cb in (self.webfig_plant, self.webfig_cleanup, self.webfig_winbox, self.webfig_cleanup_after):
            self._inputs.append(cb)
            checks.addWidget(cb)
        checks.addStretch(1)
        box.addLayout(checks)

        row = QHBoxLayout()
        row.setSpacing(8)
        self.btn_webfig_replay = QPushButton("Replay token")
        self.btn_webfig_replay.setObjectName("primary")
        self.btn_webfig_replay.setToolTip("Replay token / capture lalu replay lintas sesi ECDH baru.")
        self.btn_webfig_cleanup = QPushButton("Cleanup token")
        self.btn_webfig_cleanup.setToolTip("Hapus user sementara memakai token replay.")
        self.btn_webfig_open = QPushButton("Replay + open WinBox")
        self.btn_webfig_open.setObjectName("primary")
        self.btn_webfig_open.setToolTip("Plant user via token replay lalu launch WinBox GUI auto-login.")
        for btn, action in (
            (self.btn_webfig_replay, "webfig-replay"),
            (self.btn_webfig_cleanup, "webfig-cleanup"),
            (self.btn_webfig_open, "webfig-open"),
        ):
            row.addWidget(btn)
            btn.clicked.connect(lambda _=False, a=action: self.start_action(a))
            self._buttons.append(btn)
        box.addLayout(row)

        note = QLabel("Replay read-only tanpa plant tidak menulis config. Plant / cleanup / open menulis config router.")
        note.setObjectName("writeNote")
        note.setWordWrap(True)
        box.addWidget(note)
        return card

    def _build_command_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        box = QVBoxLayout(card)
        box.setContentsMargins(16, 13, 16, 14)
        box.setSpacing(9)
        box.addLayout(self._card_header("3 · Jalankan command", "Masuk sebagai full-admin tanpa username/password."))

        self.command_edit = QLineEdit("/system identity print")
        self.command_edit.setPlaceholderText("/system identity print")
        self.command_edit.setToolTip("Contoh: /user print  •  /system resource print")
        self._inputs.append(self.command_edit)
        box.addWidget(self.command_edit)

        row = QHBoxLayout()
        self.btn_exec = QPushButton("Run sebagai admin")
        self.btn_exec.setObjectName("primary")
        self.btn_exec.clicked.connect(lambda: self.start_action("exec"))
        self._buttons.append(self.btn_exec)
        row.addWidget(self.btn_exec, 1)
        box.addLayout(row)

        note = QLabel("Perintah write seperti /user add atau /user set akan mengubah config router.")
        note.setObjectName("writeNote")
        note.setWordWrap(True)
        box.addWidget(note)
        return card

    def _build_user_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("card")
        box = QVBoxLayout(card)
        box.setContentsMargins(16, 13, 16, 14)
        box.setSpacing(9)
        box.addLayout(self._card_header("4 · User & WinBox", "Plant user full-admin sementara atau langsung buka WinBox."))

        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(4)
        lbl_user = QLabel("USERNAME")
        lbl_user.setObjectName("fieldLabel")
        lbl_pass = QLabel("PASSWORD")
        lbl_pass.setObjectName("fieldLabel")
        self.user_edit = QLineEdit("bypass")
        self.pass_edit = QLineEdit("bypass")
        self.pass_edit.setToolTip("Password sementara; hanya huruf/angka/._@+- (maks 32).")
        self._inputs.extend([self.user_edit, self.pass_edit])
        grid.addWidget(lbl_user, 0, 0)
        grid.addWidget(lbl_pass, 0, 1)
        grid.addWidget(self.user_edit, 1, 0)
        grid.addWidget(self.pass_edit, 1, 1)
        box.addLayout(grid)

        checks = QHBoxLayout()
        self.plant_verify = QCheckBox("Verifikasi WinBox")
        self.plant_verify.setToolTip("Test login WinBox setelah user dibuat.")
        self.plant_verify.setChecked(True)
        self.plant_cleanup = QCheckBox("Cleanup plant")
        self.plant_cleanup.setToolTip("Hapus user langsung setelah test plant.")
        self.open_cleanup_after = QCheckBox("Cleanup WinBox")
        self.open_cleanup_after.setToolTip("Hapus user setelah jendela WinBox ditutup.")
        for cb in (self.plant_verify, self.plant_cleanup, self.open_cleanup_after):
            self._inputs.append(cb)
            checks.addWidget(cb)
        checks.addStretch(1)
        box.addLayout(checks)

        row = QHBoxLayout()
        row.setSpacing(8)
        self.btn_plant = QPushButton("Plant user")
        self.btn_plant.setToolTip("Buat user full-admin via exploit lalu test login WinBox.")
        self.btn_cleanup = QPushButton("Cleanup")
        self.btn_cleanup.setObjectName("danger")
        self.btn_cleanup.setToolTip("Hapus user via exploit chain.")
        self.btn_open = QPushButton("Open WinBox")
        self.btn_open.setObjectName("primary")
        self.btn_open.setToolTip("Plant user lalu launch WinBox GUI auto-login.")
        for btn, action in (
            (self.btn_plant, "plant"),
            (self.btn_cleanup, "cleanup"),
            (self.btn_open, "open"),
        ):
            row.addWidget(btn)
            btn.clicked.connect(lambda _=False, a=action: self.start_action(a))
            self._buttons.append(btn)
        box.addLayout(row)

        wb_row = QHBoxLayout()
        wb_lbl = QLabel("WinBox bin")
        wb_lbl.setObjectName("fieldLabel")
        self.winbox_edit = QLineEdit()
        self.winbox_edit.setPlaceholderText("auto-detect (opsional)")
        self._inputs.append(self.winbox_edit)
        self.btn_browse = QPushButton("Browse")
        self.btn_browse.setObjectName("ghost")
        self.btn_browse.clicked.connect(self.browse_winbox)
        self._buttons.append(self.btn_browse)
        wb_row.addWidget(wb_lbl)
        wb_row.addWidget(self.winbox_edit, 1)
        wb_row.addWidget(self.btn_browse)
        box.addLayout(wb_row)

        note = QLabel("Plant / cleanup / open menulis config router. Cleanup hanya hapus user; password lama tidak kembali.")
        note.setObjectName("writeNote")
        note.setWordWrap(True)
        box.addWidget(note)
        return card

    def _build_log_card(self) -> QFrame:
        card = QFrame()
        card.setObjectName("logCard")
        box = QVBoxLayout(card)
        box.setContentsMargins(16, 13, 16, 14)
        box.setSpacing(8)

        head = QHBoxLayout()
        title = QLabel("OUTPUT")
        title.setObjectName("outputTitle")
        head.addWidget(title)
        head.addStretch(1)
        self.btn_save = QPushButton("Save log")
        self.btn_save.setObjectName("ghost")
        self.btn_save.clicked.connect(self.save_log)
        self.btn_clear = QPushButton("Clear")
        self.btn_clear.setObjectName("ghost")
        self.btn_clear.clicked.connect(self.clear_log)
        head.addWidget(self.btn_save)
        head.addWidget(self.btn_clear)
        box.addLayout(head)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setTextVisible(False)
        self.progress.setVisible(False)
        box.addWidget(self.progress)

        self.log_view = QTextEdit()
        self.log_view.setObjectName("logView")
        self.log_view.setReadOnly(True)
        self.log_view.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
        families = set(QFontDatabase.families())
        mono = next((f for f in ("Fira Code", "JetBrains Mono", "Cascadia Code", "Consolas", "DejaVu Sans Mono") if f in families), "monospace")
        font = QFont(mono)
        font.setPointSize(10)
        self.log_view.setFont(font)
        box.addWidget(self.log_view, 1)

        self.append_log("[*] MikroTrick GUI siap. Isi target lalu pilih aksi.")
        self.append_log("[*] Chain lama: CVE-2026-67279 + CVE-2026-86060. Hidden CVE: CVE-2026-89035 WebFig token replay.")
        self.append_log("[!] Plant / cleanup / open / exec write dapat mengubah config router.")
        return card

    # -------------------------------------------------------------- actions
    def _collect_common(self) -> dict:
        return {
            "host": self.host_edit.text().strip(),
            "ssh_port": self.ssh_spin.value(),
            "webfig_port": self.webfig_spin.value(),
            "winbox_port": self.winbox_spin.value(),
            "timeout": self.timeout_spin.value(),
            "allow_public": self.public_check.isChecked(),
        }

    def start_action(self, action: str) -> None:
        if self.thread is not None and self.thread.isRunning():
            return
        params = self._collect_common()
        if action == "exec":
            params["command"] = self.command_edit.text().strip() or "/system identity print"
        elif action in ("plant", "cleanup", "open", "webfig-replay", "webfig-cleanup", "webfig-open"):
            params["user"] = self.user_edit.text().strip() or "bypass"
            params["password"] = self.pass_edit.text() or "bypass"
        if action == "plant":
            params["winbox"] = self.plant_verify.isChecked()
            params["cleanup"] = self.plant_cleanup.isChecked()
        elif action == "open":
            params["winbox_bin"] = self.winbox_edit.text().strip() or None
            params["cleanup_after"] = self.open_cleanup_after.isChecked()
        elif action in ("webfig-replay", "webfig-cleanup", "webfig-open"):
            params["token"] = self.webfig_token_edit.text().strip()
            params["webfig_user"] = self.webfig_user_edit.text().strip() or "admin"
            params["webfig_password"] = self.webfig_pass_edit.text()
            params["plant"] = self.webfig_plant.isChecked()
            params["cleanup"] = self.webfig_cleanup.isChecked()
            params["winbox"] = self.webfig_winbox.isChecked()
            params["winbox_bin"] = self.winbox_edit.text().strip() or None
            params["cleanup_after"] = self.webfig_cleanup_after.isChecked()

        self.append_log("")
        self.append_log(f"[*] >>> {action.upper()}  target={params['host']}  ssh={params['ssh_port']}")
        self._set_busy(True, f"RUNNING {action.upper()}…")

        self.thread = ActionThread(action, params)
        self.thread.log.connect(self.append_log)
        self.thread.result.connect(self._on_done)
        self.thread.finished.connect(self._on_thread_finished)
        self.thread.start()

    def _on_thread_finished(self) -> None:
        # Keep the Python reference alive until Qt reports finished; dropping
        # it inside _on_done() destroys a still-running QThread (Qt fatal).
        thread = self.sender()
        if thread is self.thread:
            self.thread = None
        if thread is not None:
            thread.deleteLater()

    def _on_done(self, code: int) -> None:
        if code == 0:
            self.append_log("[+] Selesai — exit 0")
            self._set_busy(False, "ACTION OK", "ok")
        else:
            self.append_log(f"[-] Selesai — exit {code} (cek output / status target)")
            self._set_busy(False, f"EXIT {code}", "bad")

    def _set_busy(self, busy: bool, status: str, state: str = "busy") -> None:
        for widget in self._inputs:
            widget.setEnabled(not busy)
        for btn in self._buttons:
            btn.setEnabled(not busy)
        self.progress.setVisible(busy)
        self.status_pill.setText(status)
        self.status_pill.setProperty("state", state)
        self._refresh_status_style()

    def _refresh_status_style(self) -> None:
        self.status_pill.style().unpolish(self.status_pill)
        self.status_pill.style().polish(self.status_pill)

    def append_log(self, text: str) -> None:
        if text is None:
            text = ""
        for raw in str(text).splitlines() or [""]:
            line = raw.rstrip()
            if not line:
                self.log_view.append("&nbsp;")
                continue
            if line.startswith("[+]"):
                color = "#34d399"
            elif line.startswith("[!]"):
                color = "#fb7185"
            elif line.startswith("[-]"):
                color = "#fbbf24"
            elif line.startswith("[*]"):
                color = "#93c5fd"
            elif line.startswith("["):
                color = "#a5f3fc"
            else:
                color = "#d7e6f4"
            safe = html.escape(line)
            self.log_view.append(f'<span style="color:{color}">{safe}</span>')
        scrollbar = self.log_view.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())

    def clear_log(self) -> None:
        self.log_view.clear()
        self.append_log("[*] Log dibersihkan.")

    def save_log(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Simpan log",
            "mikrotrick-log.txt",
            "Text files (*.txt);;All files (*)",
        )
        if not path:
            return
        try:
            Path(path).write_text(self.log_view.toPlainText(), encoding="utf-8")
            self.append_log(f"[+] Log disimpan: {path}")
        except OSError as exc:
            self.append_log(f"[!] Gagal menyimpan log: {exc}")

    def browse_winbox(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Pilih binary WinBox", "", "All files (*)")
        if path:
            self.winbox_edit.setText(path)

    def closeEvent(self, event) -> None:  # noqa: N802
        thread = self.thread
        if thread is not None and thread.isRunning():
            if not thread.wait(4000):
                thread.terminate()
                thread.wait(2000)
        self.thread = None
        event.accept()


def run_desktop() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("MikroTrick Bypass")
    families = set(QFontDatabase.families())
    ui_font = next((f for f in ("Inter", "Noto Sans", "DejaVu Sans", "Lato") if f in families), "Sans Serif")
    app.setFont(QFont(ui_font, 10))
    app.setStyleSheet(STYLE)
    window = MainWindow()
    window.show()
    return app.exec()
