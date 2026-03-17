import sys
import os
import time
import hashlib
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives import hashes, serialization

from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QTabWidget,
    QVBoxLayout, QHBoxLayout, QGridLayout,
    QPushButton, QLabel, QLineEdit, QTextEdit,
    QFileDialog, QGroupBox, QFrame, QProgressBar,
    QComboBox, QSizePolicy, QMessageBox
)
from PyQt5.QtGui import QFont, QTextCursor, QPixmap, QPainter, QImageReader
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QTimer, QByteArray, QPoint

try:
    import serial
    import serial.tools.list_ports
    SERIAL_AVAILABLE = True
except ImportError:
    SERIAL_AVAILABLE = False

# ─────────────────────────── THEME ───────────────────────────
BG_DARK  = "#2D2D2D"
BG_CARD  = "#3C3F41"
BG_INPUT = "#45494A"
ACCENT   = "#589DF6"
ACCENT2  = "#0077B5"
GREEN    = "#3FB950"
RED      = "#A53E3E"
YELLOW   = "#D29922"
TEXT     = "#E6EDF3"
TEXT_DIM = "#367CCD"
BORDER   = "#3D3D5C"
LOGO     = "#D3DCE8"


STYLE = f"""
QMainWindow, QWidget {{
    background-color: {BG_DARK};
    color: {TEXT};
    font-family: 'Segoe UI', 'Consolas', monospace;
}}
QTabWidget::pane {{
    border: 1px solid {BORDER};
    background-color: {BG_CARD};
    border-radius: 8px;
}}
QTabBar::tab {{
    background-color: {BG_INPUT};
    color: {TEXT_DIM};
    padding: 10px 24px;
    border: none;
    border-radius: 6px 6px 0 0;
    font-size: 13px;
    font-weight: 600;
    margin-right: 2px;
}}
QTabBar::tab:selected {{
    background-color: {BG_CARD};
    color: {ACCENT};
    border-bottom: 2px solid {ACCENT};
}}
QTabBar::tab:hover {{ color: {TEXT}; background-color: {BG_CARD}; }}
QPushButton {{
    background-color: {BG_INPUT};
    color: {TEXT};
    border: 1px solid {BORDER};
    border-radius: 6px;
    padding: 8px 20px;
    font-size: 13px;
    font-weight: 600;
}}
QPushButton:hover {{ border-color: {ACCENT}; color: {ACCENT}; }}
QPushButton:pressed {{ background-color: {ACCENT}; color: {BG_DARK}; }}
QPushButton:disabled {{ color: {TEXT_DIM}; border-color: {BORDER}; }}
QPushButton#primary {{ background-color: #0077B5; color: white; border-radius: 6px; border: none; }}
QPushButton#primary:hover {{ background-color: #005F8E; color: white; }}
QPushButton#danger {{ background-color: {RED}; color: white; border: none; border-radius: 6px; }}
QPushButton#danger:hover {{ background-color: #DA3633; }}
QPushButton#success {{ background-color: transparent; color: #0077B5; border-radius: 6px; border: 2px solid #0077B5; }}
QPushButton#success:hover {{ background-color: #0077B5; color: white; }}
QPushButton#purple {{ background-color: {ACCENT2}; color: white; border: none; border-radius: 6px; }}
QPushButton#purple:hover {{ background-color: #6D28D9; }}
QPushButton#warning {{ background-color: {YELLOW}; color: {BG_DARK}; border: none; border-radius: 6px; }}
QPushButton#warning:hover {{ background-color: #BB8009; }}
QLineEdit {{
    background-color: {BG_INPUT};
    color: {TEXT};
    border: 1px solid {BORDER};
    border-radius: 6px;
    padding: 8px 12px;
    font-size: 13px;
}}
QLineEdit:focus {{ border-color: {ACCENT}; }}
QTextEdit {{
    background-color: #010409;
    color: #00FF88;
    border: 1px solid {BORDER};
    border-radius: 6px;
    padding: 8px;
    font-family: 'Consolas', 'Courier New', monospace;
    font-size: 12px;
}}
QGroupBox {{
    border: 1px solid {BORDER};
    border-radius: 8px;
    margin-top: 16px;
    padding: 12px;
    font-size: 13px;
    font-weight: 600;
    color: {TEXT_DIM};
}}
QGroupBox::title {{
    subcontrol-origin: margin;
    left: 12px;
    padding: 0 6px;
    color: {ACCENT};
}}
QComboBox {{
    background-color: {BG_INPUT};
    color: {TEXT};
    border: 1px solid {BORDER};
    border-radius: 6px;
    padding: 6px 10px;
    font-size: 13px;
}}
QComboBox:focus {{ border-color: {ACCENT}; }}
QComboBox::drop-down {{ border: none; width: 20px; }}
QComboBox QAbstractItemView {{
    background-color: {BG_CARD};
    color: {TEXT};
    border: 2px solid #0077B5;
    border-top: none;
    border-radius: 0px 0px 6px 6px;
    selection-background-color: #0077B5;
    selection-color: white;
    padding: 6px 4px;
    font-size: 13px;
    outline: none;
}}
QComboBox#primary {{ background-color: {ACCENT2}; color: white; border-radius: 6px; border: none; }}
QComboBox#primary:hover {{ background-color: {ACCENT2}; }}
QProgressBar {{
    border: 1px solid {BORDER};
    border-radius: 4px;
    background-color: {BG_INPUT};
    height: 12px;
    text-align: center;
    color: {TEXT};
    font-size: 11px;
}}
QProgressBar::chunk {{ background-color: {ACCENT}; border-radius: 4px; }}
QScrollBar:vertical {{
    background: {BG_INPUT}; width: 8px; border-radius: 4px;
}}
QScrollBar::handle:vertical {{
    background: {BORDER}; border-radius: 4px; min-height: 20px;
}}
QScrollBar::handle:vertical:hover {{ background: {ACCENT}; }}
QFrame#card {{
    background-color: {BG_CARD};
    border: 1px solid {BORDER};
    border-radius: 8px;
}}
"""

# ─────────────────────────── CONFIG ─────────────────────────
CHUNK_SIZE    = 128
ACK           = b'\x79'
ERR           = b'\x1F'
END           = 0xFFFF
SHA256_SIZE   = 32
SIG_SIZE      = 64
BUNDLE_TAIL   = SHA256_SIZE + SIG_SIZE
BASE_DIR      = os.path.dirname(os.path.abspath(__file__))
PRIV_KEY_FILE = os.path.join(BASE_DIR, "private_key.pem")
PUB_KEY_FILE  = os.path.join(BASE_DIR, "public_key.pem")

#class for _make_conn_bar() baxh baud w com yjo lte7t
class ComboBoxDown(QComboBox):
    """Force dropdown to always open downward"""
    def showPopup(self):
        super().showPopup()
        popup = self.findChild(QFrame)
        if popup:
            pos = self.mapToGlobal(self.rect().bottomLeft())
            popup.move(pos)
# ══════════════════════════════════════════════════════════════
#  SERIAL LISTENER
# ══════════════════════════════════════════════════════════════
class SerialListener(QThread):
    received = pyqtSignal(str)

    def __init__(self, ser):
        super().__init__()
        self.ser     = ser
        self.running = True

    def run(self):
        while self.running:
            try:
                if self.ser and self.ser.is_open and self.ser.in_waiting:
                    data = self.ser.read(self.ser.in_waiting)
                    text = data.decode('utf-8', errors='ignore')
                    if text:
                        self.received.emit(text)
            except Exception:
                pass
            time.sleep(0.05)

    def stop(self):
        self.running = False


# ══════════════════════════════════════════════════════════════
#  FLASH WORKER
# ══════════════════════════════════════════════════════════════
class FlashWorker(QThread):
    log      = pyqtSignal(str, str)
    progress = pyqtSignal(int)
    done     = pyqtSignal(bool)

    def __init__(self, ser, firmware, raw_sig):
        super().__init__()
        self.ser      = ser
        self.firmware = firmware
        self.raw_sig  = raw_sig

    def _wait_byte(self, expected, timeout=5):
        start = time.time()
        while time.time() - start < timeout:
            b = self.ser.read(1)   # ← blocking, bla in_waiting check
            if b:
                self.log.emit(f"[RX RAW]: {b.hex()}", TEXT_DIM)
                if b == expected:
                    return True
                if b == ERR:
                    self.log.emit("[ERR] STM32 returned ERROR", RED)
                    return False
        self.log.emit("[ERR] TIMEOUT", RED)
        return False

    def _send(self, data):
        self.ser.write(data)
        self.ser.flush()
        time.sleep(0.01)
        self.log.emit(f"[TX]: {data.hex() if len(data) > 4 else data}", TEXT_DIM)

    def run(self):
        self.log.emit("[FLASH] Waiting erase ACK...", YELLOW)
        if not self._wait_byte(ACK, timeout=10):
            self.log.emit("[FLASH] Erase failed!", RED)
            self.done.emit(False)
            return
        self.log.emit("[FLASH] Erase OK ✓", GREEN)

        # ===== TEST 1: corrupt firmware AFTER signing (integrity) =====
        #self.firmware = bytearray(self.firmware)
        #self.firmware[100] ^= 0xCC
        #self.firmware = bytes(self.firmware)
        # ==============================================================
        total    = len(self.firmware)
        offset   = 0
        chunk_id = 0
        while offset < total:
            chunk      = self.firmware[offset: offset + CHUNK_SIZE]
            chunk_size = len(chunk)

            self._send(chunk_size.to_bytes(2, 'little'))
            if not self._wait_byte(ACK):
                self.done.emit(False)
                return

            self._send(chunk)
            if not self._wait_byte(ACK):
                self.done.emit(False)
                return

            chunk_id += 1
            offset   += chunk_size
            pct = int((offset / total) * 100)
            self.progress.emit(pct)
            self.log.emit(f"[FLASH] Chunk {chunk_id:03d} ✓  ({offset}/{total} bytes)", TEXT_DIM)

        self.log.emit("[FLASH] Sending END marker...", YELLOW)
        self._send(END.to_bytes(2, 'little'))
        if not self._wait_byte(ACK):
            self.done.emit(False)
            return

        self.log.emit("[FLASH] Sending signature (64 bytes)...", YELLOW)
        # ===== TEST 2: corrupt signature =====
        #self.raw_sig = bytearray(self.raw_sig)
        #self.raw_sig[0] ^= 0xFF
        #self.raw_sig = bytes(self.raw_sig)
        self._send(self.raw_sig)
        self.log.emit("[FLASH] Waiting signature verification...", YELLOW)
        if not self._wait_byte(ACK, timeout=10):
            self.log.emit("[FLASH] Signature INVALID — STM32 erased app flash!", RED)
            self.done.emit(False)
            return

        self.log.emit("[FLASH] ✓ Signature VALID — STM32 jumping to app!", GREEN)
        self.done.emit(True)


# ══════════════════════════════════════════════════════════════
#  SYNC WORKER
# ══════════════════════════════════════════════════════════════
class SyncWorker(QThread):
    log    = pyqtSignal(str, str)
    synced = pyqtSignal(bool)

    def __init__(self, ser, cmd_byte, timeout=10):
        super().__init__()
        self.ser      = ser
        self.cmd_byte = cmd_byte
        self.timeout  = timeout

    def run(self):
        self.log.emit(f"[INFO] Syncing with bootloader (cmd={self.cmd_byte})...", YELLOW)
        start = time.time()
        while time.time() - start < self.timeout:
            self.ser.reset_input_buffer()
            self.ser.write(self.cmd_byte)
            self.ser.flush()
            time.sleep(0.2)
            if self.ser.in_waiting:
                b = self.ser.read(1)
                if b == ACK:
                    self.log.emit("[INFO] Bootloader ready! ✓", GREEN)
                    self.synced.emit(True)
                    return
        self.log.emit("[ERR] No response — press RESET and try again", RED)
        self.synced.emit(False)


# ══════════════════════════════════════════════════════════════
#  MAIN WINDOW
# ══════════════════════════════════════════════════════════════
class SIGMAApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.ser             = None
        self.private_key     = None
        self.firmware        = None
        self.raw_sig         = None
        self.sha256_hex      = None
        self.flash_worker    = None
        self.sync_worker     = None
        self.serial_listener = None
        self._pending_cmd    = None

        self.setWindowTitle("SIGMA — Secure Bootloader Interface")
        self.setMinimumSize(1060, 750)
        self.setStyleSheet(STYLE)

        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(10)

        root.addWidget(self._make_header())
        root.addWidget(self._make_conn_bar())

        self.tabs = QTabWidget()
        self.tabs.addTab(self._tab_keys(),    "  Keys")
        self.tabs.addTab(self._tab_flash(),   "  Flash")
        self.tabs.addTab(self._tab_app(),     "  App Control")
        self.tabs.addTab(self._tab_console(), "  Console")
        root.addWidget(self.tabs)

        self.status_label = QLabel("● Disconnected")
        self.status_label.setStyleSheet(f"color:{RED}; font-size:12px; padding:2px 0;")
        root.addWidget(self.status_label)

        self._refresh_ports()
        self._try_autoload_keys()

    # ══════════════════════════════════════════
    #  HEADER
    # ══════════════════════════════════════════
    def _make_logo_pixmap(self, size=60):
        img_path = r"C:\Users\HP\Documents\work_space\secure_flash_end_to_end\images\logo.jpg"
        src = QPixmap(img_path)
        if src.isNull():
            src = QPixmap(size, size)
            src.fill(Qt.red)

        # Scale to size
        src = src.scaled(size, size, Qt.KeepAspectRatioByExpanding, Qt.SmoothTransformation)

        # Create circular mask
        result = QPixmap(size, size)
        result.fill(Qt.transparent)

        painter = QPainter(result)
        painter.setRenderHint(QPainter.Antialiasing)
        painter.setBrush(painter.brush())

        from PyQt5.QtGui import QPainterPath
        path = QPainterPath()
        path.addEllipse(0, 0, size, size)
        painter.setClipPath(path)
        painter.drawPixmap(0, 0, src)
        painter.end()

        return result

    def _make_header(self):
        f = QFrame()
        f.setObjectName("card")
        f.setStyleSheet(f"QFrame#card {{ background-color:#2D2D2D; border:1px solid {BORDER}; border-radius:8px; }}")
        lo = QHBoxLayout(f)
        lo.setContentsMargins(16, 8, 20, 8)
        lo.setSpacing(14)

        logo_lbl = QLabel()
        logo_lbl.setPixmap(self._make_logo_pixmap(60))
        logo_lbl.setFixedSize(60, 60)
        logo_lbl.setScaledContents(True)
        lo.addWidget(logo_lbl)

        txt_col = QVBoxLayout()
        txt_col.setSpacing(2)
        t = QLabel("SIGMA Embedded")
        t.setStyleSheet(f"color:{LOGO}; font-size:26px; font-weight:700; letter-spacing:2px;")
        s = QLabel("Secure Flash in STM32F411 | ECC P-256 + SHA-256")
        s.setStyleSheet(f"color:{TEXT_DIM}; font-size:14px;")
        txt_col.addWidget(t)
        txt_col.addWidget(s)
        lo.addLayout(txt_col)
        lo.addStretch()

        badge = QLabel("EMBEDDED FOR EVERYONE")
        badge.setStyleSheet(f"""
            color: #CC0000;
            font-size: 20px;
            font-weight: 700;
            letter-spacing: 2px;
            border: 1px solid #CC0000;
            border-radius: 4px;
            padding: 4px 10px;
        """)
        lo.addWidget(badge)
        return f

    # ══════════════════════════════════════════
    #  CONNECTION BAR
    # ══════════════════════════════════════════
    def _make_conn_bar(self):
        f = QFrame()
        f.setObjectName("card")
        lo = QHBoxLayout(f)
        lo.setContentsMargins(16, 8, 16, 8)
        lo.setSpacing(8)

        # ── PORT box ──
        port_frame = QFrame()
        port_frame.setStyleSheet(f"""
            QFrame {{
                background-color: {BG_DARK}; 
                border: none;
                border-radius: 6px; 
            }}
        """)
        port_layout = QHBoxLayout(port_frame)
        port_layout.setContentsMargins(8, 2, 6, 2)
        port_layout.setSpacing(8)

        lbl_port = QLabel("Port")
        lbl_port.setStyleSheet(
            "color: white; font-weight: 700; font-size: 13px; background: transparent;"
        )
        port_layout.addWidget(lbl_port)

        self.port_combo = ComboBoxDown()
        self.port_combo.view().window().setWindowFlags(
        Qt.Popup | Qt.FramelessWindowHint | Qt.NoDropShadowWindowHint
        )
        self.port_combo.setObjectName("primary")
        port_layout.addWidget(self.port_combo)
        lo.addWidget(port_frame)

        # ── BAUD box ──
        baud_frame = QFrame()
        baud_frame.setStyleSheet(f"""
            QFrame {{
                background-color: {BG_DARK}; 
                border: none;
                border-radius: 6px; 
            }}
        """)
        baud_layout = QHBoxLayout(baud_frame)
        baud_layout.setContentsMargins(8, 2, 6, 2)
        baud_layout.setSpacing(8)

        lbl_baud = QLabel("Baud")
        lbl_baud.setStyleSheet(
            "color: white; font-weight: 700; font-size: 13px; background: transparent;"
        )
        baud_layout.addWidget(lbl_baud)

        self.baud_combo = ComboBoxDown()
        self.baud_combo.addItems(["9600", "19200", "38400", "57600", "115200", "230400", "460800"])
        self.baud_combo.setCurrentText("115200")
        self.baud_combo.view().window().setWindowFlags(
        Qt.Popup | Qt.FramelessWindowHint | Qt.NoDropShadowWindowHint
        )
        self.baud_combo.setObjectName("primary")
        baud_layout.addWidget(self.baud_combo)
        lo.addWidget(baud_frame)

        # ── Connect button ──
        self.conn_btn = QPushButton("Connect")
        self.conn_btn.setObjectName("primary")
        self.conn_btn.setFixedWidth(110)
        self.conn_btn.setFixedHeight(30)
        self.conn_btn.clicked.connect(self._toggle_connect)
        lo.addWidget(self.conn_btn,alignment=Qt.AlignVCenter)

        lo.addStretch()

        self.conn_dot = QLabel("●")
        self.conn_dot.setStyleSheet(f"color:{RED}; font-size:20px;")
        lo.addWidget(self.conn_dot)
        return f

    # ══════════════════════════════════════════
    #  TAB: KEYS
    # ══════════════════════════════════════════
    def _tab_keys(self):
        w = QWidget()
        lo = QVBoxLayout(w)
        lo.setContentsMargins(20, 20, 20, 20)
        lo.setSpacing(14)

        grp = QGroupBox("Key Actions")
        alo = QHBoxLayout(grp)

        b_gen = QPushButton("Generate New Keys")
        b_gen.setObjectName("primary")
        b_gen.clicked.connect(self._generate_keys)

        b_pub = QPushButton("Show Public Key")
        b_pub.setObjectName("primary")
        b_pub.clicked.connect(self._show_public_key)

        b_priv = QPushButton("Show Private Key")
        b_priv.setObjectName("warning")
        b_priv.clicked.connect(self._show_private_key)

        for b in [b_gen, b_pub, b_priv]:
            alo.addWidget(b)
        alo.addStretch()
        lo.addWidget(grp)

        self.key_status = QLabel("No keys loaded")
        self.key_status.setStyleSheet(f"color:{YELLOW}; font-weight:600;")
        lo.addWidget(self.key_status)

        grp3 = QGroupBox("Public Key — C Array  (copy → paste into SIGMA_ECC_ECDSA.h)")
        glo3 = QVBoxLayout(grp3)
        self.pub_display = QTextEdit()
        self.pub_display.setReadOnly(True)
        self.pub_display.setFixedHeight(170)
        self.pub_display.setPlaceholderText("// generate or show keys to see C array...")
        glo3.addWidget(self.pub_display)
        btn_row = QHBoxLayout()
        b_copy = QPushButton("Copy C Array")
        b_copy.setFixedWidth(150)
        b_copy.clicked.connect(lambda: QApplication.clipboard().setText(self.pub_display.toPlainText()))
        b_clear_pub = QPushButton("Clear")
        b_clear_pub.setFixedWidth(80)
        b_clear_pub.clicked.connect(self.pub_display.clear)
        btn_row.addStretch()
        btn_row.addWidget(b_clear_pub)
        btn_row.addWidget(b_copy)
        glo3.addLayout(btn_row)
        lo.addWidget(grp3)

        grp4 = QGroupBox("Private Key")
        glo4 = QVBoxLayout(grp4)
        self.priv_display = QTextEdit()
        self.priv_display.setReadOnly(True)
        self.priv_display.setFixedHeight(120)
        self.priv_display.setPlaceholderText("// click 'Show Private Key' to display...")
        glo4.addWidget(self.priv_display)
        b_clear_priv = QPushButton("Clear")
        b_clear_priv.setFixedWidth(80)
        b_clear_priv.clicked.connect(self.priv_display.clear)
        glo4.addWidget(b_clear_priv, alignment=Qt.AlignRight)
        lo.addWidget(grp4)

        lo.addStretch()
        return w

    # ══════════════════════════════════════════
    #  TAB: FLASH
    # ══════════════════════════════════════════
    def _tab_flash(self):
        w = QWidget()
        lo = QVBoxLayout(w)
        lo.setContentsMargins(20, 20, 20, 20)
        lo.setSpacing(14)

        grp = QGroupBox("Firmware (.bin)")
        flo = QHBoxLayout(grp)
        self.fw_path = QLineEdit()
        self.fw_path.setPlaceholderText(r"C:\...\SIGMA_app\Debug\SIGMA_app.bin")
        flo.addWidget(self.fw_path)

        b_browse = QPushButton("Browse")
        b_browse.setFixedWidth(90)
        b_browse.clicked.connect(self._browse_fw)
        flo.addWidget(b_browse)

        b_sign = QPushButton("Sign")
        b_sign.setObjectName("primary")
        b_sign.setFixedWidth(90)
        b_sign.clicked.connect(self._sign_firmware)
        flo.addWidget(b_sign)
        lo.addWidget(grp)

        grp2 = QGroupBox("Signed Bundle Info")
        blo = QGridLayout(grp2)

        blo.addWidget(QLabel("Firmware size:"), 0, 0)
        self.lbl_size = QLabel("—")
        self.lbl_size.setStyleSheet(f"color:{ACCENT};")
        blo.addWidget(self.lbl_size, 0, 1)

        blo.addWidget(QLabel("SHA-256:"), 1, 0)
        self.lbl_sha = QLabel("—")
        self.lbl_sha.setStyleSheet(f"color:{ACCENT}; font-family:monospace; font-size:11px;")
        self.lbl_sha.setTextInteractionFlags(Qt.TextSelectableByMouse)
        blo.addWidget(self.lbl_sha, 1, 1)

        blo.addWidget(QLabel("R:"), 2, 0)
        self.lbl_r = QLabel("—")
        self.lbl_r.setStyleSheet(f"color:{TEXT_DIM}; font-family:monospace; font-size:11px;")
        blo.addWidget(self.lbl_r, 2, 1)

        blo.addWidget(QLabel("S:"), 3, 0)
        self.lbl_s = QLabel("—")
        self.lbl_s.setStyleSheet(f"color:{TEXT_DIM}; font-family:monospace; font-size:11px;")
        blo.addWidget(self.lbl_s, 3, 1)

        blo.addWidget(QLabel("Bundle:"), 4, 0)
        self.lbl_bundle = QLabel("—")
        self.lbl_bundle.setStyleSheet(f"color:{TEXT_DIM};")
        blo.addWidget(self.lbl_bundle, 4, 1)
        lo.addWidget(grp2)

        grp3 = QGroupBox("Flash Control")
        clo = QVBoxLayout(grp3)

        btn_row = QHBoxLayout()
        self.btn_flash = QPushButton("Flash Firmware")
        self.btn_flash.setObjectName("primary")
        self.btn_flash.setFixedHeight(44)
        self.btn_flash.clicked.connect(self._do_flash)
        btn_row.addWidget(self.btn_flash)

        self.btn_jump = QPushButton("Jump to App")
        self.btn_jump.setObjectName("primary")
        self.btn_jump.setFixedHeight(44)
        self.btn_jump.clicked.connect(self._do_jump)
        btn_row.addWidget(self.btn_jump)
        btn_row.addStretch()
        clo.addLayout(btn_row)

        self.flash_bar = QProgressBar()
        self.flash_bar.setValue(0)
        clo.addWidget(self.flash_bar)

        self.flash_lbl = QLabel("Ready")
        self.flash_lbl.setStyleSheet(f"color:{TEXT_DIM}; font-size:12px;")
        clo.addWidget(self.flash_lbl)
        lo.addWidget(grp3)

        lo.addStretch()
        return w

    # ══════════════════════════════════════════
    #  TAB: APP CONTROL
    # ══════════════════════════════════════════
    def _tab_app(self):
        w = QWidget()
        lo = QVBoxLayout(w)
        lo.setContentsMargins(20, 20, 20, 20)
        lo.setSpacing(14)

        grp = QGroupBox("App Commands")
        alo = QHBoxLayout(grp)

        b_led = QPushButton("Toggle LED")
        b_led.setObjectName("primary")
        b_led.setFixedHeight(56)
        b_led.clicked.connect(lambda: self._app_cmd(b'T', "Toggle LED"))

        b_reset = QPushButton("Reset to Bootloader")
        b_reset.setObjectName("primary")
        b_reset.setFixedHeight(56)
        b_reset.clicked.connect(self._app_reset)

        alo.addWidget(b_led)
        alo.addWidget(b_reset)
        alo.addStretch()
        lo.addWidget(grp)

        grp2 = QGroupBox("App Messages (RX)")
        alo2 = QVBoxLayout(grp2)
        self.app_rx = QTextEdit()
        self.app_rx.setReadOnly(True)
        alo2.addWidget(self.app_rx)
        b_clr = QPushButton("Clear")
        b_clr.setFixedWidth(80)
        b_clr.clicked.connect(self.app_rx.clear)
        alo2.addWidget(b_clr, alignment=Qt.AlignRight)
        lo.addWidget(grp2)

        lo.addStretch()
        return w

    # ══════════════════════════════════════════
    #  TAB: CONSOLE
    # ══════════════════════════════════════════
    def _tab_console(self):
        w = QWidget()
        lo = QVBoxLayout(w)
        lo.setContentsMargins(20, 20, 20, 20)
        lo.setSpacing(10)

        self.console = QTextEdit()
        self.console.setReadOnly(True)
        lo.addWidget(self.console)

        blo = QHBoxLayout()
        b_clr = QPushButton("Clear")
        b_clr.setFixedWidth(100)
        b_clr.clicked.connect(self.console.clear)
        blo.addStretch()
        blo.addWidget(b_clr)
        lo.addLayout(blo)
        return w

    # ══════════════════════════════════════════
    #  UTILS
    # ══════════════════════════════════════════
    def _log(self, msg, color=TEXT):
        ts = time.strftime("%H:%M:%S")
        self.console.append(
            f'<span style="color:{TEXT_DIM}">[{ts}]</span> '
            f'<span style="color:{color}">{msg}</span>'
        )
        self.console.moveCursor(QTextCursor.End)

    def _refresh_ports(self):
        self.port_combo.clear()
        if SERIAL_AVAILABLE:
            ports = [p.device for p in serial.tools.list_ports.comports()]
            self.port_combo.addItems(ports or ["(no ports)"])
        else:
            self.port_combo.addItem("pyserial not installed")

    # ══════════════════════════════════════════
    #  CONNECTION
    # ══════════════════════════════════════════
    def _toggle_connect(self):
        if self.ser and self.ser.is_open:
            self._disconnect()
        else:
            self._refresh_ports()
            QApplication.processEvents()
            self._connect()

    def _connect(self):
        port = self.port_combo.currentText()
        baud = int(self.baud_combo.currentText())
        
        
        available = [p.device for p in serial.tools.list_ports.comports()]
        
        if port not in available:
            self._log(f"Port {port} not found! Plug device and refresh.", RED)
            return
        
        # Check ila port reellement kayn
        available = [p.device for p in serial.tools.list_ports.comports()]
        if port not in available:
            self._log(f"Port {port} not found! Plug device and refresh.", RED)
            return
        
        try:
            self.ser = serial.Serial(port, baud, timeout=5)
            self.conn_btn.setText("Disconnect")
            self.conn_dot.setStyleSheet(f"color:{GREEN}; font-size:20px;")
            self.status_label.setText(f"● Connected — {port} @ {baud}")
            self.status_label.setStyleSheet(f"color:{GREEN}; font-size:12px; padding:2px 0;")

            self.serial_listener = SerialListener(self.ser)
            self.serial_listener.received.connect(self._on_serial_rx)
            self.serial_listener.start()
        except Exception as e:
            self._log(f"Connection failed: {e}", RED)

    def _disconnect(self):
        if self.serial_listener:
            self.serial_listener.stop()
            self.serial_listener.wait()
            self.serial_listener = None
        if self.ser and self.ser.is_open:
            self.ser.close()
        self.ser = None
        self.conn_btn.setText("Connect")
        self.conn_dot.setStyleSheet(f"color:{RED}; font-size:20px;")
        self.status_label.setText("● Disconnected")
        self.status_label.setStyleSheet(f"color:{RED}; font-size:12px; padding:2px 0;")
        self._log("Disconnected", RED)

    def _on_serial_rx(self, text):
        self.app_rx.append(f'<span style="color:{GREEN}">[APP RX] {text}</span>')
        self.app_rx.moveCursor(QTextCursor.End)
        self._log(f"[APP RX] {text.strip()}", GREEN)

    # ══════════════════════════════════════════
    #  KEY MANAGEMENT
    # ══════════════════════════════════════════
    def _try_autoload_keys(self):
        if os.path.exists(PRIV_KEY_FILE) and os.path.exists(PUB_KEY_FILE):
            try:
                with open(PRIV_KEY_FILE, "rb") as f:
                    self.private_key = serialization.load_pem_private_key(f.read(), password=None)
                self._log("Keys loaded from existing files", GREEN)
            except Exception:
                pass

    def _generate_keys(self):
        self._log("Generating new ECDSA P-256 keypair...", YELLOW)
        priv = ec.generate_private_key(ec.SECP256R1())
        pub  = priv.public_key()

        with open(PRIV_KEY_FILE, "wb") as f:
            f.write(priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))
        with open(PUB_KEY_FILE, "wb") as f:
            f.write(pub.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))

        self.private_key = priv
        self._log("private_key.pem + public_key.pem saved ✓", GREEN)
        self._log("REFLASH BOOTLOADER with new public key before flashing app!", YELLOW)
        self._update_key_display()

    def _show_public_key(self):
        if not self.private_key:
            self._try_autoload_keys()
        if not self.private_key:
            self._log("No private key found!", RED)
            return
        self._update_key_display()
        self.tabs.setCurrentIndex(0)

    def _show_private_key(self):
        if not self.private_key:
            self._log("No private key loaded!", RED)
            return
        nums     = self.private_key.private_numbers()
        raw      = nums.private_value.to_bytes(32, 'big')
        hex_vals = [f"0x{b:02X}" for b in raw]
        lines    = ["Private Key (32 bytes raw):"]
        for i in range(0, 32, 8):
            lines.append("    " + ", ".join(hex_vals[i:i+8]) + ",")
        self.priv_display.setPlainText("\n".join(lines))
        self.tabs.setCurrentIndex(0)

    def _update_key_display(self):
        if not self.private_key:
            return
        pub      = self.private_key.public_key()
        nums     = pub.public_numbers()
        raw_pub  = nums.x.to_bytes(32, 'big') + nums.y.to_bytes(32, 'big')
        hex_vals = [f"0x{b:02X}" for b in raw_pub]
        lines    = ["static const uint8_t PUBLIC_KEY[64] = {"]
        for i in range(0, 64, 8):
            lines.append("    " + ", ".join(hex_vals[i:i+8]) + ",")
        lines.append("};")
        self.pub_display.setPlainText("\n".join(lines))
        self.key_status.setText("Keys loaded")
        self.key_status.setStyleSheet(f"color:{GREEN}; font-weight:600;")

    # ══════════════════════════════════════════
    #  SIGN FIRMWARE
    # ══════════════════════════════════════════
    def _browse_fw(self):
        path, _ = QFileDialog.getOpenFileName(self, "Select Firmware", "", "Binary (*.bin)")
        if path:
            self.fw_path.setText(path)

    def _sign_firmware(self):
        path = self.fw_path.text().strip()
        if not path or not os.path.exists(path):
            self._log("Firmware file not found!", RED)
            return

        if not self.private_key:
            self._try_autoload_keys()
        if not self.private_key:
            self._log("No private key! Generate or load keys first.", RED)
            return

        with open(path, "rb") as f:
            self.firmware = f.read()

        sha256_digest   = hashlib.sha256(self.firmware).digest()
        self.sha256_hex = sha256_digest.hex()

        output_dir = r"C:\Users\HP\Documents\work_space\secure_flash_end_to_end\output"
        os.makedirs(output_dir, exist_ok=True)
        signed_bin = os.path.join(output_dir, "SIGMA_app_sign.bin")

        if os.path.exists(signed_bin):
            os.remove(signed_bin)

        der_sig      = self.private_key.sign(self.firmware, ec.ECDSA(hashes.SHA256()))
        r, s         = decode_dss_signature(der_sig)
        self.raw_sig = r.to_bytes(32, 'big') + s.to_bytes(32, 'big')

        # ===== TEST 1_1: corrupt firmware AFTER signing =====
        #self.firmware = bytearray(self.firmware)
        #self.firmware[100] ^= 0xFF
        #self.firmware = bytes(self.firmware)
        # ====================================================

        if os.path.exists(signed_bin):
            os.remove(signed_bin)

        with open(signed_bin, "wb") as f:
            f.write(self.firmware)
            f.write(sha256_digest)
            f.write(self.raw_sig)

        bin_size    = len(self.firmware)
        bundle_size = bin_size + BUNDLE_TAIL
        self._log(f"Firmware signed ✓  ({bin_size:,} bytes)", GREEN)
        self._log(f"SHA-256 : {self.sha256_hex}", ACCENT)
        self._log(f"R       : {r:064X}", TEXT_DIM)
        self._log(f"S       : {s:064X}", TEXT_DIM)
        self._log(f"Bundle  : {bin_size}B + {SHA256_SIZE}B + {SIG_SIZE}B = {bundle_size}B  → {signed_bin}", TEXT_DIM)
        self._update_bundle_info(self.raw_sig)

    def _update_bundle_info(self, raw_sig):
        if self.firmware is None:
            return
        r = int.from_bytes(raw_sig[:32], 'big')
        s = int.from_bytes(raw_sig[32:], 'big')
        self.lbl_size.setText(f"{len(self.firmware):,} bytes")
        self.lbl_sha.setText(self.sha256_hex)
        self.lbl_r.setText(f"{r:064X}")
        self.lbl_s.setText(f"{s:064X}")
        self.lbl_bundle.setText(
            f"{len(self.firmware)}B  +  {SHA256_SIZE}B (sha256)  +  {SIG_SIZE}B (sig)"
            f"  =  {len(self.firmware)+BUNDLE_TAIL}B"
        )

    # ══════════════════════════════════════════
    #  FLASH
    # ══════════════════════════════════════════
    def _check_ready(self):
        if not self.ser or not self.ser.is_open:
            self._log("Not connected to serial port!", RED)
            return False
        return True

    def _do_flash(self):
        if not self._check_ready():
            return
        if self.firmware is None or self.raw_sig is None:
            self._log("Sign firmware first!", YELLOW)
            return
        if self.serial_listener:
            self.serial_listener.stop()
            self.serial_listener.wait()
            self.serial_listener = None

        self._pending_cmd = 'flash'
        self.btn_flash.setEnabled(False)
        self.btn_jump.setEnabled(False)
        self.flash_lbl.setText("Syncing...")
        self.flash_lbl.setStyleSheet(f"color:{YELLOW};")

        self.sync_worker = SyncWorker(self.ser, b'F', timeout=10)
        self.sync_worker.log.connect(lambda m, c: self._log(m, c))
        self.sync_worker.synced.connect(self._on_synced)
        self.sync_worker.start()

    def _do_jump(self):
        if not self._check_ready():
            return
        if self.serial_listener:
            self.serial_listener.stop()
            self.serial_listener.wait()
            self.serial_listener = None

        self._pending_cmd = 'jump'
        self.btn_flash.setEnabled(False)
        self.btn_jump.setEnabled(False)
        self.flash_lbl.setText("Syncing...")
        self.flash_lbl.setStyleSheet(f"color:{YELLOW};")

        self.sync_worker = SyncWorker(self.ser, b'J', timeout=10)
        self.sync_worker.log.connect(lambda m, c: self._log(m, c))
        self.sync_worker.synced.connect(self._on_synced)
        self.sync_worker.start()

    def _on_synced(self, ok):
        if not ok:
            self._re_enable_buttons()
            self.flash_lbl.setText("Sync failed — press RESET and retry")
            self.flash_lbl.setStyleSheet(f"color:{RED};")
            return

        if self._pending_cmd == 'flash':
            self._log("[FLASH] Starting flash sequence...", YELLOW)
            self.flash_bar.setValue(0)
            self.flash_lbl.setText("Flashing...")
            self.flash_lbl.setStyleSheet(f"color:{YELLOW};")

            self.flash_worker = FlashWorker(self.ser, self.firmware, self.raw_sig)
            self.flash_worker.log.connect(lambda m, c: self._log(m, c))
            self.flash_worker.progress.connect(self.flash_bar.setValue)
            self.flash_worker.done.connect(self._on_flash_done)
            self.flash_worker.start()

        elif self._pending_cmd == 'jump':
            self._log("[INFO] Jumping to APP...", GREEN)
            self.flash_lbl.setText("Jumped to app ✓")
            self.flash_lbl.setStyleSheet(f"color:{GREEN};")
            self._re_enable_buttons()
            self._start_listener()
            self.tabs.setCurrentIndex(2)

    def _on_flash_done(self, success):
        self._re_enable_buttons()
        if success:
            self.flash_bar.setValue(100)
            self.flash_lbl.setText("Flash complete!")
            self.flash_lbl.setStyleSheet(f"color:{GREEN};")
            self._start_listener()
            self.tabs.setCurrentIndex(2)
        else:
            self.flash_lbl.setText("Flash failed!")
            self.flash_lbl.setStyleSheet(f"color:{RED};")

    def _re_enable_buttons(self):
        self.btn_flash.setEnabled(True)
        self.btn_jump.setEnabled(True)

    def _start_listener(self):
        if not self.serial_listener and self.ser and self.ser.is_open:
            self.serial_listener = SerialListener(self.ser)
            self.serial_listener.received.connect(self._on_serial_rx)
            self.serial_listener.start()

    # ══════════════════════════════════════════
    #  APP CONTROL
    # ══════════════════════════════════════════
    def _app_cmd(self, cmd_byte, label="CMD"):
        if not self._check_ready():
            return
        self.ser.write(cmd_byte)
        self.ser.flush()
        self._log(f"[TX] {label} ({cmd_byte})", ACCENT)
        self.app_rx.append(f'<span style="color:{ACCENT}">[TX] {label}</span>')

    def _app_reset(self):
        if not self._check_ready():
            return
        self._log("[INFO] Sending Reset command (R)...", YELLOW)
        self.ser.write(b'R')
        self.ser.flush()
        self.ser.reset_input_buffer()
        self._log("[INFO] Bootloader ready — switch to Flash tab", GREEN)
        self.tabs.setCurrentIndex(1)

    # ══════════════════════════════════════════
    #  CLOSE
    # ══════════════════════════════════════════
    def closeEvent(self, event):
        if self.serial_listener:
            self.serial_listener.stop()
            self.serial_listener.wait()
        if self.ser and self.ser.is_open:
            self.ser.close()
        event.accept()


# ─────────────────────────── ENTRY POINT ──────────────────────
if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    win = SIGMAApp()
    win.show()
    sys.exit(app.exec_())
