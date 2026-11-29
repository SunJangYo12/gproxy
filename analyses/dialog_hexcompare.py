from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QHBoxLayout, QPlainTextEdit, QPushButton,
    QLabel, QSplitter, QFileDialog,
    QToolButton, QStyle, QTextEdit
)
from PySide6.QtCore import Qt, QSize
from PySide6.QtGui import (
    QFont, QIcon, QTextCursor,
    QTextCharFormat, QColor, QTextFormat
)
import os
import re

class HexCompareWindow(QMainWindow):
    def __init__(self):
        super().__init__()

        self.setWindowTitle("Gproxy - Hex Compare")
        self.resize(700, 450)

        self.curr = 0
        self.bcurr = 0
        self.full_path = "/dev/shm/outbuffer"

        central = QWidget()
        layout = QVBoxLayout(central)

        # Splitter
        splitter = QSplitter(Qt.Horizontal)

        # Panel A
        panel_a = QWidget()
        layout_a = QVBoxLayout(panel_a)
        layout_a.setContentsMargins(2, 2, 2, 2)

        self.label_a = QLabel("View A")
        self.view_a = self.create_view()

        self.btn_a = QToolButton()
        self.btn_a.setIcon(QIcon.fromTheme("go-previous"))
        self.btn_a.setIconSize(QSize(20,20))
        self.btn_a.setToolTip("History backward")
        self.btn_a.clicked.connect(self.open_aprev)

        self.btn_a1 = QToolButton()
        self.btn_a1.setIcon(QIcon.fromTheme("go-next"))
        self.btn_a1.setIconSize(QSize(20,20))
        self.btn_a1.setToolTip("History forward")
        self.btn_a1.clicked.connect(self.open_anext)

        btna_layout = QHBoxLayout()
        btna_layout.addWidget(self.btn_a)
        btna_layout.addWidget(self.btn_a1)

        layout_a.addWidget(self.label_a)
        layout_a.addWidget(self.view_a)
        layout_a.addLayout(btna_layout)


        # Panel B
        panel_b = QWidget()
        layout_b = QVBoxLayout(panel_b)
        layout_b.setContentsMargins(2, 2, 2, 2)

        self.label_b = QLabel("View B")
        self.view_b = self.create_view()

        self.btn_b = QToolButton()
        self.btn_b.setIcon(QIcon.fromTheme("go-previous"))
        self.btn_b.setIconSize(QSize(20,20))
        self.btn_b.setToolTip("History backward")
        self.btn_b.clicked.connect(self.open_bprev)

        self.btn_b1 = QToolButton()
        self.btn_b1.setIcon(QIcon.fromTheme("go-next"))
        self.btn_b1.setIconSize(QSize(20,20))
        self.btn_b1.setToolTip("History forward")
        self.btn_b1.clicked.connect(self.open_bnext)

        btnb_layout = QHBoxLayout()
        btnb_layout.addWidget(self.btn_b)
        btnb_layout.addWidget(self.btn_b1)

        layout_b.addWidget(self.label_b)
        layout_b.addWidget(self.view_b)
        layout_b.addLayout(btnb_layout)

        # cek perubahan text
        self.view_a.textChanged.connect(self.compare_views)
        self.view_b.textChanged.connect(self.compare_views)

        # Gabung
        splitter.addWidget(panel_a)
        splitter.addWidget(panel_b)
        splitter.setSizes([550, 550])

        # Swap
        btn_swap = QPushButton("Swap")
        btn_swap.clicked.connect(self.swap)

        #layout.addWidget(btn_swap)
        layout.addWidget(splitter)

        self.setCentralWidget(central)

    def parse_hex_dump(self, view):
        result = {}

        lines = view.toPlainText().splitlines()
        line_start = 0

        for line in lines:

            match = re.match(
                r"^\s*0x([0-9a-fA-F]+):\s*(.*?)\s*\|",
                line
            )

            if not match:
                line_start += len(line) + 1
                continue

            offset = int(match.group(1), 16)
            hex_text = match.group(2)

            # Ambil semua byte dari bagian hex
            tokens = re.findall(
                r"[0-9a-fA-F]{4}|[0-9a-fA-F]{2}",
                hex_text
            )

            byte_positions = []
            current = offset

            for token in tokens:
                for i in range(0, len(token), 2):
                    pos = line_start + match.start(2) + \
                          match.group(2).find(token) + i

                    byte_positions.append(
                        (current, int(token[i:i+2], 16), pos)
                    )

                    current += 1

            result[offset] = byte_positions

            line_start += len(line) + 1

        return result


    def highlight_bytes(self, view, positions):
        selections = []

        fmt = QTextCharFormat()
        fmt.setBackground(QColor("#ff7777"))
        fmt.setForeground(QColor("#000000"))

        for pos in positions:
            cursor = QTextCursor(view.document())

            cursor.setPosition(pos)
            cursor.setPosition(
                pos + 2,
                QTextCursor.KeepAnchor
            )

            selection = QTextEdit.ExtraSelection()
            selection.cursor = cursor
            selection.format = fmt

            selections.append(selection)

        view.setExtraSelections(selections)


    def highlight_lines(self, view, indexes):
        selections = []

        fmt = QTextCharFormat()
        fmt.setBackground(QColor("#ffb3b3"))

        for index in indexes:
            block = view.document().findBlockByNumber(index)

            if not block.isValid():
                continue

            selection = QTextEdit.ExtraSelection()
            selection.cursor = QTextCursor(block)
            selection.format = fmt
            selection.format.setProperty(
                QTextFormat.FullWidthSelection, True
            )

            selections.append(selection)

        view.setExtraSelections(selections)


    def compare_views(self):

        data_a = self.parse_hex_dump(self.view_a)
        data_b = self.parse_hex_dump(self.view_b)

        diff_a = []
        diff_b = []

        # Bandingkan baris berdasarkan offset
        offsets = set(data_a) | set(data_b)

        for offset in offsets:

            line_a = data_a.get(offset, [])
            line_b = data_b.get(offset, [])

            bytes_a = {x[0]: x for x in line_a}
            bytes_b = {x[0]: x for x in line_b}

            positions = set(bytes_a) | set(bytes_b)

            for pos in positions:

                a = bytes_a.get(pos)
                b = bytes_b.get(pos)

                if a is None:
                    diff_b.append(b[2])
                    continue

                if b is None:
                    diff_a.append(a[2])
                    continue

                if a[1] != b[1]:
                    diff_a.append(a[2])
                    diff_b.append(b[2])

        self.highlight_bytes(self.view_a, diff_a)
        self.highlight_bytes(self.view_b, diff_b)

    def create_view(self):
        view = QPlainTextEdit()
        view.setReadOnly(False)
        view.setLineWrapMode(QPlainTextEdit.NoWrap)
        view.setFont(QFont("Monospace", 8))
        return view

    # a action
    def open_aprev(self):
        self.curr = max(0, self.curr - 1)

        files = os.listdir(self.full_path)
        files_urut = sorted(files)

        total = len(files_urut)-1
        title = files_urut[self.curr]

        self.label_a.setText(f"[{self.curr}/{total}]  {title}")

        with open(self.full_path+"/"+title, "r", errors="replace") as f:
            content = f.read()
        self.view_a.setPlainText(content)

    def open_anext(self):
        files = os.listdir(self.full_path)
        files_urut = sorted(files)

        total = len(files_urut)-1
        self.curr = min(total, self.curr+1)

        title = files_urut[self.curr]
        self.label_a.setText(f"[{self.curr}/{total}]  {title}")

        with open(self.full_path+"/"+title, "r", errors="replace") as f:
            content = f.read()
        self.view_a.setPlainText(content)

    # b action
    def open_bprev(self):
        self.bcurr = max(0, self.bcurr - 1)

        files = os.listdir(self.full_path)
        files_urut = sorted(files)

        total = len(files_urut)-1
        title = files_urut[self.bcurr]

        self.label_b.setText(f"[{self.bcurr}/{total}]  {title}")

        with open(self.full_path+"/"+title, "r", errors="replace") as f:
            content = f.read()
        self.view_b.setPlainText(content)

    def open_bnext(self):
        files = os.listdir(self.full_path)
        files_urut = sorted(files)

        total = len(files_urut)-1
        self.bcurr = min(total, self.bcurr+1)

        title = files_urut[self.bcurr]
        self.label_b.setText(f"[{self.bcurr}/{total}]  {title}")

        with open(self.full_path+"/"+title, "r", errors="replace") as f:
            content = f.read()
        self.view_b.setPlainText(content)


    def swap(self):
        a = self.view_a.toPlainText()
        b = self.view_b.toPlainText()

        self.view_a.setPlainText(b)
        self.view_b.setPlainText(a)

        self.path_a, self.path_b = self.path_b, self.path_a

        self.label_a.setText(
            "A: " + os.path.basename(self.path_a)
            if self.path_a else "View A"
        )

        self.label_b.setText(
            "B: " + os.path.basename(self.path_b)
            if self.path_b else "View B"
        )
