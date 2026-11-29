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
        lines_a = self.view_a.toPlainText().splitlines()
        lines_b = self.view_b.toPlainText().splitlines()

        diff_a = []
        diff_b = []

        total = max(len(lines_a), len(lines_b))

        for i in range(total):

            a = lines_a[i] if i < len(lines_a) else None
            b = lines_b[i] if i < len(lines_b) else None

            if a != b:
                if a is not None:
                    diff_a.append(i)

                if b is not None:
                    diff_b.append(i)

        self.highlight_lines(self.view_a, diff_a)
        self.highlight_lines(self.view_b, diff_b)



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
