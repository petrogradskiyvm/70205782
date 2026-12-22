# Универсальные компоненты графического интерфейса.
# Реестры, личный кабинет и диалоговые формы ввода данных.

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QLabel,
    QLineEdit,
    QHBoxLayout,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QHeaderView,
)
from uzsv.presentation import display_header, display_value
from uzsv.client import ClientError

# Русскоязычные наименования пользовательских ролей.
ROLE_NAMES = {
    "sec": "Администратор ИБ",
    "net": "Сетевой администратор",
    "staff": "Обычный пользователь",
}

# Универсальная форма отображения реестров.
class Grid(QDialog):
    def __init__(self, parent, title, client, path, columns):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(840, 410)
        self.client, self.path, self.columns = client, path, columns
        self.table = QTableWidget(0, len(columns))
        self.table.setHorizontalHeaderLabels(
            [display_header(key, label) for key, label in columns]
        )
        # Настройка ручного изменения ширины и порядка столбцов.
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setSectionsMovable(True)
        header.setMinimumSectionSize(45)
        header.setDefaultSectionSize(150)
        header.setStretchLastSection(False)
        self._columns_initialized = False
        self.table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        self.note = QLabel()
        self.note.setWordWrap(True)
        self.buttons = QHBoxLayout()
        self.add_action("Обновить", self.refresh)
        self.add_action("Закрыть", self.accept)
        layout = QVBoxLayout(self)
        layout.addWidget(self.table)
        layout.addWidget(self.note)
        layout.addLayout(self.buttons)

    # Добавление кнопки для выполнения действия в реестре.
    def add_action(self, label, run):
        button = QPushButton(label)
        button.setMinimumHeight(36)
        button.clicked.connect(run)
        self.buttons.addWidget(button)
        return button

    # Получение и отображение актуальных данных через API.
    def refresh(self):
        self.table.setRowCount(0)
        try:
            data = self.client.call("GET", self.path)
        except ClientError as exc:
            self.note.setText(str(exc))
            return
        self.table.setRowCount(len(data))
        for row, item in enumerate(data):
            for col, (key, _) in enumerate(self.columns):
                value = display_value(key, item)
                if key == "role":
                    value = ROLE_NAMES.get(
                        value, "Неизвестная роль"
                    )
                cell = QTableWidgetItem(
                    str(value if value is not None else "—")
                )
                cell.setTextAlignment(
                    Qt.AlignmentFlag.AlignCenter
                )
                cell.setData(
                    Qt.ItemDataRole.UserRole, item.get("id")
                )
                self.table.setItem(row, col, cell)

        # Сохранение установленных размеров столбцов при повторном обновлении реестра.
        # Определение начальной ширины столбцов по содержимому.
        # При повторном обновлении сохраняются настройки пользователя.
        if not self._columns_initialized:
            self.table.resizeColumnsToContents()
            for col, (key, _) in enumerate(self.columns):
                if key == "id":
                    # Компактное отображение числового идентификатора.
                    self.table.setColumnWidth(col, 55)
                else:
                    # Минимальная начальная ширина для остальных столбцов.
                    width = max(110, self.table.columnWidth(col))
                    self.table.setColumnWidth(col, width)
            self._columns_initialized = True
        self.note.setText(f"Записей {len(data)}")

    # Получение идентификатора выбранной записи.
    def selected(self):
        item = self.table.currentItem()
        if item is None:
            raise ClientError("Сначала выберите строку.")
        return item.data(Qt.ItemDataRole.UserRole)
    def show_grid(self):
        self.refresh()
        return self.exec()

# Форма личного кабинета пользователя.
class Cabinet(QDialog):
    def __init__(self, parent, account):
        super().__init__(parent)
        self.setWindowTitle("Личный кабинет")
        self.resize(460, 190)
        self.setMinimumSize(440, 180)
        form = QFormLayout(self)
        form.setContentsMargins(24, 24, 24, 24)
        form.setHorizontalSpacing(20)
        form.setVerticalSpacing(14)
        role_name = ROLE_NAMES.get(
            account["role"], "Неизвестная роль"
        )
        full_name = QLabel(account["display_name"])
        full_name.setTextFormat(Qt.TextFormat.PlainText)
        full_name.setWordWrap(True)
        username = QLabel(account["username"])
        username.setTextFormat(Qt.TextFormat.PlainText)
        form.addRow("ФИО:", full_name)
        form.addRow("Логин:", username)
        form.addRow("Роль:", QLabel(role_name))
        close = QPushButton("Закрыть")
        close.setMinimumHeight(36)
        close.clicked.connect(self.accept)
        form.addRow(close)

# Универсальная диалоговая форма ввода данных.
class InputDialog(QDialog):
    def __init__(self, parent, title, fields):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.inputs = {}
        form = QFormLayout(self)
        for key, label in fields:
            field = QLineEdit()
            field.setMaxLength(240)
            if key == "password":
                field.setEchoMode(QLineEdit.EchoMode.Password)
            self.inputs[key] = field
            form.addRow(label, field)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok
            | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.button(
            QDialogButtonBox.StandardButton.Ok
        ).setText("ОК")
        buttons.button(
            QDialogButtonBox.StandardButton.Cancel
        ).setText("Отмена")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)

    # Получение данных после подтверждения формы.
    def values(self):
        if self.exec() != QDialog.DialogCode.Accepted:
            return None
        return {
            key: field.text().strip()
            for key, field in self.inputs.items()
        }

# Реестр с возможностью выполнения операций изменения данных.
class EditGrid(Grid):
    def command(
        self, title, method, path,
        fields=(), transform=None, choose=False
    ):
        try:
            row_id = self.selected() if choose else None
            data = (
                InputDialog(self, title, fields).values()
                if fields else {}
            )
            if data is None:
                return
            if transform:
                data = transform(data)
            self.client.call(
                method,
                path.format(id=row_id),
                data
            )
            self.refresh()
        except (ClientError, ValueError) as exc:
            self.note.setText(str(exc))

    # Привязка операции изменения данных к кнопке реестра.
    def register(
        self, label, method, path,
        fields=(), transform=None, choose=False
    ):
        self.add_action(
            label,
            lambda: self.command(
                label, method, path,
                fields, transform, choose
            )
        )

# Преобразование текстового значения в логический тип.
def boolean_field(value):
    values = {"да": True, "нет": False}
    key = value.casefold()
    if key not in values:
        raise ValueError("Введите «да» или «нет».")

    return values[key]