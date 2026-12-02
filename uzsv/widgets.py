# Модуль универсальных компонентов графического интерфейса АС УЗСВ.
# Обеспечивает отображение реестров сетевой инфраструктуры,сведений о текущем пользователе и
# создание форм ввода данных.

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView, QDialog, QDialogButtonBox, QFormLayout,
    QLabel, QLineEdit, QHBoxLayout, QPushButton, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QHeaderView
)
from uzsv.client import ClientError

# Адаптация ролей для отображения в интерфейсе.
ROLE_NAMES = {
    'sec': 'Администратор ИБ',
    'net': 'Сетевой администратор',
    'staff': 'Обычный пользователь'
}

# Одна таблица обслуживает несколько реестров через маршрут и схему полей.
class Grid(QDialog):
    def __init__(self, parent, title, client, path, columns):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(840, 410)
        self.client, self.path, self.columns = client, path, columns
        self.table = QTableWidget(0, len(columns))
        self.table.setHorizontalHeaderLabels(
            [label for _, label in columns]
        )
        # Настройка ширины и возможности изменения размеров столбцов.
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setMinimumSectionSize(150)
        header.setDefaultSectionSize(200)
        header.setStretchLastSection(True)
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
    # Кнопка запуска действия с открытой таблицей и общим API-клиентом.
    # Кнопка запускает действие с открытой таблицей и общим API-клиентом.
    def add_action(self, label, run):
        button = QPushButton(label)
        button.setMinimumHeight(36)
        button.clicked.connect(run)
        self.buttons.addWidget(button)
        return button
    # Попытка обновления преобразует поля ответа API в строки таблицы.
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
                value = item.get(key, "")
                cell = QTableWidgetItem(
                    str(value if value is not None else "—")
                )
                cell.setData(
                    Qt.ItemDataRole.UserRole,
                    item.get("id")
                )
                self.table.setItem(row, col, cell)
        # Ширина столбцов определяется только при первой загрузке, а при нажатии на кнопку "обновить"
        # колонки сохраняют размеры.
        if not self._columns_initialized:
            self.table.resizeColumnsToContents()
            self._columns_initialized = True
        self.note.setText(f"Записей {len(data)}")

    # Возвращение идентификатора выбранной записи для последующего действия.
    def selected(self):
        item = self.table.currentItem()
        if item is None:
            raise ClientError("Сначала выберите строку.")
        return item.data(Qt.ItemDataRole.UserRole)
    # Получение актуальных данных перед открытием окна реестра.
    def show_grid(self):
        self.refresh()
        return self.exec()


# Личный кабинет отображает сведения о текущем пользователе.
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
        # Получение русскоязычного наименования роли.
        role_name = ROLE_NAMES.get(
            account["role"], "Неизвестная роль"
        )
        # Отображение персональных сведений текущего пользователя.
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

# Поля формы создаются по переданной схеме, а результат нужен обработчику.
class InputDialog(QDialog):
    def __init__(self, parent, title, fields):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.inputs = {}
        form = QFormLayout(self)
        for key, label in fields:
            field = QLineEdit()
            field.setMaxLength(240)
            self.inputs[key] = field
            form.addRow(label, field)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok |
            QDialogButtonBox.StandardButton.Cancel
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

    # Получение введенных пользователем значений после подтверждения формы.
    def values(self):
        if self.exec() != QDialog.DialogCode.Accepted:
            return None
        return {
            key: field.text().strip()
            for key, field in self.inputs.items()
        }
