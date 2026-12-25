# Универсальные компоненты графического интерфейса.
# Реестры, личный кабинет и диалоговые формы ввода данных.

from PySide6.QtCore import Qt, QTimer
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

# Универсальная адаптивная форма отображения реестров.
# Используется для табличных форм всех ролей АС УЗСВ.
class Grid(QDialog):
    # Начальная ширина столбцов в зависимости от назначения отображаемых данных.
    COLUMN_WIDTHS = {
        "id": 55,
        "request_id": 75,
        "username": 145,
        "display_name": 210,
        "owner_name": 190,
        "owner_id": 90,
        "device_id": 90,
        "device_tag": 120,
        "tag": 120,
        "role": 180,
        "active": 120,
        "managed": 115,
        "has_csr": 100,
        "code": 120,
        "name": 210,
        "label": 180,
        "status": 145,
        "state": 145,
        "purpose": 300,
        "owner_ref": 180,
        "gateway": 190,
        "site": 150,
        "tunnel": 200,
        "network": 150,
        "transport": 150,
        "management": 150,
        "serial": 290,
        "cn": 140,
        "members": 100,
        "peers": 90,
        "expires_at": 150,
        "not_after": 180,
        "revoked_at": 180,
        "received_at": 180,
        "created_at": 180,
        "completed_at": 180,
        "at": 180
    }

    # Приоритет выбора столбца, который будет занимать оставшееся свободное пространство таблицы.
    STRETCH_PRIORITY = (
        "purpose",
        "display_name",
        "owner_name",
        "description",
        "details",
        "message",
        "name",
        "label",
        "serial",
        "owner_ref",
        "tunnel",
        "gateway"
    )

    def __init__(self, parent, title, client, path, columns):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.client = client
        self.path = path
        self.columns = columns
        # Создание таблицы и формирование заголовков.
        self.table = QTableWidget(0, len(columns))
        self.table.setHorizontalHeaderLabels(
            [
                display_header(key, label)
                for key, label in columns
            ]
        )
        # Определение столбца с адаптивной шириной.
        keys = [key for key, _ in columns]
        stretch_key = next(
            (
                key for key in self.STRETCH_PRIORITY
                if key in keys
            ),
            keys[-1] if keys else None
        )
        # Определение ширины остальных столбцов.
        fixed_width = sum(
            self.COLUMN_WIDTHS.get(key, 150)
            for key in keys
            if key != stretch_key
        )
        stretch_width = self.COLUMN_WIDTHS.get(
            stretch_key, 220
        )
        # Учет доступной области экрана при выборе начального и минимального размеров окна.
        geometry = self.screen().availableGeometry()
        available_width = max(
            320, geometry.width() - 40
        )
        available_height = max(
            300, geometry.height() - 60
        )
        preferred_width = max(
            720,
            fixed_width + stretch_width + 65
        )
        minimum_width = max(
            480,
            min(920, fixed_width + 150)
        )
        self.setMinimumWidth(
            min(minimum_width, available_width)
        )
        self.resize(
            min(preferred_width, available_width),
            min(470, available_height)
        )
        # Настройка заголовков и размеров столбцов.
        header = self.table.horizontalHeader()
        header.setSectionsMovable(True)
        header.setMinimumSectionSize(45)
        header.setDefaultSectionSize(150)
        header.setStretchLastSection(False)
        for index, key in enumerate(keys):
            if key == stretch_key:
                # Адаптивный столбец заполняет оставшуюся свободную ширину таблицы.
                header.setSectionResizeMode(
                    index,
                    QHeaderView.ResizeMode.Stretch
                )
            else:
                # Для остальных столбцов сохраняется возможность ручного изменения ширины.
                header.setSectionResizeMode(
                    index,
                    QHeaderView.ResizeMode.Interactive
                )
                self.table.setColumnWidth(
                    index,
                    self.COLUMN_WIDTHS.get(key, 150)
                )
        # Разрешение переноса длинного текста.
        self.table.setWordWrap(True)
        # Запрет непосредственного изменения данных
        # пользователем внутри таблицы.
        self.table.setEditTriggers(
            QAbstractItemView.EditTrigger.NoEditTriggers
        )
        # Выбор всей строки при нажатии на ячейку.
        self.table.setSelectionBehavior(
            QAbstractItemView.SelectionBehavior.SelectRows
        )
        # Автоматический пересчет высоты строк после изменения ширины столбцов.
        self._row_timer = QTimer(self)
        self._row_timer.setSingleShot(True)
        self._row_timer.timeout.connect(
            self.table.resizeRowsToContents
        )
        header.sectionResized.connect(
            lambda *_: self._row_timer.start(0)
        )
        # Строка состояния и панель действий.
        self.note = QLabel()
        self.note.setWordWrap(True)
        self.buttons = QHBoxLayout()
        self.add_action("Обновить", self.refresh)
        self.add_action("Закрыть", self.accept)
        # Таблица занимает доступное пространство окна.
        layout = QVBoxLayout(self)
        layout.addWidget(self.table, 1)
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
        # Заполнение таблицы полученными данными.
        for row, item in enumerate(data):
            for col, (key, _) in enumerate(self.columns):
                value = display_value(key, item)
                # Отображение названий ролей.
                if key == "role":
                    value = ROLE_NAMES.get(
                        value,
                        "Неизвестная роль"
                    )
                cell = QTableWidgetItem(
                    str(value if value is not None else "—")
                )
                # Текстовые сведения выравниваются по левому краю для удобства чтения.
                if key in {
                    "username",
                    "display_name",
                    "owner_name",
                    "purpose",
                    "description",
                    "details",
                    "message",
                    "name",
                    "label"
                }:
                    cell.setTextAlignment(
                        Qt.AlignmentFlag.AlignLeft
                        | Qt.AlignmentFlag.AlignVCenter
                    )

                else:
                    cell.setTextAlignment(
                        Qt.AlignmentFlag.AlignCenter
                    )

                # Полное значение ячейки отображается во всплывающей подсказке при наведении.
                cell.setToolTip(cell.text())
                # Сохранение внутреннего идентификатора
                # записи для административных операций.
                cell.setData(
                    Qt.ItemDataRole.UserRole,
                    item.get("id")
                )
                self.table.setItem(row, col, cell)
        # Пересчет высоты строк без изменения выбранной пользователем ширины столбцов.
        self.table.resizeRowsToContents()
        self.note.setText(
            f"Записей {len(data)}"
        )

    # Получение идентификатора выбранной записи.
    def selected(self):
        item = self.table.currentItem()
        if item is None:
            raise ClientError(
                "Сначала выберите строку."
            )
        return item.data(Qt.ItemDataRole.UserRole)

    # Открытие реестра с актуальными данными.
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