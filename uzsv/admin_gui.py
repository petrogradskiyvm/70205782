# Графические формы управления учетными записями и группами доступа.

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
)
from uzsv.client import ClientError
from uzsv.widgets import EditGrid, ROLE_NAMES, boolean_field

# Форма создания и редактирования учетной записи.
class AccountDialog(QDialog):
    def __init__(self, parent, account=None):
        super().__init__(parent)
        self.account = account
        self.payload = None
        self.setWindowTitle(
            "Новая учетная запись"
            if account is None
            else "Изменение записи"
        )
        self.setMinimumWidth(440)
        form = QFormLayout(self)
        self.full_name = QLineEdit(
            account["display_name"] if account else ""
        )
        self.full_name.setMaxLength(100)
        form.addRow("ФИО", self.full_name)

        # Поля создания новой учетной записи.
        if account is None:
            self.username = QLineEdit()
            self.username.setMaxLength(40)
            self.role = QComboBox()
            for code in ("staff", "net", "sec"):
                self.role.addItem(ROLE_NAMES[code], code)
            form.addRow("Логин", self.username)
            form.addRow("Роль", self.role)
            self.password = QLineEdit()
            self.confirm = QLineEdit()
            for field in (self.password, self.confirm):
                field.setEchoMode(QLineEdit.EchoMode.Password)
                field.setMaxLength(128)
            form.addRow("Пароль (от 8 символов)", self.password)
            form.addRow("Повтор пароля", self.confirm)

        # Поля изменения существующей учетной записи.
        else:
            form.addRow(
                "Роль",
                QLabel(ROLE_NAMES[account["role"]])
            )
            self.active = QCheckBox(
                "Учетная запись активна"
            )
            self.active.setChecked(account["active"])
            form.addRow(self.active)
        apply = QPushButton(
            "Создать" if account is None else "Сохранить"
        )
        cancel = QPushButton("Отмена")
        for button in (apply, cancel):
            button.setMinimumHeight(36)

        apply.clicked.connect(self.validate_input)
        cancel.clicked.connect(self.reject)
        actions = QHBoxLayout()
        actions.addWidget(apply)
        actions.addWidget(cancel)
        form.addRow(actions)

    # Проверка заполнения полей и подготовка данных для API.
    def validate_input(self):
        full_name = self.full_name.text().strip()
        if len(full_name) < 2:
            QMessageBox.warning(
                self,
                "ФИО",
                "Введите ФИО пользователя."
            )
            return
        if self.account is None:
            password = self.password.text()
            username = self.username.text().strip()
            if (
                not username
                or len(password) < 8
                or password != self.confirm.text()
            ):
                QMessageBox.warning(
                    self,
                    "Учетная запись",
                    "Проверьте логин, длину и совпадение паролей."
                )
                return
            self.payload = {
                "username": username,
                "display_name": full_name,
                "role": self.role.currentData(),
                "password": password,
            }
        else:
            active = self.active.isChecked()
            # Подтверждение блокирования учетной записи.
            if self.account["active"] and not active:
                answer = QMessageBox.question(
                    self,
                    "Отключение записи",
                    "Отключить выбранную запись "
                    "и завершить ее сеансы?",
                    QMessageBox.StandardButton.Yes
                    | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if answer != QMessageBox.StandardButton.Yes:
                    return
            self.payload = {
                "display_name": full_name,
                "active": active,
                "expected_active": self.account["active"],
                "expected_display_name": self.account["display_name"],
            }
        self.accept()

    # Передача результата и очистка полей пароля.
    def values(self):
        try:
            if self.exec() == QDialog.DialogCode.Accepted:
                return self.payload
            return None
        finally:
            self.payload = None
            if self.account is None:
                self.password.clear()
                self.confirm.clear()
            self.deleteLater()


# Реестр пользователей и операции управления записями.
def users_gui(parent, client, role):
    path = "/v1/users"
    form = EditGrid(
        parent, "Пользователи", client, path,
        (
            ("id", "ID"),
            ("username", "Логин"),
            ("display_name", "ФИО"),
            ("role", "Роль"),
            ("active", "Активность"),
        )
    )
    def change(create=False):
        data = None
        try:
            account = None
            target = path
            if not create:
                uid = form.selected()
                # Получение актуального состояния выбранной записи.
                account = next(
                    (
                        row for row in client.call("GET", path)
                        if row["id"] == uid
                    ),
                    None,
                )
                if account is None:
                    raise ClientError(
                        "Учетная запись не найдена."
                    )
                target = f"{path}/{uid}"
            data = AccountDialog(form, account).values()
            if data is not None:
                client.call(
                    "POST" if create else "PUT",
                    target,
                    data
                )
                form.refresh()
        except ClientError as exc:
            form.note.setText(str(exc))
        finally:
            if data is not None:
                data.clear()
    # Изменение учетных записей доступно администратору ИБ.
    if role == "sec":
        form.add_action(
            "Создать учетную запись",
            lambda: change(True)
        )
        form.add_action(
            "Изменить учетную запись",
            change
        )
    return form.show_grid()

# Реестр групп и операции управления членством.
def groups_gui(parent, client, role):
    form = EditGrid(
        parent, "Группы", client, "/v1/groups",
        (
            ("id", "ID"),
            ("code", "Код"),
            ("name", "Название"),
            ("members", "Участников"),
        )
    )
    if role == "sec":
        form.register(
            "Новая группа",
            "POST",
            "/v1/groups",
            (
                ("code", "Код"),
                ("name", "Название"),
            )
        )
        form.register(
            "Редактировать название",
            "PUT",
            "/v1/groups/{id}",
            (("name", "Название"),),
            choose=True,
        )
        # Преобразование полей формы изменения членства.
        def member(data):
            return {
                "user_id": int(data["user_id"]),
                "enabled": boolean_field(data["enabled"]),
            }
        form.register(
            "Изменить членство",
            "PUT",
            "/v1/groups/{id}/members",
            (
                ("user_id", "ID сотрудника"),
                ("enabled", "Добавить? да/нет"),
            ),
            member,
            True,
        )
    return form.show_grid()