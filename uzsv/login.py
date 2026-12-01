# Модуль графической формы входа в АС УЗСВ.
# Обеспечивает ввод учётных данных пользователя и передачу введённых значений для последующей аутентификации.

from PySide6.QtWidgets import (
    QDialog, QFormLayout, QHBoxLayout, QLabel,
    QLineEdit, QMessageBox, QPushButton, QVBoxLayout
)
from PySide6.QtCore import Qt
from uzsv.client import ClientError

class LoginDialog(QDialog):
    def __init__(self, parent, authenticate):
        super().__init__(parent)
        self.authenticate = authenticate
        self.setWindowTitle('АС УЗСВ — Вход в систему')
        self.setFixedWidth(420)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(14)
        # Заголовок формы аутентификации.
        title = QLabel('АС УЗСВ')
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        title.setStyleSheet('font-size: 24px; font-weight: bold;')
        layout.addWidget(title)
        description = QLabel(
            'Автоматизированная система управления защищённым сетевым взаимодействием'
        )
        description.setWordWrap(True)
        description.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(description)
        # Создание полей ввода учётных данных.
        self.username = QLineEdit()
        self.username.setMaxLength(40)
        self.username.setMinimumHeight(32)
        self.username.setPlaceholderText('Введите логин')
        self.password = QLineEdit()
        self.password.setMaxLength(128)
        self.password.setMinimumHeight(32)
        self.password.setPlaceholderText('Введите пароль')
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        form = QFormLayout()
        form.setSpacing(12)
        form.addRow('Логин:', self.username)
        form.addRow('Пароль:', self.password)
        layout.addLayout(form)
        # Кнопки подтверждения и отмены аутентификации.
        buttons_layout = QHBoxLayout()
        buttons_layout.setSpacing(12)
        enter = QPushButton('Войти')
        enter.setMinimumHeight(34)
        enter.setFixedWidth(130)
        enter.setDefault(True)
        enter.clicked.connect(self.check_input)
        cancel = QPushButton('Выход')
        cancel.setMinimumHeight(34)
        cancel.setFixedWidth(130)
        cancel.clicked.connect(self.reject)
        buttons_layout.addStretch()
        buttons_layout.addWidget(enter)
        buttons_layout.addWidget(cancel)
        buttons_layout.addStretch()
        layout.addLayout(buttons_layout)
        # Отдельный индикатор состояния подключения к серверу.
        self.connection_state = QLabel('Состояние сервера не проверено')
        self.connection_state.setWordWrap(True)
        layout.addWidget(self.connection_state)
        self.username.setFocus()

    # Отображение результата диагностики серверной части.
    def set_connection_state(self, message):
        self.connection_state.setText(message)

    # Проверка учётных данных выполняется до закрытия формы.
    def check_input(self):
        username = self.username.text().strip()
        password = self.password.text()
        if not username or not password:
            QMessageBox.warning(
                self,
                'Ошибка входа',
                'Заполните все поля.'
            )
            return
        try:
            self.authenticate(username, password, self)
        except ClientError as exc:
            self.password.clear()
            QMessageBox.warning(
                self,
                'Ошибка входа',
                str(exc)
            )
            self.password.setFocus()
            return
        # Форма закрывается только после успешной аутентификации.
        self.password.clear()
        self.accept()