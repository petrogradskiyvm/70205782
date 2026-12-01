# Основной модуль графического интерфейса АС УЗСВ.
# Отвечает за формирование главного окна приложения, размещение элементов управления, навигацию между формами
# и взаимодействие пользователя с функциями системы.

from pathlib import Path
import ssl

from PySide6.QtWidgets import (
    QDialog, QLabel, QMainWindow, QMessageBox,
    QPushButton, QVBoxLayout, QWidget
)

from uzsv.login import LoginDialog
from uzsv.help import HelpDialog
from uzsv.client import ClientError, HttpClient

class Shell(QMainWindow):
    # Размещение в главном окне элементов навигации и строки состояния.
    def __init__(self):
        super().__init__()
        self.setWindowTitle('АС УЗСВ')
        # Установка начального и минимального размеров главного окна.
        self.resize(460, 220)
        self.setMinimumSize(460, 220)
        central = QWidget()
        layout = QVBoxLayout(central)
        # Настройка внутренних отступов и расстояния между элементами.
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)
        layout.addWidget(QLabel('Управление защищенным сетевым взаимодействием'))
        self.state = QLabel('Стенд не подключен')
        self.state.setWordWrap(True)
        layout.addWidget(self.state)
        # На стенде HTTPS проверяется по открытому сертификату APP.
        ca = Path.home() / "Desktop" / "UZSV-LAB" / "api.crt"
        trust = ssl.create_default_context(cafile=str(ca)) if ca.is_file() else True
        self.client = HttpClient("https://10.64.30.10", trust)
        self.account = None
        # Создание кнопки проверки работоспособности серверного API.
        probe = QPushButton('Проверить работоспособность API')
        probe.setMinimumHeight(36)
        probe.clicked.connect(self.check_api)
        layout.addWidget(probe)
        # Создание кнопки открытия формы аутентификации.
        enter = QPushButton('Вход')
        enter.setMinimumHeight(36)
        enter.clicked.connect(self.open_login)
        layout.addWidget(enter)
        layout.addStretch()
        self.setCentralWidget(central)
        # Открытие информационной справки из главного окна приложения.
        self.menuBar().addAction(
            'Информационная справка',
            lambda: HelpDialog(self).exec()
        )
    # Отображение панели управления аутентифицированного пользователя.
    def open_panel(self):
        window = QDialog(self)
        window.setWindowTitle('Панель управления')
        layout = QVBoxLayout(window)
        layout.addWidget(QLabel(f'Текущая роль: {self.account["role"]}'))
        window.exec()
    # Обработка введенных учетных данных и аутентификация через серверный API.
    # Обработка введённых учётных данных и аутентификация через серверный API.
    def open_login(self):
        login = LoginDialog(self)
        # Повторное отображение формы до успешного входа или отмены аутентификации пользователем.
        while True:
            if login.exec() != QDialog.DialogCode.Accepted:
                login.password.clear()
                return
            payload = {
                "username": login.username.text().strip(),
                "password": login.password.text()
            }
            try:
                reply = self.client.call("POST", "/v1/login", payload)
                # После входа токен используется для получения профиля.
                self.client.token = reply["token"]
                self.account = self.client.call("GET", "/v1/me")
                self.state.setText(
                    f'Вы вошли как {self.account["display_name"]}'
                )
                self.open_panel()
                return
            except ClientError as exc:
                # Отображение ошибки аутентификации.
                QMessageBox.warning(
                    login,
                    "Ошибка входа",
                    str(exc)
                )
            finally:
                # Очистка пароля без удаления введённого логина.
                login.password.clear()
                payload.clear()
                # Завершение серверного сеанса при наличии токена.
                if self.client.token:
                    try:
                        self.client.call("POST", "/v1/logout")
                    except ClientError as exc:
                        self.state.setText(str(exc))
                    self.client.token = None
                self.account = None
            # Установка курсора в поле пароля для повторного ввода.
            login.password.setFocus()
    # Пробный запрос для проверки доступности серверного API.
    def check_api(self):
        try:
            reply = self.client.call('GET', '/health/live')
            self.state.setText(
                'API доступен' if reply['status'] == 'live' else 'Проверьте API'
            )
        except ClientError as exc:
            self.state.setText(str(exc))