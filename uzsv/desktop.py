# Основной модуль графического интерфейса АС УЗСВ.
# Отвечает за формирование главного окна приложения, размещение элементов управления, навигацию между формами
# и взаимодействие пользователя с функциями системы.

from pathlib import Path
import ssl

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QDialog, QLabel, QMainWindow, QMessageBox,
    QPushButton, QVBoxLayout, QMenuBar, QStatusBar
)
from uzsv.login import LoginDialog
from uzsv.help import HelpDialog
from uzsv.client import ClientError, HttpClient
from uzsv.widgets import Cabinet, Grid, ROLE_NAMES

class Shell(QMainWindow):
    # Инициализация клиента и состояния приложения.
    def __init__(self):
        super().__init__()
        self.setWindowTitle('АС УЗСВ')
        # На стенде HTTPS проверяется по открытому сертификату APP.
        ca = Path.home() / "Desktop" / "UZSV-LAB" / "api.crt"
        trust = ssl.create_default_context(cafile=str(ca)) if ca.is_file() else True
        self.client = HttpClient("https://10.64.30.10", trust)
        # Независимые состояния подключения и аутентификации.
        self.account = None
        self.connection_state = None
        self.auth_state = None
        self.connection_message = 'Состояние сервера не проверено'
    # Основной цикл работы приложения.
    def run(self):
        while True:
            # Отмена входа завершает работу приложения.
            if not self.open_login():
                return
            try:
                self.open_panel()
            finally:
                # Закрытие панели завершает текущий сеанс.
                self.end_session()
    # Открытие формы входа с автоматической диагностикой сервера.
    def open_login(self):
        login = LoginDialog(self, self.authenticate_user)
        self.connection_state = login.connection_state
        # Диагностика запускается после открытия формы входа.
        QTimer.singleShot(0, self.check_api)
        try:
            return login.exec() == QDialog.DialogCode.Accepted
        finally:
            login.password.clear()
            self.connection_state = None
    # Проверка учётных данных и получение профиля пользователя.
    def authenticate_user(self, username, password, parent):
        payload = {
            'username': username,
            'password': password
        }
        try:
            reply = self.client.call('POST', '/v1/login', payload)
            # Полученный токен используется для запросов текущего сеанса.
            self.client.token = reply['token']
            self.account = self.client.call('GET', '/v1/me')
            self.update_connection_state('Сервер доступен')
        except Exception:
            # При невозможности получить профиль выданный сеанс закрывается.
            self.end_session(parent)
            raise
        finally:
            payload.clear()
    # Отображение панели управления аутентифицированного пользователя.
    def open_panel(self):
        window = QDialog(self)
        role = self.account['role']
        # Размер рабочей панели определяется доступными функциями пользователя.
        if role == 'staff':
            window.setWindowTitle('Панель пользователя')
            window.resize(520, 230)
            window.setMinimumSize(480, 220)
        else:
            window.setWindowTitle('Панель администратора')
            window.resize(640, 380)
            window.setMinimumSize(520, 340)
        layout = QVBoxLayout(window)
        layout.setContentsMargins(20, 20, 20, 12)
        layout.setSpacing(12)
        role_name = ROLE_NAMES.get(role, 'Неизвестная роль')
        # Формирование меню рабочей панели.
        menu = QMenuBar(window)
        layout.setMenuBar(menu)
        session_menu = menu.addMenu('Сеанс')
        session_menu.addAction(
            'Завершить сеанс',
            window.accept
        )
        # Ручная диагностика предназначена для административных ролей.
        if role in ('sec', 'net'):
            diagnostics = menu.addMenu('Диагностика')
            diagnostics.addAction(
                'Проверить работоспособность API',
                self.check_api
            )
        help_menu = menu.addMenu('Справка')
        help_menu.addAction(
            'О программе',
            lambda: HelpDialog(window).exec()
        )
        # Основная область рабочей панели.
        title = QLabel(
            'Управление защищённым сетевым взаимодействием'
        )
        title.setWordWrap(True)
        title.setStyleSheet('font-size: 16px; font-weight: bold;')
        layout.addWidget(title)
        layout.addWidget(
            QLabel(f'Текущая роль: {role_name}')
        )
        # Личный кабинет доступен всем аутентифицированным пользователям.
        self.add_panel_button(
            layout,
            'Личный кабинет',
            lambda: Cabinet(window, self.account).exec()
        )
        # Реестры сетевой инфраструктуры доступны администраторам.
        if role in ('sec', 'net'):
            self.add_inventory_actions(window, layout)
        layout.addStretch()
        # Кнопка завершения пользовательского сеанса.
        leave = QPushButton('Завершить сеанс')
        leave.setMinimumHeight(36)
        leave.clicked.connect(window.accept)
        layout.addWidget(leave)
        # Независимое отображение состояния сервера и текущего пользователя.
        status_bar = QStatusBar(window)
        status_bar.setSizeGripEnabled(False)
        self.connection_state = QLabel(self.connection_message)
        self.auth_state = QLabel(
            f'{self.account["display_name"]} · '
            f'{self.account["username"]}'
        )
        status_bar.addWidget(self.connection_state, 1)
        status_bar.addPermanentWidget(self.auth_state)
        layout.addWidget(status_bar)
        try:
            window.exec()
        finally:
            self.connection_state = None
            self.auth_state = None

    # Кнопки панели используют единый способ подключения обработчиков Qt.
    def add_panel_button(self, layout, text, action):
        button = QPushButton(text)
        button.setMinimumHeight(36)
        button.clicked.connect(action)
        layout.addWidget(button)

    # Для каждой кнопки фиксируется собственный набор параметров реестра.
    def add_inventory_actions(self, parent, layout):
        for title, path, columns in (
            (
                'Площадки',
                'sites',
                (
                    ('code', 'Код'),
                    ('name', 'Наименование')
                )
            ),
            (
                'Шлюзы',
                'gateways',
                (
                    ('code', 'Узел'),
                    ('transport', 'WAN'),
                    ('management', 'Управление')
                )
            ),
            (
                'Сегменты',
                'segments',
                (
                    ('site', 'Площадка'),
                    ('label', 'Сегмент'),
                    ('network', 'Сеть')
                )
            ),
            (
                'VPN-подключения',
                'monitor',
                (
                    ('gateway', 'Узел'),
                    ('tunnel', 'Контур'),
                    ('state', 'Состояние'),
                    ('peers', 'Сеансы'),
                    ('received_at', 'Последняя запись')
                )
            ),
        ):
            def show(
                _checked=False,
                title=title,
                path=path,
                columns=columns
            ):
                Grid(
                    parent,
                    title,
                    self.client,
                    f'/v1/{path}',
                    columns
                ).show_grid()
            self.add_panel_button(layout, title, show)

    # Завершение серверного сеанса и очистка состояния клиента.
    def end_session(self, parent=None):
        try:
            if self.client.token:
                self.client.call('POST', '/v1/logout')
        except ClientError as exc:
            QMessageBox.warning(
                parent if parent is not None else self,
                'Ошибка завершения сеанса',
                'Сервер не подтвердил завершение сеанса.\n'
                f'{exc}'
            )
        finally:
            self.client.token = None
            self.account = None
    # Обновление индикатора состояния подключения к серверу.
    def update_connection_state(self, message):
        self.connection_message = message
        if self.connection_state is not None:
            self.connection_state.setText(message)
    # Диагностика работоспособности API и готовности PostgreSQL.
    def check_api(self):
        try:
            reply = self.client.call('GET', '/health/live')
            if reply.get('status') != 'live':
                self.update_connection_state(
                    'Некорректный ответ API'
                )
                return
        except ClientError:
            self.update_connection_state('Сервер недоступен')
            return
        try:
            reply = self.client.call('GET', '/health/ready')
            if reply.get('status') == 'ready':
                self.update_connection_state(
                    'API и база данных доступны'
                )
            else:
                self.update_connection_state(
                    'База данных не готова'
                )
        except ClientError:
            self.update_connection_state(
                'API доступен, готовность БД не подтверждена'
            )