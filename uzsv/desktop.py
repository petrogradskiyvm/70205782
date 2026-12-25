# Основной модуль графического интерфейса АС УЗСВ.
# Отвечает за формирование главного окна приложения,
# размещение элементов управления, навигацию между формами
# и взаимодействие пользователя с функциями системы.

from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import (
    QDialog, QLabel, QMainWindow, QMessageBox,
    QPushButton, QVBoxLayout, QMenuBar, QStatusBar
)
from uzsv.login import LoginDialog
from uzsv.help import HelpDialog
from uzsv.client import ClientError, HttpClient, InvalidResponse
from uzsv.config import ISSUE_URL, MGMT_URL, api_trust
from uzsv.demo import DemoClient
from uzsv.vpn import SimulatedVpn, WindowsVpn
from uzsv.vpn_gui import VpnDialog
from uzsv.widgets import Cabinet, Grid, ROLE_NAMES
from uzsv.admin_gui import groups_gui, users_gui
from uzsv.access_gui import credentials_gui, devices_gui, requests_gui
from uzsv.policy_gui import policies_gui, jobs_gui

class Shell(QMainWindow):
    # Инициализация клиента и состояния приложения.
    def __init__(self, demo=False, issue=False):
        super().__init__()
        # Запрет одновременного выбора несовместимых режимов.
        if demo and issue:
            raise ValueError("Выберите только один режим")
        # Сохранение выбранного режима работы приложения.
        self.demo = demo
        self.issue = issue
        # Контроллер текущего VPN-подключения.
        self.vpn = None
        # Признак неподтвержденного завершения VPN-сеанса.
        self.vpn_cleanup_failed = False
        # Формирование наименования текущего режима работы.
        self.mode = (
            "Демонстрационный режим"
            if demo
            else "Стенд · выдача"
            if issue
            else "Стенд · управление"
        )
        self.setWindowTitle(f"АС УЗСВ - {self.mode}")
        # Выбор демонстрационного или сетевого клиента.
        if demo:
            self.client = DemoClient()
        else:
            # Выбор адреса API в зависимости от сетевой зоны.
            self.client = HttpClient(
                ISSUE_URL if issue else MGMT_URL,
                api_trust()
            )
        # Независимые состояния подключения и аутентификации.
        self.account = None
        self.connection_state = None
        self.auth_state = None
        self.connection_message = (
            "Состояние сервера не проверено"
        )

    # Освобождение ресурсов демонстрационного клиента.
    def close_client(self):
        if self.demo:
            self.client.close()

    # Основной цикл пользовательских сеансов приложения.
    def run(self):
        while True:
            # Отмена входа завершает работу приложения.
            if not self.open_login():
                return
            try:
                # Отображение рабочей панели сотрудника.
                self.open_panel()
            finally:
                # Закрытие панели завершает текущий пользовательский сеанс и VPN-подключение.
                self.end_session()
            # Запрет перехода к новому сеансу, если завершение предыдущего VPN не подтверждено.
            if self.vpn_cleanup_failed:
                return

    # Открытие формы входа с автоматической диагностикой сервера.
    def open_login(self):
        login = LoginDialog(self, self.authenticate_user)
        login.setWindowTitle(
            f"АС УЗСВ - Вход · {self.mode}"
        )
        login.set_connection_state(
            'Состояние подключения не проверено'
        )
        self.connection_state = login.connection_state
        # Диагностика запускается после открытия формы входа.
        QTimer.singleShot(0, self.check_api)
        try:
            return login.exec() == QDialog.DialogCode.Accepted
        finally:
            login.password.clear()
            self.connection_state = None
            login.deleteLater()
    # Проверка учетных данных и получение профиля пользователя.
    def authenticate_user(self, username, password, parent):
        payload = {
            'username': username,
            'password': password
        }
        try:
            reply = self.client.call(
                'POST',
                '/v1/login',
                payload
            )
            token = (
                reply.get('token')
                if isinstance(reply, dict)
                else None
            )
            if (
                not isinstance(token, str)
                or not 30 <= len(token) <= 100
            ):
                raise InvalidResponse(
                    'Некорректный ответ API при входе.'
                )
            self.client.token = token
            profile = self.client.call(
                'GET',
                '/v1/me'
            )
            if (
                not isinstance(profile, dict)
                or type(profile.get('id')) is not int
                or not isinstance(profile.get('role'), str)
                or profile['role'] not in ROLE_NAMES
                or profile.get('username') != username
                or not isinstance(profile.get('display_name'), str)
            ):
                raise InvalidResponse(
                    'Некорректный профиль пользователя.'
                )
            self.account = profile
        except ClientError:
            # При отказе /me отзываем уже выданный токен.
            self.end_session(parent)
            raise
        finally:
            payload.clear()

    # Отображение панели управления аутентифицированного пользователя.
    def open_panel(self):
        window = QDialog(self)
        role = self.account['role']
        # Размер рабочей панели определяется доступными функциями.
        if role == 'staff':
            window.setWindowTitle(
                f'Панель пользователя - {self.mode}'
            )
            window.resize(550, 390 if self.issue else 320)
            window.setMinimumSize(480, 220)
        else:
            window.setWindowTitle(
                f'Панель администратора - {self.mode}'
            )
            window.resize(640, 380)
            window.setMinimumSize(520, 340)
        layout = QVBoxLayout(window)
        layout.setContentsMargins(20, 20, 20, 12)
        layout.setSpacing(12)
        role_name = ROLE_NAMES.get(
            role,
            'Неизвестная роль'
        )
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
            'Управление защищенным сетевым взаимодействием'
        )
        title.setWordWrap(True)
        title.setStyleSheet(
            'font-size: 16px; font-weight: bold;'
        )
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
        # Открытие реестра устройств с учетом роли пользователя.
        self.add_panel_button(
            layout,
            "Устройства",
            lambda: devices_gui(window, self.client, role)
        )
        # Открытие реестра заявок с учетом роли пользователя.
        self.add_panel_button(
            layout,
            "Заявки",
            lambda: requests_gui(window, self.client, role)
        )
        self.add_panel_button(
            layout,
            "Сертификаты",
            lambda: credentials_gui(window, self.client, role)
        )
        # Управление реальным VPN доступно сотруднику в выделенной зоне выдачи.
        if role == "staff" and self.issue:
            self.add_panel_button(
                layout,
                "Мои VPN-подключение",
                lambda: self.open_vpn(window)
            )
        # Реестры сетевой инфраструктуры доступны администраторам.
        if role in ('sec', 'net'):
            self.add_inventory_actions(window, layout)
            self.add_panel_button(
                layout,
                "Пользователи",
                lambda: users_gui(window, self.client, role)
            )
            self.add_panel_button(
                layout,
                "Группы",
                lambda: groups_gui(window, self.client, role)
            )
            # Управление межплощадочной сетевой политикой и просмотр заданий исполнительным узлам доступны
            # административным ролям рабочего стенда.
            if not self.demo:
                self.add_panel_button(
                    layout,
                    "Сетевая политика",
                    lambda: policies_gui(
                        window,
                        self.client,
                        role
                    )
                )
                self.add_panel_button(
                    layout,
                    "Задания",
                    lambda: jobs_gui(
                        window,
                        self.client,
                        role
                    )
                )
        layout.addStretch()
        # Кнопка завершения пользовательского сеанса.
        leave = QPushButton('Завершить сеанс')
        leave.setMinimumHeight(36)
        leave.clicked.connect(window.accept)
        layout.addWidget(leave)
        # Независимое отображение состояния сервера и текущего пользователя.
        status_bar = QStatusBar(window)
        status_bar.setSizeGripEnabled(False)
        self.connection_state = QLabel(
            self.connection_message
        )
        self.auth_state = QLabel(
            f'{self.account["display_name"]} · '
            f'{self.account["username"]}'
        )
        status_bar.addWidget(
            self.connection_state,
            1
        )
        self.auth_state.setTextFormat(
            Qt.TextFormat.PlainText
        )
        status_bar.addPermanentWidget(
            self.auth_state
        )
        layout.addWidget(status_bar)
        try:
            window.exec()
        finally:
            self.connection_state = None
            self.auth_state = None
            window.deleteLater()

    # Открытие формы управления личным VPN-подключением.
    def open_vpn(self, parent):
        # Проверка роли и допустимого режима работы.
        if (
            self.account["role"] != "staff"
            or not (self.issue or self.demo)
        ):
            return
        # Создание единственного контроллера VPN в рамках пользовательского сеанса.
        if self.vpn is None:
            self.vpn = (
                SimulatedVpn(self.client)
                if self.demo
                else WindowsVpn()
            )
        # Формирование диалога управления VPN.
        dialog = VpnDialog(
            parent,
            self.client,
            self.account,
            self.vpn,
            self.demo
        )
        try:
            dialog.exec()
        finally:
            dialog.deleteLater()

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
            self.add_panel_button(
                layout,
                title,
                show
            )

    # Завершение пользовательского сеанса, отключение VPN и очистка состояния клиента.
    def end_session(self, parent=None):
        # Завершение VPN-подключения текущего сотрудника.
        if self.vpn is not None:
            confirmed = self.vpn.disconnect(wait=True)
            # Проверка завершения рабочего потока и отсутствия неопределенного состояния процесса OpenVPN.
            self.vpn_cleanup_failed = (
                    not confirmed
                    or self.vpn.snapshot.state == "unknown"
            )
            self.vpn = None
            # При неподтвержденном завершении VPN запрещается переход к новому пользовательскому сеансу.
            if self.vpn_cleanup_failed:
                QMessageBox.warning(
                    parent or self,
                    "VPN",
                    "Выход OpenVPN не подтвержден. "
                    "Приложение завершит работу."
                )
        try:
            # Завершение серверного сеанса пользователя.
            if self.client.token:
                self.client.call(
                    "POST",
                    "/v1/logout"
                )
        except ClientError as exc:
            # Серверный сеанс уже недействителен.
            if exc.status == 401:
                return
            QMessageBox.warning(
                parent if parent is not None else self,
                "Ошибка завершения сеанса",
                "Сервер не подтвердил завершение сеанса.\n"
                f"{exc}"
            )
        finally:
            # Очистка локальных данных аутентификации.
            self.client.token = None
            self.account = None

    # Обновление индикатора состояния подключения к серверу.
    def update_connection_state(self, message):
        self.connection_message = message
        if self.connection_state is not None:
            self.connection_state.setText(message)

    # Состояние запоминается до следующей проверки и отделено от входа.
    def check_api(self):
        self.update_connection_state(
            self.diagnose(self.client, self.demo)
        )
    # Диагностика доступности клиента и базы данных.
    @staticmethod
    def diagnose(client, demo):
        try:
            live = client.call(
                'GET',
                '/health/live'
            )
        except InvalidResponse:
            return 'Некорректный ответ API'
        except ClientError:
            return (
                'Демо недоступно'
                if demo
                else 'Сервер недоступен'
            )
        if (
            not isinstance(live, dict)
            or live.get('status') != 'live'
        ):
            return 'Некорректный ответ API'
        try:
            ready = client.call(
                'GET',
                '/health/ready'
            )
        except InvalidResponse:
            return 'Некорректный ответ API'
        except ClientError:
            if demo:
                return 'Готовность SQLite не подтверждена'
            return 'API доступен, готовность БД не подтверждена'
        if (
            not isinstance(ready, dict)
            or ready.get('status') != 'ready'
        ):
            return 'Некорректный ответ API'
        if demo:
            if ready.get('database') != 'sqlite':
                return 'Некорректный ответ демо-клиента'
            return 'SQLite - доступна'
        return 'API и база данных - доступны'