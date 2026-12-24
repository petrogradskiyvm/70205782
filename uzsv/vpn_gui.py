# Графическая форма управления личным VPN-подключением.
# Отображает состояние допуска, сертификата и VPN-сеанса.

from time import monotonic
from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import (
    QComboBox,
    QDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout
)

from uzsv.client import ClientError
from uzsv.presentation import moscow_time
from uzsv.vpn import password_line
from uzsv.vpn_material import (
    FILES,
    bundle_certificate,
    check_key,
    profile_directory,
    store_bundle
)

# Читаемые состояния VPN-подключения.
VPN_STATES = {
    "idle": "VPN отключен",
    "starting": "Выполняется подключение",
    "up": "VPN подключен",
    "stopping": "Выполняется отключение",
    "error": "Ошибка подключения",
    "unknown": "Состояние не определено"
}

# Читаемые состояния заявки на доступ.
ACCESS_STATES = {
    "draft": "Черновик",
    "approved": "Согласован",
    "issuing": "Выпускается сертификат",
    "issued": "Сертификат выпущен",
    "applying": "Применяется на шлюзе",
    "active": "Доступ предоставлен",
    "revoking": "Выполняется отзыв",
    "revoked": "Доступ отозван",
    "expired": "Срок допуска истек",
    "failed": "Требуется проверка администратора"
}

# Диалог управления VPN-подключением сотрудника.
class VpnDialog(QDialog):
    def __init__(self, parent, client, user, vpn, demo=False):
        super().__init__(parent)
        self.client = client
        self.user = user
        self.vpn = vpn
        self.demo = demo
        self.active_id = getattr(vpn, "request_id", None)
        self.info = None
        self.refresh_due = 0.0
        self.demo_exported = set()
        # Настройка параметров окна.
        self.setWindowTitle("Мое VPN-подключение")
        self.resize(650, 400)
        outer = QVBoxLayout(self)
        # Заголовок формы.
        heading = "Подключение к корпоративной сети"
        if demo:
            heading += " · Имитация"
        outer.addWidget(QLabel(heading))
        # Формирование области сведений о подключении.
        form = QFormLayout()
        outer.addLayout(form)
        # Выбор собственной заявки сотрудника.
        self.requests = QComboBox()
        self.requests.currentIndexChanged.connect(
            self.refresh_info
        )
        form.addRow("Заявка на доступ", self.requests)
        # Сведения о VPN-профиле, допуске и подключении.
        self.profile = self.field(form, "VPN-профиль")
        self.access = self.field(form, "Допуск")
        self.expiry = self.field(form, "Сертификат действителен до")
        self.state = self.field(form, "Состояние VPN")
        self.address = self.field(form, "Адрес в VPN")
        self.elapsed = self.field(form, "Продолжительность")
        # Поле ввода парольной фразы закрытого ключа.
        self.password = QLineEdit()
        self.password.setEchoMode(
            QLineEdit.EchoMode.Password
        )
        self.password.setMaxLength(128)
        # В демонстрационном режиме пароль ключа не требуется.
        if not demo:
            form.addRow(
                "Пароль локального ключа",
                self.password
            )
        # Область диагностических сообщений.
        self.notice = self.field(form, "Диагностика")
        # Формирование кнопок управления.
        actions = QHBoxLayout()
        outer.addLayout(actions)
        self.refresh_button = self.button(
            actions,
            "Обновить",
            self.refresh_list
        )
        self.export_button = self.button(
            actions,
            "Получить профиль",
            self.export
        )
        self.connect_button = self.button(
            actions,
            "Подключиться к VPN",
            self.start_vpn
        )
        self.disconnect_button = self.button(
            actions,
            "Отключиться от VPN",
            self.stop_vpn
        )
        self.button(
            outer,
            "Закрыть окно",
            self.accept
        )
        # Таймер обновления локального состояния VPN.
        self.timer = QTimer(self)
        self.timer.setInterval(500)
        self.timer.timeout.connect(
            self.update_view
        )
        # При закрытии формы останавливается таймер и очищается поле ввода парольной фразы.
        self.finished.connect(self.timer.stop)
        self.finished.connect(self.password.clear)
        # Первичная загрузка сведений.
        self.refresh_list()
        self.timer.start()

    # Создание поля для отображения текстовых сведений.
    @staticmethod
    def field(layout, title):
        value = QLabel("—")
        value.setTextFormat(
            Qt.TextFormat.PlainText
        )
        value.setWordWrap(True)
        layout.addRow(title, value)
        return value

    # Создание кнопки и подключение обработчика.
    @staticmethod
    def button(layout, title, action):
        button = QPushButton(title)
        button.clicked.connect(action)
        layout.addWidget(button)
        return button

    # Получение перечня собственных заявок сотрудника.
    def refresh_list(self):
        # Сохранение выбранной заявки при обновлении интерфейса.
        selected = (
            self.active_id
            if self.vpn.busy()
            else self.requests.currentData()
        )
        try:
            rows = self.client.call(
                "GET",
                "/v1/requests"
            )
        except ClientError as exc:
            self.notice.setText(str(exc))
            self.info = None
            self.update_view(refresh=False)
            return
        # Временная блокировка сигналов выпадающего списка.
        self.requests.blockSignals(True)
        try:
            self.requests.clear()
            # Дополнительная фильтрация заявок в интерфейсе.
            for row in rows:
                if row["owner_id"] == self.user["id"]:
                    self.requests.addItem(
                        f"Заявка № {row['id']}",
                        row["id"]
                    )
            # Восстановление ранее выбранной заявки.
            index = self.requests.findData(selected)
            if index >= 0:
                self.requests.setCurrentIndex(index)
        finally:
            self.requests.blockSignals(False)
        self.refresh_info()

    # Получение актуальных сведений о выбранном допуске.
    def refresh_info(self, *_):
        # Следующий запрос к API выполняется через 10 секунд.
        self.refresh_due = monotonic() + 10
        rid = self.requests.currentData()
        self.info = None
        if rid is not None:
            try:
                self.info = self.client.call(
                    "GET",
                    f"/v1/requests/{rid}/vpn-info"
                )
                self.notice.setText("—")
                # Синхронизация демонстрационного состояния.
                if self.demo and rid == self.active_id:
                    self.vpn.synchronize(
                        self.info.get("connected")
                    )
            except ClientError as exc:
                self.notice.setText(str(exc))
        self.update_view(refresh=False)
    # Проверка действующего допуска и получение комплекта VPN-профиля через API.
    def offer(self):
        rid = self.requests.currentData()
        if rid is None:
            raise ValueError(
                "Выберите свою заявку."
            )
        info = self.client.call(
            "GET",
            f"/v1/requests/{rid}/vpn-info"
        )
        self.info = info
        # Получение профиля возможно только при наличии действующего допуска.
        if not info.get("allowed"):
            raise ValueError(
                ACCESS_STATES.get(
                    info.get("status"),
                    "Доступ не предоставлен."
                )
            )
        return rid, self.client.call(
            "GET",
            f"/v1/requests/{rid}/profile"
        )

    # Получение и сохранение VPN-профиля.
    def export(self):
        try:
            rid, bundle = self.offer()
            if self.demo:
                if not bundle.get("demo"):
                    raise ValueError(
                        "Ожидался учебный профиль."
                    )
                self.demo_exported.add(rid)

                self.notice.setText(
                    "Получена имитация VPN-профиля."
                )
            else:
                directory = profile_directory(rid)
                # Проверка наличия локального закрытого ключа.
                if not (directory / "employee.key").is_file():
                    raise ValueError(
                        "Выполните 5.7 для выбранной "
                        "заявки на этой станции."
                    )
                # Проверка полученных криптографических материалов.
                bundle_certificate(
                    bundle,
                    rid,
                    self.user["id"]
                )
                # Сохранение открытых материалов.
                store_bundle(directory, bundle)
                self.notice.setText(
                    "Профиль и открытые материалы сохранены."
                )
        except (
            ClientError,
            OSError,
            ValueError,
            UnicodeError
        ) as exc:
            self.notice.setText(str(exc))
        self.update_view(refresh=False)

    # Инициирование VPN-подключения.
    def start_vpn(self):
        # Получение парольной фразы и очистка поля ввода.
        secret = self.password.text()
        self.password.clear()
        try:
            # Получение актуального профиля.
            rid, bundle = self.offer()
            if self.demo:
                if not bundle.get("demo"):
                    raise ValueError(
                        "Ожидался учебный профиль."
                    )
                self.demo_exported.add(rid)
                self.vpn.connect(rid)
            else:
                # Проверка допустимости парольной фразы.
                password_line(secret)
                directory = profile_directory(rid)
                # Проверка сертификата и списка отзыва.
                cert = bundle_certificate(
                    bundle,
                    rid,
                    self.user["id"]
                )
                # Проверка соответствия закрытого ключа сертификату.
                check_key(
                    directory,
                    secret,
                    cert
                )
                # Обновление открытых криптографических материалов.
                store_bundle(directory, bundle)
                # Запуск управляемого VPN-подключения.
                self.vpn.connect(
                    directory,
                    secret
                )
            # Запоминание заявки текущего VPN-сеанса.
            self.active_id = rid
            self.vpn.request_id = rid
            self.notice.setText("—")
        except (
            ClientError,
            OSError,
            ValueError,
            UnicodeError
        ) as exc:
            self.notice.setText(str(exc))
        finally:
            self.update_view(refresh=False)

    # Разрыв текущего VPN-подключения.
    def stop_vpn(self):
        self.vpn.disconnect()
        self.update_view(refresh=False)

    # Обновление визуального состояния формы.
    def update_view(self, refresh=True):
        # Периодическое получение сведений с сервера.
        if refresh and monotonic() >= self.refresh_due:
            self.refresh_info()
            return

        rid = self.requests.currentData()
        snapshot = self.vpn.snapshot
        busy = self.vpn.busy()
        # Проверка предоставленного допуска.
        allowed = bool(
            self.info and self.info.get("allowed")
        )
        phase = (
            self.info.get("status")
            if self.info
            else None
        )
        # Отображение состояния допуска отдельно от состояния VPN-подключения.
        if self.info:
            access = ACCESS_STATES.get(
                phase,
                "Доступ не предоставлен"
            )
            expiry = (
                moscow_time(self.info.get("not_after"))
                or "—"
            )
        else:
            access = (
                "Доступ не предоставлен"
                if rid is None
                else "Сведения недоступны"
            )
            expiry = "—"
        self.access.setText(access)
        self.expiry.setText(expiry)
        # Отображение состояния VPN.
        self.state.setText(
            VPN_STATES[snapshot.state]
        )
        if self.demo:
            self.state.setText(
                self.state.text() + " · Имитация"
            )
        # Отображение назначенного туннельного IP-адреса.
        self.address.setText(
            snapshot.address or "—"
        )
        # Вычисление продолжительности VPN-сеанса.
        elapsed = (
            int(max(0, monotonic() - snapshot.since))
            if snapshot.since
            else 0
        )
        hours, remainder = divmod(elapsed, 3600)
        minutes, seconds = divmod(remainder, 60)
        self.elapsed.setText(
            f"{hours:02}:{minutes:02}:{seconds:02}"
            if snapshot.since
            else "—"
        )
        # Отображение ошибок VPN-подключения.
        if (
            snapshot.detail
            and snapshot.state in {"error", "unknown"}
        ):
            self.notice.setText(snapshot.detail)
        # Проверка наличия локальных файлов профиля.
        if rid is None:
            local = "Не выбрана заявка"
        elif self.demo:
            local = (
                "Учебный профиль получен"
                if rid in self.demo_exported
                else "Учебный профиль доступен"
            )
        else:
            directory = profile_directory(rid)
            key = (
                directory / "employee.key"
            ).is_file()
            if not key:
                local = "Локальный ключ отсутствует"
            elif all(
                (directory / name).is_file()
                for name in FILES
            ):
                local = "Локальные файлы найдены"
            else:
                local = "Ключ готов. Получите профиль"
        self.profile.setText(local)
        # Ограничение доступности операций в зависимости от текущего состояния допуска и VPN-сеанса.
        self.requests.setEnabled(not busy)
        self.export_button.setEnabled(
            allowed and not busy
        )
        self.connect_button.setEnabled(
            allowed and not busy
        )
        self.disconnect_button.setEnabled(busy)