# Графические формы управления устройствами и заявками на VPN-доступ.
from pathlib import Path
from PySide6.QtWidgets import (
    QComboBox,
    QInputDialog,
    QMessageBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QLabel,
    QLineEdit,
    QSpinBox
)
from uzsv.client import ClientError
from uzsv.widgets import EditGrid
from uzsv.vpn_material import (
    bundle_certificate,
    profile_directory,
    store_bundle
)
from uzsv.enrollment import (
    prepare_csr,
    validate_new_secret
)

# Формирование реестра устройств с учетом полномочий пользователя.
def devices_gui(parent,client,role):
    # Реестр устройств с отображением ФИО владельца.
    form = EditGrid(parent, "Устройства", client, "/v1/devices", (
        ("id", "ID"),
        ("owner_name", "Владелец"),
        ("tag", "Устройство"),
        ("managed", "Управляемое")
    ))
    # Регистрация устройств доступна администратору ИБ.
    if role=="sec":
        # Преобразование данных диалога в параметры запроса API.
        def device(data):
            return {"owner_id":int(data["owner_id"]),"tag":data["tag"]}
        form.register("Зарегистрировать","POST","/v1/devices",
                      (("owner_id","ID сотрудника"),("tag","Имя ВМ")),device)
    return form.show_grid()

# Автоматическое формирование и передача CSR через существующий серверный API.
def send_request_csr(client, rid, secret):
    directory = profile_directory(rid)
    # Создание или повторное использование локальных криптографических материалов.
    csr = prepare_csr(
        directory,
        secret
    )
    # Серверу передается исключительно CSR.
    # Закрытый ключ и его пароль остаются на клиенте.
    return client.call(
        "PUT",
        f"/v1/requests/{rid}/csr",
        {"csr": csr}
    )

# Создание заявки с автоматической генерацией закрытого ключа и отправкой CSR.
def create_access_request(form, client):
    try:
        # Реальные ключи не создаются в режиме имитации.
        if getattr(client, "url", "") == "demo://local":
            raise ClientError(
                "Генерация реальных ключей "
                "в демонстрационном режиме недоступна."
            )
        # Получение зарегистрированных устройств.
        devices = client.call(
            "GET",
            "/v1/devices"
        )
        managed_devices = [
            device for device in devices
            if device.get("managed") is True
        ]
        if not managed_devices:
            raise ClientError(
                "У вас нет зарегистрированных "
                "управляемых устройств. "
                "Обратитесь к администратору ИБ."
            )
        dialog = QDialog(form)
        dialog.setWindowTitle("Создать заявку")
        dialog.setMinimumWidth(500)
        layout = QFormLayout(dialog)
        # Выбор зарегистрированного устройства.
        device_box = QComboBox()
        for device in managed_devices:
            device_box.addItem(
                str(device["tag"]),
                device["id"]
            )
        if len(managed_devices) == 1:
            device_box.setCurrentIndex(0)
            device_box.setEnabled(False)
        else:
            device_box.setPlaceholderText(
                "Выберите устройство"
            )
            device_box.setCurrentIndex(-1)
        # Указание цели предоставления доступа.
        purpose = QLineEdit()
        purpose.setMaxLength(180)
        purpose.setPlaceholderText(
            "Укажите цель предоставления VPN-доступа"
        )
        # Указание запрашиваемого срока доступа.
        hours = QSpinBox()
        hours.setRange(1, 720)
        hours.setValue(24)
        # Пароль защиты локального закрытого ключа.
        password = QLineEdit()
        password.setEchoMode(
            QLineEdit.EchoMode.Password
        )
        password.setMaxLength(128)
        password.setPlaceholderText(
            "Не менее 12 символов"
        )
        # Повторное введение пароля для исключения ошибок.
        confirm = QLineEdit()
        confirm.setEchoMode(
            QLineEdit.EchoMode.Password
        )
        confirm.setMaxLength(128)
        note = QLabel()
        note.setWordWrap(True)
        layout.addRow(
            "Устройство:",
            device_box
        )
        layout.addRow(
            "Цель доступа:",
            purpose
        )
        layout.addRow(
            "Срок доступа (часов):",
            hours
        )
        layout.addRow(
            "Пароль VPN-ключа:",
            password
        )
        layout.addRow(
            "Подтвердите пароль:",
            confirm
        )
        layout.addRow(note)
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok
            | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.button(
            QDialogButtonBox.StandardButton.Ok
        ).setText("Отправить на согласование")
        buttons.button(
            QDialogButtonBox.StandardButton.Cancel
        ).setText("Отмена")
        # Проверка введенных данных перед отправкой.
        def validate():
            if device_box.currentIndex() < 0:
                note.setText(
                    "Выберите устройство."
                )
                return
            if len(purpose.text().strip()) < 8:
                note.setText(
                    "Цель доступа должна содержать "
                    "не менее 8 символов."
                )
                return
            try:
                validate_new_secret(
                    password.text()
                )
            except ValueError as exc:
                note.setText(str(exc))
                return
            if password.text() != confirm.text():
                note.setText(
                    "Введенные пароли не совпадают."
                )
                return
            dialog.accept()
        buttons.accepted.connect(validate)
        buttons.rejected.connect(dialog.reject)
        layout.addRow(buttons)
        # Отмена диалога не создает заявку и ключи.
        if dialog.exec() != QDialog.DialogCode.Accepted:
            password.clear()
            confirm.clear()
            return
        secret = password.text()
        password.clear()
        confirm.clear()
        # Первичное создание заявки на сервере.
        try:
            result = client.call(
                "POST",
                "/v1/requests",
                {
                    "device_id": device_box.currentData(),
                    "purpose": purpose.text().strip(),
                    "hours": hours.value()
                }
            )
        except ClientError as exc:
            form.refresh()

            form.note.setText(
                f"{exc} Обновите список заявок. "
                "Если черновик уже создан, используйте "
                "повторную отправку."
            )
            return
        rid = result["id"]
        # Автоматическое создание ключевой пары и отправка сформированного CSR.
        try:
            send_request_csr(
                client,
                rid,
                secret
            )
        except (ClientError, OSError, ValueError) as exc:
            # Черновик и локальный ключ сохраняются для последующего повторного выполнения.
            form.refresh()
            form.note.setText(
                f"Заявка №{rid} создана, но отправка "
                f"не завершена: {exc} "
                "Используйте повторную отправку."
            )
            return
        finally:
            secret = None
        # Отображение успешно созданной заявки.
        form.refresh()
        form.note.setText(
            f"Заявка №{rid} отправлена "
            "на согласование."
        )
    except (ClientError, OSError, ValueError) as exc:
        form.note.setText(str(exc))

# Повторное завершение отправки ранее созданной заявки.
# Существующий закрытый ключ не перезаписывается.
def retry_access_request(form, client):
    try:
        # Запрет генерации реальных ключей в режиме имитации.
        if getattr(client, "url", "") == "demo://local":
            raise ClientError(
                "Операция недоступна "
                "в демонстрационном режиме."
            )
        rid = form.selected()
        # Получение актуального состояния заявки.
        requests = client.call(
            "GET",
            "/v1/requests"
        )
        request = next(
            (
                item for item in requests
                if item["id"] == rid
            ),
            None
        )
        if request is None:
            raise ClientError(
                "Заявка не найдена."
            )
        if request["has_csr"]:
            form.refresh()
            form.note.setText(
                f"Заявка №{rid} уже отправлена. "
                "Повторная отправка не требуется."
            )
            return
        if request["status"] != "draft":
            raise ClientError(
                "Повторная отправка доступна "
                "только для черновика заявки."
            )
        directory = profile_directory(rid)
        key_exists = (
            directory / "employee.key"
        ).is_file()
        # Ввод пароля существующего либо нового ключа.
        secret, accepted = QInputDialog.getText(
            form,
            "Пароль VPN-ключа",
            (
                "Введите пароль существующего ключа:"
                if key_exists
                else "Задайте пароль нового VPN-ключа:"
            ),
            QLineEdit.EchoMode.Password
        )
        if not accepted:
            return
        # При отсутствии ключа выполняется подтверждение парольной фразы новой ключевой пары.
        if not key_exists:
            validate_new_secret(secret)
            confirmation, accepted = QInputDialog.getText(
                form,
                "Подтверждение пароля",
                "Повторите пароль VPN-ключа:",
                QLineEdit.EchoMode.Password
            )
            if not accepted:
                return
            if secret != confirmation:
                raise ValueError(
                    "Введенные пароли не совпадают."
                )
        try:
            # Повторная отправка без замены существующей ключевой пары.
            send_request_csr(
                client,
                rid,
                secret
            )
        finally:
            secret = None
        form.refresh()
        form.note.setText(
            f"Заявка №{rid} отправлена "
            "на согласование."
        )
    except (ClientError, OSError, ValueError) as exc:
        form.note.setText(str(exc))

# Формирование реестра заявок и доступных пользователю операций.
def requests_gui(parent,client,role):
    # Реестр заявок с человекочитаемыми сведениями о владельце, устройстве и основании доступа.
    form = EditGrid(
        parent,
        "Мои заявки" if role == "staff" else "Заявки на доступ",
        client,
        "/v1/requests",
        (
            ("id", "ID"),
            ("owner_name", "Владелец"),
            ("device_tag", "Устройство"),
            ("status", "Состояние"),
            ("expires_at", "Сроком до"),
            ("purpose", "Цель доступа"),
            ("has_csr", "CSR принят")
        )
    )
    # Создание заявки и загрузка CSR доступны сотруднику.
    if role == "staff":
        # Открытие специализированной формы создания заявки с выбором зарегистрированного устройства.
        form.add_action(
            "Создать заявку",
            lambda: create_access_request(form, client)
        )
        # Повторное завершение отправки заявки при возникновении ошибки связи или записи файлов.
        form.add_action(
            "Повторить отправку",
            lambda: retry_access_request(form, client)
        )
        # Получение действующего VPN-профиля сотрудником.
        form.add_action(
            "Сохранить профиль",
            lambda: export_profile(form, client)
        )
    # Согласование заявки администратором ИБ.
    if role == "sec":
        form.register(
            "Согласовать",
            "POST",
            "/v1/requests/{id}/approve",
            choose=True
        )
    # Отзыв собственного допуска сотрудником или любого допуска администратором ИБ.
    if role in {"sec", "staff"}:
        def revoke_access():
            try:
                # Получение идентификатора выбранной заявки.
                rid = form.selected()
                # Подтверждение необратимой операции
                # перед отправкой запроса.
                answer = QMessageBox.question(
                    form,
                    "Отзыв доступа",
                    f"Отозвать доступ по заявке № {rid}? "
                    "При наличии выданного сертификата "
                    "он будет отозван.",
                    QMessageBox.StandardButton.Yes
                    | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No
                )
                # Отказ от операции не приводит к отправке запроса.
                if answer != QMessageBox.StandardButton.Yes:
                    return
                # Сервер проверяет роль, принадлежность заявки и инициирует отзыв доступа.
                client.call(
                    "POST",
                    f"/v1/requests/{rid}/revoke",
                    {}
                )
                # Обновление реестра без преждевременного подтверждения завершения отзыва.
                form.refresh()
            # Отображение ошибок выбора записи и выполнения запроса.
            except (ClientError, ValueError) as exc:
                form.note.setText(str(exc))
        form.add_action("Отозвать доступ", revoke_access)
    # Запуск полной последовательности выдачи сертификата
    # и применения VPN-допуска.
    if role == "net":
        form.register(
            "Применить допуск",
            "POST",
            "/v1/requests/{id}/apply",
            choose=True
        )

        # Повторная сверка существующего активного допуска.
        # Новый сертификат при выполнении операции не создается.
        def reconcile():
            try:
                # Получение идентификатора выбранной заявки.
                rid = form.selected()
                # Сервер повторно проверяет действительность допуска перед постановкой задания.
                result = client.call(
                    "POST",
                    f"/v1/requests/{rid}/reconcile"
                )
                form.refresh()
                if result["state"] == "leased":
                    form.note.setText(
                        "Задание сверки уже выполняется."
                    )
                else:
                    form.note.setText(
                        "Задание сверки активного допуска "
                        "находится в очереди."
                    )
            except (ClientError, ValueError) as exc:
                form.note.setText(str(exc))
        # Реальная сверка допуска пока доступна только при работе с учебным стендом.
        if getattr(client, "url", "") != "demo://local":
            form.add_action(
                "Сверить активный допуск",
                reconcile
            )
    return form.show_grid()

# Формирование реестра сертификатов с учетом полномочий текущего пользователя.
def credentials_gui(parent, client, role):
    form = EditGrid(
        parent,
        "Мои сертификаты" if role == "staff" else "Сертификаты",
        client,
        "/v1/certificates",
        (
            ("request_id", "Заявка"),
            ("cn", "Имя сертификата"),
            ("serial", "Серийный номер"),
            ("not_after", "Действителен до"),
            ("status", "Состояние допуска"),
            ("revoked_at", "Дата отзыва")
        )
    )
    return form.show_grid()

# Получение и сохранение VPN-профиля сотрудника.
# Открытые материалы сохраняются в каталоге выбранной заявки.
def export_profile(form, client):
    try:
        # Получение идентификатора выбранной заявки.
        rid = form.selected()
        # Получение VPN-профиля через серверный API.
        data = client.call(
            "GET",
            f"/v1/requests/{rid}/profile"
        )
        # Обработка профиля демонстрационного режима.
        if data.get("demo"):
            folder = QFileDialog.getExistingDirectory(
                form,
                "Папка для имитации"
            )
            if folder:
                (Path(folder) / "profile-demo.txt").write_text(
                    data["profile"],
                    encoding="utf-8"
                )
                form.note.setText(
                    "Сохранена учебная имитация профиля."
                )
            return
        # Получение сведений об авторизованном сотруднике.
        account = client.call(
            "GET",
            "/v1/me"
        )
        # Определение каталога конкретной заявки.
        directory = profile_directory(rid)
        # Проверка наличия соответствующего закрытого ключа.
        if not (directory / "employee.key").is_file():
            raise ValueError(
                "В каталоге выбранной заявки отсутствует "
                "закрытый ключ employee.key."
            )
        # Проверка принадлежности профиля и сертификата.
        bundle_certificate(
            data,
            rid,
            account["id"]
        )
        # Сохранение проверенных открытых материалов.
        store_bundle(
            directory,
            data
        )
        form.note.setText(
            "VPN-профиль и открытые материалы успешно сохранены."
        )
    except (
        ClientError,
        OSError,
        ValueError,
        UnicodeError
    ) as exc:
        form.note.setText(str(exc))