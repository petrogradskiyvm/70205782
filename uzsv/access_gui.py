# Графические формы управления устройствами и заявками на VPN-доступ.
from pathlib import Path
from PySide6.QtWidgets import QFileDialog
from uzsv.client import ClientError
from uzsv.widgets import EditGrid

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

# Формирование реестра заявок и доступных пользователю операций.
def requests_gui(parent,client,role):
    # Реестр заявок с человекочитаемыми сведениями
    # о владельце, устройстве и основании доступа.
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
            ("purpose", "Основание"),
            ("has_csr", "CSR принят")
        )
    )
    # Создание заявки и загрузка CSR доступны сотруднику.
    if role == "staff":
        # Подготовка параметров заявки для отправки на сервер.
        def access(data):
            return {"device_id":int(data["device_id"]),"purpose":data["purpose"],
                    "hours":int(data["hours"])}
        form.register("Создать заявку","POST","/v1/requests",
                      (("device_id","ID устройства"),("purpose","Цель"),("hours","Часов")),access)
        # Выбор локального файла CSR и передача его серверу
        # с привязкой к идентификатору выбранной заявки.
        def csr_upload():
            try:
                item=form.selected()
                path,_=QFileDialog.getOpenFileName(form,"Открыть CSR","","CSR (*.csr *.req)")
                # Отмена выбора файла не приводит к отправке запроса.
                if not path:
                    return
                local=Path(path)
                # Ограничение размера файла перед его чтением.
                if local.stat().st_size>8192:
                    raise ClientError("Файл CSR превышает 8 КБ.")
                # Передача CSR в текстовом формате через API.
                client.call("PUT",f"/v1/requests/{item}/csr",{"csr":local.read_text(encoding="ascii")})
                # Обновление реестра после успешной загрузки.
                form.refresh()
            # Отображение ошибок API и файловой системы.
            except (ClientError,OSError,UnicodeError) as exc:
                form.note.setText(str(exc))
        form.add_action("Загрузить CSR", csr_upload)

        # Получение действующего VPN-профиля сотрудником.
        form.add_action(
            "Сохранить профиль",
            lambda: export_profile(form, client)
        )
    # Согласование заявки доступно администратору ИБ.
    if role == "sec":
        form.register("Согласовать","POST","/v1/requests/{id}/approve",
                      (("owner_ref","Реквизит подтверждения владельца"),),choose=True)
    # Операции управления выпуском сертификатов и предоставлением сетевого допуска.
    if role == "net":
        # Передача согласованной заявки в очередь удостоверяющего центра.
        form.register(
            "Передать на выпуск",
            "POST",
            "/v1/requests/{id}/issue",
            choose=True
        )
        # Постановка задания на применение допуска после успешного выпуска сертификата.
        form.register(
            "Применить допуск",
            "POST",
            "/v1/requests/{id}/apply",
            choose=True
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

# Получение VPN-профиля и открытых материалов доверия.
# Закрытый ключ сотрудника остается в локальном каталоге.
def export_profile(form, client):
    try:
        # Получение идентификатора выбранной заявки.
        rid = form.selected()
        # Выбор каталога, содержащего закрытый ключ.
        folder = QFileDialog.getExistingDirectory(
            form,
            "Выберите папку с закрытым ключом employee.key"
        )
        # Отмена выбора каталога завершает операцию.
        if not folder:
            return
        base = Path(folder)
        # Проверка наличия ранее созданного закрытого ключа.
        if not (base / "employee.key").is_file():
            raise ClientError(
                "В выбранной папке отсутствует "
                "закрытый ключ employee.key."
            )
        # Получение профиля через серверный API.
        data = client.call(
            "GET",
            f"/v1/requests/{rid}/profile"
        )
        # Перечень разрешенных к сохранению файлов.
        files = (
            ("employee.crt", "cert"),
            ("c2s-ca.crt", "ca"),
            ("c2s-crl.pem", "crl"),
            ("as-uzsv.ovpn", "ovpn")
        )
        # Сохранение полученных файлов через промежуточные временные файлы.
        for name, key in files:
            target = base / name
            temp = base / (name + ".new")
            temp.write_text(
                data[key],
                encoding="ascii",
                newline="\n"
            )
            temp.replace(target)
        # Информирование сотрудника о результате операции.
        form.note.setText(
            "VPN-профиль и сертификаты успешно сохранены."
        )
    except (ClientError, OSError) as exc:
        form.note.setText(str(exc))