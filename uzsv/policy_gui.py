# Графические формы управления межплощадочной сетевой политикой АС УЗСВ.
# Обеспечивают просмотр, создание, согласование и применение версий с учетом полномочий пользователя.

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QInputDialog, QMessageBox
from uzsv.client import ClientError
from uzsv.rules import CENTRAL, BRANCH
from uzsv.widgets import EditGrid

# Обозначения состояний сетевой политики.
POLICY_STATES = {
    "draft": "Черновик",
    "approved": "Согласована",
    "applying": "Применяется",
    "applied": "Применена"
}

# Столбцы реестра версий межплощадочной сетевой политики.
POLICY_COLUMNS = (
    ("id", "Версия"),
    ("source", "Источник"),
    ("destination", "Назначение"),
    ("permitted", "Доступ HTTPS"),
    ("digest", "SHA-256"),
    ("state", "Состояние"),
    ("confirmed", "Шлюзы")
)

# Реестр сетевой политики наследует общую адаптивную табличную форму АС УЗСВ.
class PolicyGrid(EditGrid):
    # Начальная ширина столбцов с учетом назначения данных.
    COLUMN_WIDTHS = {
        **EditGrid.COLUMN_WIDTHS,
        "id": 65,
        "source": 125,
        "destination": 125,
        "permitted": 120,
        "digest": 320,
        "state": 130,
        "confirmed": 80
    }
    # Столбец контрольной суммы занимает оставшуюся свободную ширину таблицы.
    STRETCH_PRIORITY = (
        "digest",
        *EditGrid.STRETCH_PRIORITY
    )

    # Получение и отображение актуальных версий политики.
    def refresh(self):
        super().refresh()
        indexes = {
            key: index
            for index, (key, _) in enumerate(self.columns)
        }
        # Преобразование технических значений API в понятные пользователю обозначения.
        for row in range(self.table.rowCount()):
            state_cell = self.table.item(
                row,
                indexes["state"]
            )
            permitted_cell = self.table.item(
                row,
                indexes["permitted"]
            )
            confirmed_cell = self.table.item(
                row,
                indexes["confirmed"]
            )
            # Сохранение технического состояния записи для последующих административных операций.
            state = state_cell.text()
            state_cell.setData(
                int(Qt.ItemDataRole.UserRole) + 1,
                state
            )
            state_cell.setText(
                POLICY_STATES.get(
                    state,
                    "Неизвестное состояние"
                )
            )
            state_cell.setToolTip(
                state_cell.text()
            )
            # Отображение разрешения или запрета HTTPS.
            permitted = permitted_cell.text().casefold()
            if permitted == "true":
                permitted_cell.setText("Разрешен")
            elif permitted == "false":
                permitted_cell.setText("Запрещен")
            else:
                permitted_cell.setText("Не определен")
            permitted_cell.setToolTip(
                permitted_cell.text()
            )
            # Отображение количества подтверждений шлюзов.
            confirmed = confirmed_cell.text()
            if confirmed in {"0", "1", "2"}:
                confirmed_cell.setText(
                    f"{confirmed}/2"
                )
            confirmed_cell.setToolTip(
                confirmed_cell.text()
            )
        # Пересчет высоты строк после преобразования текста.
        self.table.resizeRowsToContents()

    # Получение выбранной версии политики и ее хеша.
    def selected_policy(self, allowed_states):
        pid = self.selected()
        row = self.table.currentRow()
        indexes = {
            key: index
            for index, (key, _) in enumerate(self.columns)
        }
        state_cell = self.table.item(
            row,
            indexes["state"]
        )
        state = state_cell.data(
            int(Qt.ItemDataRole.UserRole) + 1
        )
        # Проверка допустимости операции для текущего состояния выбранной версии.
        if state not in allowed_states:
            raise ClientError(
                "Операция недоступна для текущего "
                "состояния версии политики."
            )
        digest = self.table.item(
            row,
            indexes["digest"]
        ).text()
        return pid, digest

# Формирование новой версии сетевой политики.
def create_policy(form, client):
    try:
        # Параметры управляемых ресурсов определены
        # архитектурой учебного стенда.
        # Пользователь выбирает только необходимое действие.
        choices = (
            "Запретить HTTPS-взаимодействие",
            "Разрешить HTTPS-взаимодействие"
        )
        selected, accepted = QInputDialog.getItem(
            form,
            "Создать версию политики",
            (
                "Головная площадка — филиал\n"
                f"{CENTRAL} ↔ {BRANCH}\n"
                "Протокол: TCP, порт: 443\n\n"
                "Действие:"
            ),
            list(choices),
            0,
            False
        )
        if not accepted:
            return
        # Формирование параметров запроса API.
        data = {
            "source": CENTRAL,
            "destination": BRANCH,
            "port": 443,
            "permitted": selected == choices[1]
        }
        # Создание новой версии в состоянии черновика.
        client.call(
            "POST",
            "/v1/policies",
            data
        )
        form.refresh()
    except (ClientError, ValueError) as exc:
        form.note.setText(str(exc))

# Согласование выбранной версии администратором ИБ.
def approve_policy(form, client):
    try:
        # Согласование допускается только для черновика.
        pid, digest = form.selected_policy(
            {"draft"}
        )
        # Контрольная сумма передается непосредственно из выбранной версии без ручного ввода.
        answer = QMessageBox.question(
            form,
            "Согласование сетевой политики",
            (
                f"Согласовать версию № {pid}?\n\n"
                f"Контрольная сумма SHA-256:\n{digest}"
            ),
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        client.call(
            "POST",
            f"/v1/policies/{pid}/approve",
            {"digest": digest}
        )
        form.refresh()
    except (ClientError, ValueError) as exc:
        form.note.setText(str(exc))

# Применение согласованной версии сетевой политики.
def apply_policy(form, client):
    try:
        # Применение допускается только после согласования.
        pid, _ = form.selected_policy(
            {"approved"}
        )
        # Подтверждение изменения действующих правил межплощадочного сетевого взаимодействия.
        answer = QMessageBox.question(
            form,
            "Применение сетевой политики",
            (
                f"Применить версию № {pid} "
                "на обоих VPN-шлюзах?"
            ),
            QMessageBox.StandardButton.Yes
            | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        client.call(
            "POST",
            f"/v1/policies/{pid}/apply"
        )
        form.refresh()
    except (ClientError, ValueError) as exc:
        form.note.setText(str(exc))

# Создание черновика отката межплощадочной сетевой политики.
# Пользователь выбирает ранее примененную версию из списка.
# История сетевой политики при этом сохраняется.
def rollback_policy(form, client):
    try:
        # Получение актуального реестра версий политики.
        policies = client.call(
            "GET",
            "/v1/policies"
        )
        # Нулевая версия соответствует исходной разрешающей политике учебного стенда.
        choices = {
            "Версия 0 — исходная политика "
            "(HTTPS разрешен)": 0
        }
        # В список включаются только ранее успешно примененные версии политики.
        for item in policies:
            if item["state"] != "applied":
                continue
            permitted = str(
                item["permitted"]
            ).casefold()
            if permitted == "true":
                access = "HTTPS разрешен"
            elif permitted == "false":
                access = "HTTPS запрещен"
            else:
                continue
            label = (
                f"Версия {item['id']} — {access}"
            )
            choices[label] = item["id"]
        # Выбор версии без ручного ввода идентификатора.
        selected, accepted = QInputDialog.getItem(
            form,
            "Создать черновик отката",
            (
                "Выберите ранее примененную "
                "сетевую политику:"
            ),
            list(choices),
            0,
            False
        )
        if not accepted:
            return
        # Создание новой версии на основании параметров выбранной сетевой политики.
        result = client.call(
            "POST",
            f"/v1/policies/rollback/{choices[selected]}"
        )
        form.refresh()
        # Информирование о необходимости согласования.
        form.note.setText(
            f"Создан черновик версии № {result['id']}. "
            "Требуется согласование администратором ИБ."
        )
    except (ClientError, ValueError) as exc:
        form.note.setText(str(exc))

# Открытие реестра версий сетевой политики с учетом административной роли пользователя.
def policies_gui(parent, client, role):
    form = PolicyGrid(
        parent,
        "Сетевая политика",
        client,
        "/v1/policies",
        POLICY_COLUMNS
    )
    # Сетевой администратор создает и применяет версии.
    if role == "net":
        form.add_action(
            "Создать версию",
            lambda: create_policy(form, client)
        )
        form.add_action(
            "Применить версию",
            lambda: apply_policy(form, client)
        )
        # Создание черновика контролируемого отката.
        form.add_action(
            "Черновик отката",
            lambda: rollback_policy(form, client)
        )
    # Администратор ИБ согласовывает созданные версии.
    if role == "sec":
        form.add_action(
            "Согласовать",
            lambda: approve_policy(form, client)
        )
    return form.show_grid()

# Наименования исполнительных узлов.
JOB_TARGETS = {
    "hq": "HQ-GW",
    "bra": "BRA-GW",
    "ca": "Удостоверяющий центр"
}

# Обозначения типов заданий.
JOB_KINDS = {
    "issue": "Выпуск сертификата",
    "bind": "Применение допуска",
    "rebind": "Сверка допуска",
    "revoke-ca": "Отзыв сертификата",
    "revoke-gw": "Прекращение VPN-доступа",
    "refresh-crl": "Обновление CRL",
    "policy": "Применение сетевой политики"
}

# Обозначения состояний заданий.
JOB_STATES = {
    "queued": "Ожидает исполнения",
    "leased": "Выполняется",
    "done": "Выполнено",
    "error": "Ошибка исполнения",
    "cancelled": "Отменено"
}

# Столбцы реестра заданий исполнительным узлам.
JOB_COLUMNS = (
    ("id", "ID задания"),
    ("target", "Исполнитель"),
    ("kind", "Операция"),
    ("state", "Состояние"),
    ("attempts", "Попытки"),
    ("request_id", "Заявка"),
    ("lease_until", "Аренда до")
)

# Адаптивный реестр заданий исполнительным узлам.
class JobGrid(EditGrid):
    # Начальные размеры столбцов реестра.
    COLUMN_WIDTHS = {
        **EditGrid.COLUMN_WIDTHS,
        "id": 290,
        "target": 145,
        "kind": 210,
        "state": 150,
        "attempts": 80,
        "request_id": 85,
        "lease_until": 180
    }
    # Столбец идентификатора задания занимает оставшееся свободное пространство таблицы.
    STRETCH_PRIORITY = (
        "id",
        *EditGrid.STRETCH_PRIORITY
    )
    # Получение и отображение актуальных заданий.
    def refresh(self):
        super().refresh()
        indexes = {
            key: index
            for index, (key, _) in enumerate(self.columns)
        }
        # Преобразование технических обозначений API.
        mappings = {
            "target": JOB_TARGETS,
            "kind": JOB_KINDS,
            "state": JOB_STATES
        }
        for row in range(self.table.rowCount()):
            for key, mapping in mappings.items():
                cell = self.table.item(
                    row,
                    indexes[key]
                )
                value = cell.text()
                # Сохранение технического значения для проверки административных операций.
                cell.setData(
                    int(Qt.ItemDataRole.UserRole) + 1,
                    value
                )
                # Отображение понятного пользователю значения.
                cell.setText(
                    mapping.get(value, value)
                )
                cell.setToolTip(
                    cell.text()
                )
        # Пересчет высоты строк после преобразования текста.
        self.table.resizeRowsToContents()

    # Получение идентификатора ошибочного задания политики.
    def selected_retry_job(self):
        jid = self.selected()
        row = self.table.currentRow()
        indexes = {
            key: index
            for index, (key, _) in enumerate(self.columns)
        }
        state = self.table.item(
            row,
            indexes["state"]
        ).data(
            int(Qt.ItemDataRole.UserRole) + 1
        )
        kind = self.table.item(
            row,
            indexes["kind"]
        ).data(
            int(Qt.ItemDataRole.UserRole) + 1
        )
        # Контролируемый повтор предусмотрен только для ошибочных заданий сетевой политики.
        if kind != "policy" or state != "error":
            raise ClientError(
                "Выберите задание сетевой политики, "
                "завершившееся ошибкой."
            )
        return jid

# Повторное выполнение ошибочного задания политики.
def retry_job(form, client):
    try:
        jid = form.selected_retry_job()
        # Возвращение существующего задания в очередь.
        client.call(
            "POST",
            f"/v1/jobs/{jid}/retry"
        )
        form.refresh()
        form.note.setText(
            "Задание повторно поставлено в очередь."
        )
    except (ClientError, ValueError) as exc:
        form.note.setText(str(exc))

# Открытие реестра заданий исполнительным узлам.
def jobs_gui(parent, client, role):
    form = JobGrid(
        parent,
        "Задания исполнительным узлам",
        client,
        "/v1/jobs",
        JOB_COLUMNS
    )
    # Повтор ошибочного задания доступен только сетевому администратору.
    if role == "net":
        form.add_action(
            "Повторить ошибочное",
            lambda: retry_job(form, client)
        )
    return form.show_grid()