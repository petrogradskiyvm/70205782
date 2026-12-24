# Точка входа графического приложения АС УЗСВ.
# Определение режима работы, запуск интерфейса и предотвращение повторного запуска контроллера VPN.

import argparse
import sys
import os
from pathlib import Path
from PySide6.QtCore import QLockFile, QTimer
from PySide6.QtWidgets import QApplication, QMessageBox
from uzsv.desktop import Shell

# Основная функция приложения.
def main():
    # Настройка аргументов командной строки.
    parser = argparse.ArgumentParser(
        description="АС УЗСВ"
    )
    # Одновременный выбор нескольких режимов запрещён.
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--demo",
        action="store_true",
        help="Автономный учебный режим"
    )
    mode.add_argument(
        "--issue",
        action="store_true",
        help="Учебная зона выдачи"
    )
    options = parser.parse_args()

    # Создание графического приложения.
    app = QApplication([sys.argv[0]])

    # Закрытие отдельного окна не завершает приложение.
    app.setQuitOnLastWindowClosed(False)

    lock = None

    # Защита от повторного запуска режима выдачи в рамках локального профиля Windows.
    if options.issue:
        try:
            # Создание локального служебного каталога.
            data = (
                Path(os.environ["LOCALAPPDATA"])
                / "AS-UZSV"
            )
            data.mkdir(
                parents=True,
                exist_ok=True
            )
            # Файл блокировки экземпляра VPN-контроллера.
            lock = QLockFile(
                str(data / "vpn-controller.lock")
            )
            # Отключение признания блокировки устаревшей только по времени её существования.
            lock.setStaleLockTime(0)

            # Проверка возможности получения блокировки.
            if not lock.tryLock(0):
                QMessageBox.warning(
                    None,
                    "АС УЗСВ",
                    "Режим выдачи уже открыт "
                    "или файл блокировки недоступен."
                )
                return 3
        except (KeyError, OSError):
            QMessageBox.critical(
                None,
                "АС УЗСВ",
                "Проверьте локальный каталог профиля Windows."
            )
            return 3
    try:
        try:
            # Создание основной оболочки приложения.
            window = Shell(
                demo=options.demo,
                issue=options.issue
            )
        except (OSError, ValueError):
            QMessageBox.critical(
                None,
                "Настройки подключения",
                "Проверьте файл сертификата UZSV_API_CA."
            )
            return 2

        # Запуск основного цикла пользовательских сеансов.
        def start():
            try:
                window.run()
            finally:
                # Освобождение ресурсов клиента.
                window.close_client()
                app.quit()

        # Запуск интерфейса после начала обработки событий Qt.
        QTimer.singleShot(0, start)
        return app.exec()

    finally:
        # Освобождение блокировки при завершении приложения.
        if lock is not None:
            lock.unlock()

# Запуск приложения при непосредственном выполнении файла.
if __name__ == "__main__":
    raise SystemExit(main())