# Точка входа АС УЗСВ.
# Обеспечивает выбор режима работы и запуск графического интерфейса.
import argparse
import sys

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QMessageBox
from uzsv.desktop import Shell

def main():
    # Обработка аргументов командной строки.
    parser = argparse.ArgumentParser(description="АС УЗСВ")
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
    # Инициализация графического приложения.
    app = QApplication([sys.argv[0]])
    app.setQuitOnLastWindowClosed(False)
    # Создание рабочей оболочки в выбранном режиме.
    try:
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

    # Управление жизненным циклом графического приложения.
    # После завершения работы закрывается клиент API.
    def start():
        try:
            window.run()
        finally:
            window.close_client()
            app.quit()
    QTimer.singleShot(0, start)
    return app.exec()

if __name__ == "__main__":
    raise SystemExit(main())