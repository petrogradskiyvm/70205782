# Точка входа в десктопное программное обеспечение АС УЗСВ.
# Отвечает за инициализацию графической среды PySide6, создание главного окна и запуск приложения.

import argparse
import sys

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QMessageBox
from uzsv.desktop import Shell

def main():
    parser = argparse.ArgumentParser(
        description="АС УЗСВ"
    )
    # Аргумент запуска автономного демонстрационного режима.
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Автономный учебный режим"
    )
    options = parser.parse_args()
    app = QApplication([sys.argv[0]])
    app.setQuitOnLastWindowClosed(False)
    try:
        window = Shell(demo=options.demo)
    except (OSError, ValueError):
        QMessageBox.critical(
            None,
            "Настройки подключения",
            "Проверьте файл сертификата UZSV_API_CA."
        )
        return 2

    # Оконный цикл остается активным между входом и выходом.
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