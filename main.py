# Точка входа в десктопное программное обеспечение АС УЗСВ.
# Отвечает за инициализацию графической среды PySide6, создание главного окна и запуск приложения.

import sys

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication
from uzsv.desktop import Shell

def main():
    app = QApplication(sys.argv)
    # Приложение не завершается при переходе между диалоговыми окнами.
    app.setQuitOnLastWindowClosed(False)
    window = Shell()
    # Запуск пользовательского сеанса после инициализации PySide6.
    def start():
        try:
            window.run()
        finally:
            app.quit()
    QTimer.singleShot(0, start)
    return app.exec()

if __name__ == '__main__':
    raise SystemExit(main())