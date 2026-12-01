# Основной модуль графического интерфейса АС УЗСВ.
# Отвечает за формирование главного окна приложения, размещение элементов управления, навигацию между формами
# и взаимодействие пользователя с функциями системы.

from PySide6.QtWidgets import (
    QDialog, QLabel, QMainWindow, QPushButton, QVBoxLayout, QWidget
)

from uzsv.login import LoginDialog
from uzsv.help import HelpDialog
from uzsv.client import ClientError, HttpClient

class Shell(QMainWindow):
    # Размещение в главном окне элементов навигации и строки состояния
    def __init__(self):
        super().__init__()
        self.setWindowTitle('АС УЗСВ')
        self.resize(840, 520)
        central = QWidget()
        layout = QVBoxLayout(central)
        layout.addWidget(QLabel('Управление защищенным сетевым взаимодействием'))
        self.state = QLabel('Стенд не подключен')
        layout.addWidget(self.state)
        self.client = HttpClient('http://127.0.0.1:8000')
        probe = QPushButton('Проверить работоспособность API')
        probe.clicked.connect(self.check_api)
        layout.addWidget(probe)
        enter = QPushButton('Вход')
        enter.clicked.connect(self.open_login)
        layout.addWidget(enter)
        layout.addStretch()
        self.setCentralWidget(central)
        self.menuBar().addAction('Информационная справка', lambda: HelpDialog(self).exec()) # lambda открывает новое окно по нажатию и сохраняет ссылку на главное окно как на родителя

    def open_panel(self):
        # Модальный диалог показывает панель поверх главного окна
        window = QDialog(self)
        window.setWindowTitle('Панель управления')
        layout = QVBoxLayout(window)
        layout.addWidget(QLabel('Подготовка подключения к стенду'))
        window.exec()

    # Обработчик получает результат формы после закрытия диалога
    def open_login(self):
        login = LoginDialog(self)
        if login.exec() == QDialog.DialogCode.Accepted:
            self.state.setText('Форма завершена. Сервер будет подключен в скором времени.')

    # Пробный запрос для проверки доступности API из настолько программного обеспечения
    def check_api(self):
        try:
            reply = self.client.call('GET', '/health/live')
            # Предотвращает возникновение ошибки KeyError, если сервер вернёт ответ без ключа status.
            # Дополнительно проверяется, что полученный ответ является словарём.
            self.state.setText('API доступен' if isinstance(reply, dict) and reply.get('status') == 'live' else 'Проверьте API')
        except ClientError as exc:
            self.state.setText(str(exc))