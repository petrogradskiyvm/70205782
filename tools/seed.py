import getpass
import sys

from argon2 import PasswordHasher
import psycopg

# Пароли учебных записей вводятся локально и сохраняются в виде хэшей.
ACCOUNTS =(
    ('sec_lab', 'sec', 'Администратор ИБ'),
    ('net_lab', 'net', 'Сетевой администратор'),
    ('staff_lab', 'staff', 'Сотрудник'),
    ('staff_two', 'staff', 'Контрольный сотрудник'), # Второй сотрудник нужен для убеждения, что пользователи
                                                # с одинаковыми ролями не имеют доступа к инфомрации друг друга
)

if __name__ == '__main__':
    hasher = PasswordHasher()
    with psycopg.connect(sys.argv[1]) as db:
        db.execute('SET ROLE uzsv_owner')
        for name, role, label in ACCOUNTS:
            if db.execute('SELECT id FROM users WHERE username=%s', (name,)).fetchone ():
                print('существует', name)
                continue
            password = getpass.getpass(f'Новый пароль для {name}:')
            if len(password) < 8 or password != getpass.getpass ('Повторите:'): # 8 символов взято для примера
                raise SystemExit('Нужны совпадающие пароли из 8 и более символов')
            db.execute(
                'INSERT INTO users(username, role, display_name, password_hash) VALUES (%s, %s, %s, %s)',
                (name, role, label, hasher.hash(password))
            )
            print('Добавлен', name)