# Ответ HTTPS ресурса с контрольным маркером.
# Модуль нужен для:
# - запуска многопоточного HTTPS-сервер на заданном IP-адресе и порту 443;
# - использования TLS версии 1.2 или выше;
# - загрузки сертификата и закрытого ключа;
# - возврат уникального маркера ресурса при запросе GET /;
# - возврат HTTP 404 при обращении к другому пути.
from argparse import ArgumentParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ssl

parser = ArgumentParser()
parser.add_argument("ip")
parser.add_argument("label")
parser.add_argument("cert")
parser.add_argument("key")
args = parser.parse_args()

# Сервис отдаёт маркер ресурса, по которому различаются результаты сетевых проб.
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        data = (args.label + "\n").encode("ascii")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
endpoint = ThreadingHTTPServer((args.ip, 443), Handler)

# Выделенный TLS-контекст защищает запросы к учебному ресурсу.
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.minimum_version = ssl.TLSVersion.TLSv1_2
tls.load_cert_chain(args.cert, args.key)
endpoint.socket = tls.wrap_socket(endpoint.socket, server_side=True)
endpoint.serve_forever()