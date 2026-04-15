"""
Web Security Scanner — Interface Web com Flask.
"""

import os
import json
import uuid
import logging
import urllib3
from datetime import datetime, timezone
from flask import Flask, render_template, request, jsonify, send_from_directory, make_response

from scanner.core import SecurityScanner

# Suprimir warnings de SSL — a validação real é feita pelo módulo ssl_analyzer via cert store do SO
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Configurar logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = os.urandom(32)

# Diretório para salvar relatórios
REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

BROWSER_ID_COOKIE = "scanner_bid"


def _get_browser_id():
    """Retorna o ID do navegador atual (do cookie) ou None se não tiver."""
    bid = request.cookies.get(BROWSER_ID_COOKIE, "").strip()
    # Validar formato UUID para evitar manipulação
    try:
        uuid.UUID(bid)
        return bid
    except (ValueError, AttributeError):
        return None


def _set_browser_id_cookie(response, bid):
    """Define o cookie de browser ID na resposta."""
    response.set_cookie(
        BROWSER_ID_COOKIE,
        bid,
        max_age=60 * 60 * 24 * 365 * 2,  # 2 anos
        httponly=True,
        samesite="Lax",
    )
    return response


@app.route("/")
def index():
    """Página principal com o formulário de scan."""
    bid = _get_browser_id()
    response = make_response(render_template("index.html"))
    if not bid:
        bid = str(uuid.uuid4())
        _set_browser_id_cookie(response, bid)
    return response


@app.route("/scan", methods=["POST"])
def scan():
    """Executa o scan de segurança."""
    data = request.get_json()
    if not data or not data.get("url"):
        return jsonify({"error": "URL é obrigatória"}), 400

    url = data["url"].strip()

    # Validação básica da URL
    if not url or len(url) > 2048:
        return jsonify({"error": "URL inválida"}), 400

    # Bloquear scan em hosts internos/localhost
    from urllib.parse import urlparse
    parsed = urlparse(url if url.startswith(("http://", "https://")) else f"https://{url}")
    hostname = parsed.hostname or ""
    blocked = ["localhost", "127.0.0.1", "0.0.0.0", "::1"]
    if hostname in blocked or hostname.startswith("192.168.") or hostname.startswith("10.") or hostname.startswith("172."):
        return jsonify({"error": "Não é permitido escanear hosts locais ou internos"}), 403

    try:
        scanner = SecurityScanner(url, timeout=10)
        report = scanner.run_all()

        # Identificar navegador
        bid = _get_browser_id()
        if not bid:
            bid = str(uuid.uuid4())

        # Salvar relatório com browser ID no nome
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        safe_hostname = "".join(c if c.isalnum() or c in "-_." else "_" for c in hostname)
        filename = f"report_{bid}_{safe_hostname}_{timestamp}.json"
        filepath = os.path.join(REPORTS_DIR, filename)
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)

        report["report_file"] = filename
        response = make_response(jsonify(report))
        _set_browser_id_cookie(response, bid)
        return response

    except Exception as e:
        logger.exception("Erro durante o scan")
        return jsonify({"error": f"Erro durante o scan: {str(e)}"}), 500


@app.route("/reports")
def list_reports():
    """Lista relatórios salvos — apenas do navegador atual."""
    bid = _get_browser_id()
    if not bid:
        return jsonify([])

    prefix = f"report_{bid}_"
    files = []
    for f in sorted(os.listdir(REPORTS_DIR), reverse=True):
        if f.endswith(".json") and f.startswith(prefix):
            filepath = os.path.join(REPORTS_DIR, f)
            stat = os.stat(filepath)
            files.append({
                "filename": f,
                "size": stat.st_size,
                "created": datetime.fromtimestamp(stat.st_ctime, tz=timezone.utc).isoformat(),
            })
    return jsonify(files)


@app.route("/reports/<filename>")
def get_report(filename):
    """Retorna um relatório específico — somente se pertence ao navegador atual."""
    # Validar nome do arquivo para evitar path traversal
    if ".." in filename or "/" in filename or "\\" in filename:
        return jsonify({"error": "Nome de arquivo inválido"}), 400
    if not filename.endswith(".json"):
        return jsonify({"error": "Formato inválido"}), 400

    bid = _get_browser_id()
    if not bid or not filename.startswith(f"report_{bid}_"):
        return jsonify({"error": "Relatório não encontrado"}), 404

    return send_from_directory(REPORTS_DIR, filename)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
