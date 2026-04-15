"""
Módulo de Scan de Diretórios e Arquivos Sensíveis.
"""

import uuid
import requests
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed

logger = logging.getLogger(__name__)

# Caminhos que não devem estar acessíveis publicamente
SENSITIVE_PATHS = [
    # Painéis administrativos
    "/admin", "/admin/", "/administrator/", "/wp-admin/", "/wp-login.php",
    "/manager/", "/panel/", "/cpanel/", "/phpmyadmin/",
    # Arquivos de configuração
    "/.env", "/config.php", "/config.yml", "/config.json",
    "/wp-config.php", "/web.config", "/appsettings.json",
    "/database.yml", "/settings.py",
    # Controle de versão
    "/.git/HEAD", "/.git/config", "/.svn/entries", "/.hg/",
    # Backups e logs
    "/backup/", "/backups/", "/db.sql", "/dump.sql",
    "/error.log", "/access.log", "/debug.log",
    "/backup.zip", "/backup.tar.gz", "/site.zip",
    # Informações do servidor
    "/server-status", "/server-info",
    "/phpinfo.php", "/info.php", "/test.php",
    # APIs e documentação
    "/api/", "/api/v1/", "/swagger/", "/swagger-ui/",
    "/api-docs/", "/graphql",
    # Robots e sitemap
    "/robots.txt", "/sitemap.xml",
    # Arquivos sensíveis
    "/.htaccess", "/.htpasswd", "/crossdomain.xml",
    "/clientaccesspolicy.xml", "/.well-known/security.txt",
    # Node/JS
    "/package.json", "/package-lock.json",
    "/node_modules/", "/.npmrc",
    # Docker/CI
    "/Dockerfile", "/docker-compose.yml",
    "/.github/", "/.gitlab-ci.yml",
]

CRITICAL_PATHS = {
    "/.env", "/.git/HEAD", "/.git/config", "/config.php",
    "/wp-config.php", "/db.sql", "/dump.sql", "/phpinfo.php",
    "/.htpasswd", "/appsettings.json", "/database.yml",
    "/backup.zip", "/backup.tar.gz", "/site.zip",
    "/settings.py",
}


class DirectoriesScanner:
    def __init__(self, url: str, timeout: int = 10):
        self.url = url.rstrip("/")
        self.timeout = timeout

    def analyze(self) -> dict:
        findings = []
        accessible_paths = []

        # Baseline: requisitar uma URL aleatória que NÃO existe para detectar
        # SPAs/catch-all que retornam 200 para qualquer path.
        baseline_body = None
        baseline_length = None
        try:
            random_path = f"/_{uuid.uuid4().hex[:12]}_nonexistent"
            baseline_resp = requests.get(
                f"{self.url}{random_path}",
                timeout=self.timeout,
                allow_redirects=False,
                verify=False,
                headers={"User-Agent": "SecurityScanner/1.0"},
            )
            if baseline_resp.status_code == 200:
                baseline_body = baseline_resp.text
                baseline_length = len(baseline_resp.content)
                logger.info(
                    "Baseline detectado: site retorna 200 para paths inexistentes (length=%d). "
                    "Respostas idênticas serão ignoradas.",
                    baseline_length,
                )
        except requests.exceptions.RequestException:
            pass

        def _is_baseline(resp) -> bool:
            """Verifica se a resposta é idêntica à baseline (catch-all/SPA)."""
            if baseline_length is None:
                return False
            # Comparar tamanho exato — SPAs retornam sempre o mesmo HTML
            if len(resp.content) == baseline_length:
                return True
            # Tolerância de ±50 bytes para pequenas variações dinâmicas
            if abs(len(resp.content) - baseline_length) < 50 and baseline_body:
                # Se o corpo é muito parecido, é catch-all
                return resp.text == baseline_body
            return False

        def _check_path(path: str) -> dict | None:
            try:
                resp = requests.get(
                    f"{self.url}{path}",
                    timeout=self.timeout,
                    allow_redirects=False,
                    verify=False,
                    headers={"User-Agent": "SecurityScanner/1.0"},
                )
                if resp.status_code == 200:
                    content_length = len(resp.content)
                    if content_length > 0 and not _is_baseline(resp):
                        # Validação extra: verificar se o conteúdo é relevante ao path
                        content_type = resp.headers.get("Content-Type", "").lower()
                        return {
                            "path": path,
                            "status_code": resp.status_code,
                            "content_length": content_length,
                            "content_type": content_type,
                        }
                elif resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("Location", "")
                    if "login" not in location.lower():
                        return {
                            "path": path,
                            "status_code": resp.status_code,
                            "redirect_to": location,
                        }
            except requests.exceptions.RequestException:
                pass
            return None

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = {executor.submit(_check_path, path): path for path in SENSITIVE_PATHS}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    path = result["path"]
                    accessible_paths.append(result)

                    if path in CRITICAL_PATHS:
                        severity = "critical"
                        desc = f"Arquivo crítico acessível: {path}. Pode conter credenciais, configurações ou dados do banco."
                    elif path in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt"):
                        severity = "info"
                        desc = f"Arquivo público encontrado: {path}."
                    elif "/admin" in path or "/panel" in path or "/manager" in path:
                        severity = "high"
                        desc = f"Painel administrativo acessível: {path}."
                    elif path.startswith("/.git"):
                        severity = "critical"
                        desc = f"Repositório Git exposto: {path}. Código-fonte pode ser baixado."
                    elif "swagger" in path or "api-docs" in path:
                        severity = "medium"
                        desc = f"Documentação de API exposta: {path}."
                    elif "backup" in path or path.endswith((".sql", ".zip", ".tar.gz")):
                        severity = "critical"
                        desc = f"Arquivo de backup acessível: {path}."
                    elif "log" in path:
                        severity = "high"
                        desc = f"Arquivo de log acessível: {path}. Pode conter dados sensíveis."
                    else:
                        severity = "medium"
                        desc = f"Recurso sensível acessível: {path}."

                    rec = f"Bloqueie o acesso público a '{path}' via configuração do servidor web."
                    if severity != "info":
                        findings.append({
                            "title": f"Recurso exposto: {path}",
                            "severity": severity,
                            "description": desc,
                            "recommendation": rec,
                        })

        accessible_paths.sort(key=lambda x: x["path"])

        return {"status": "ok", "findings": findings, "accessible_paths": accessible_paths}
