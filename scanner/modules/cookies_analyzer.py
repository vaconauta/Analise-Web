"""
Módulo de Análise de Cookies de Segurança.
"""

import requests
import logging

logger = logging.getLogger(__name__)


class CookiesAnalyzer:
    def __init__(self, url: str, timeout: int = 10):
        self.url = url
        self.timeout = timeout

    def analyze(self) -> dict:
        findings = []
        cookies_info = []

        try:
            session = requests.Session()
            resp = session.get(
                self.url,
                timeout=self.timeout,
                allow_redirects=True,
                verify=False,
                headers={"User-Agent": "SecurityScanner/1.0"},
            )

            for cookie in session.cookies:
                cookie_data = {
                    "name": cookie.name,
                    "domain": cookie.domain,
                    "path": cookie.path,
                    "secure": cookie.secure,
                    "httponly": bool(cookie._rest.get("HttpOnly", "")),
                    "samesite": cookie._rest.get("SameSite", "Not Set"),
                }
                cookies_info.append(cookie_data)

                # Cookie sem flag Secure
                if not cookie.secure:
                    findings.append({
                        "title": f"Cookie '{cookie.name}' sem flag Secure",
                        "severity": "medium",
                        "description": f"O cookie '{cookie.name}' pode ser transmitido via HTTP não criptografado.",
                        "recommendation": f"Adicione a flag 'Secure' ao cookie '{cookie.name}'.",
                    })

                # Cookie sem flag HttpOnly
                if not cookie_data["httponly"]:
                    findings.append({
                        "title": f"Cookie '{cookie.name}' sem flag HttpOnly",
                        "severity": "medium",
                        "description": f"O cookie '{cookie.name}' pode ser acessado via JavaScript, facilitando roubo em caso de XSS.",
                        "recommendation": f"Adicione a flag 'HttpOnly' ao cookie '{cookie.name}'.",
                    })

                # Cookie sem SameSite
                samesite = cookie_data["samesite"]
                if samesite in ("Not Set", "", None):
                    findings.append({
                        "title": f"Cookie '{cookie.name}' sem SameSite",
                        "severity": "low",
                        "description": f"O cookie '{cookie.name}' não tem atributo SameSite, podendo ser enviado em requisições cross-site (CSRF).",
                        "recommendation": f"Adicione 'SameSite=Lax' ou 'SameSite=Strict' ao cookie '{cookie.name}'.",
                    })

            # Verificar Set-Cookie no header diretamente (pega atributos que requests pode perder)
            set_cookie_headers = resp.headers.get("Set-Cookie", "")
            if set_cookie_headers and "session" in set_cookie_headers.lower():
                if "secure" not in set_cookie_headers.lower():
                    # Já reportado acima, mas reforçar se necessário
                    pass

        except requests.exceptions.RequestException as e:
            findings.append({
                "title": "Erro ao analisar cookies",
                "severity": "info",
                "description": f"Não foi possível acessar o site para análise de cookies: {e}",
                "recommendation": "Verifique a conectividade com o site.",
            })

        if not cookies_info:
            findings.append({
                "title": "Nenhum cookie detectado",
                "severity": "info",
                "description": "O site não define cookies na página principal.",
                "recommendation": "Verifique se cookies de sessão são definidos em páginas de login.",
            })

        return {"status": "ok", "findings": findings, "cookies": cookies_info}
