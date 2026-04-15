"""
Módulo de Detecção de Injeção — testa indicadores superficiais de SQL Injection e XSS.
NOTA: Este módulo faz testes NÃO INVASIVOS apenas no seu próprio site.
"""

import re
import requests
import logging
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

logger = logging.getLogger(__name__)

# Payloads de teste (benignos — apenas detectam reflexão ou erro)
XSS_PROBES = [
    '<script>alert(1)</script>',
    '"><img src=x onerror=alert(1)>',
    "';alert(1)//",
]

SQLI_PROBES = [
    "'",
    "' OR '1'='1",
    "1' AND '1'='1",
    "1; DROP TABLE test--",
]

# Padrões de erro SQL em respostas
SQL_ERROR_PATTERNS = [
    r"SQL syntax.*MySQL",
    r"Warning.*mysql_",
    r"Warning.*mysqli_",
    r"PostgreSQL.*ERROR",
    r"ORA-\d{5}",
    r"Microsoft.*ODBC.*SQL Server",
    r"Unclosed quotation mark",
    r"SQLSTATE\[",
    r"pg_query\(\)",
    r"sqlite3\.OperationalError",
    r"com\.mysql\.jdbc",
]


class InjectionScanner:
    def __init__(self, url: str, timeout: int = 10):
        self.url = url
        self.timeout = timeout

    def analyze(self) -> dict:
        findings = []

        # Testar reflexão XSS na URL
        parsed = urlparse(self.url)
        params = parse_qs(parsed.query)

        if params:
            findings.extend(self._test_xss_params(parsed, params))
            findings.extend(self._test_sqli_params(parsed, params))
        else:
            findings.append({
                "title": "Sem parâmetros na URL para teste de injeção",
                "severity": "info",
                "description": "A URL não contém parâmetros GET para testar injeção. "
                               "Formulários POST e parâmetros dinâmicos devem ser testados manualmente.",
                "recommendation": "Execute testes de injeção em formulários e endpoints com parâmetros.",
            })

        # Verificar forms na página
        findings.extend(self._check_forms())

        return {"status": "ok", "findings": findings}

    def _test_xss_params(self, parsed, params: dict) -> list:
        findings = []
        for param_name in params:
            for probe in XSS_PROBES:
                try:
                    test_params = {k: v[0] for k, v in params.items()}
                    test_params[param_name] = probe
                    test_url = urlunparse((
                        parsed.scheme, parsed.netloc, parsed.path,
                        parsed.params, urlencode(test_params), parsed.fragment
                    ))
                    resp = requests.get(
                        test_url,
                        timeout=self.timeout,
                        verify=False,
                        headers={"User-Agent": "SecurityScanner/1.0"},
                    )
                    if probe in resp.text:
                        findings.append({
                            "title": f"Possível XSS refletido no parâmetro '{param_name}'",
                            "severity": "critical",
                            "description": f"O payload de teste foi refletido sem sanitização no parâmetro '{param_name}'.",
                            "recommendation": "Sanitize todas as entradas do usuário e utilize Content-Security-Policy.",
                        })
                        break  # Um positivo por parâmetro é suficiente
                except requests.exceptions.RequestException:
                    pass
        return findings

    def _test_sqli_params(self, parsed, params: dict) -> list:
        findings = []
        for param_name in params:
            for probe in SQLI_PROBES:
                try:
                    test_params = {k: v[0] for k, v in params.items()}
                    test_params[param_name] = probe
                    test_url = urlunparse((
                        parsed.scheme, parsed.netloc, parsed.path,
                        parsed.params, urlencode(test_params), parsed.fragment
                    ))
                    resp = requests.get(
                        test_url,
                        timeout=self.timeout,
                        verify=False,
                        headers={"User-Agent": "SecurityScanner/1.0"},
                    )
                    for pattern in SQL_ERROR_PATTERNS:
                        if re.search(pattern, resp.text, re.IGNORECASE):
                            findings.append({
                                "title": f"Possível SQL Injection no parâmetro '{param_name}'",
                                "severity": "critical",
                                "description": f"O parâmetro '{param_name}' retornou erro SQL ao receber payload de teste. "
                                               "Isso indica que a entrada não é sanitizada.",
                                "recommendation": "Utilize consultas parametrizadas (prepared statements) e nunca concatene "
                                                   "entrada do usuário em queries SQL.",
                            })
                            return findings  # Sair ao primeiro positivo
                except requests.exceptions.RequestException:
                    pass
        return findings

    def _check_forms(self) -> list:
        findings = []
        try:
            resp = requests.get(
                self.url,
                timeout=self.timeout,
                verify=False,
                headers={"User-Agent": "SecurityScanner/1.0"},
            )
            html = resp.text.lower()

            # Verificar formulários sem CSRF token
            forms = re.findall(r"<form[^>]*>.*?</form>", html, re.DOTALL)
            for form in forms:
                if "method" in form and ("post" in form):
                    has_csrf = any(
                        token in form
                        for token in ["csrf", "_token", "authenticity_token", "csrfmiddleware"]
                    )
                    if not has_csrf:
                        findings.append({
                            "title": "Formulário POST sem proteção CSRF aparente",
                            "severity": "medium",
                            "description": "Um formulário POST não parece ter token CSRF, podendo ser vulnerável a Cross-Site Request Forgery.",
                            "recommendation": "Implemente tokens CSRF em todos os formulários que alteram estado.",
                        })
                        break  # Reportar uma vez

            # Verificar autocomplete em campos de senha
            if 'type="password"' in html or "type='password'" in html:
                if 'autocomplete="off"' not in html and "autocomplete='off'" not in html:
                    findings.append({
                        "title": "Campo de senha sem autocomplete='off'",
                        "severity": "low",
                        "description": "Campos de senha podem ser preenchidos automaticamente pelo navegador.",
                        "recommendation": "Adicione autocomplete='off' ou autocomplete='new-password' em campos sensíveis.",
                    })

        except requests.exceptions.RequestException:
            pass
        return findings
