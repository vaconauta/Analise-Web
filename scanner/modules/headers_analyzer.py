"""
Módulo de Análise de Headers HTTP de Segurança.
"""

import requests
import logging

logger = logging.getLogger(__name__)

# Headers de segurança esperados e suas descrições
SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "severity": "high",
        "description": "HSTS não configurado. O navegador pode acessar o site via HTTP inseguro.",
        "recommendation": "Adicione o header 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload'.",
    },
    "Content-Security-Policy": {
        "severity": "high",
        "description": "CSP não configurado. O site é vulnerável a ataques XSS e injeção de conteúdo.",
        "recommendation": "Configure uma Content-Security-Policy restritiva, limitando origens de scripts e recursos.",
    },
    "X-Content-Type-Options": {
        "severity": "medium",
        "description": "Header ausente. O navegador pode interpretar tipos MIME incorretamente (MIME sniffing).",
        "recommendation": "Adicione 'X-Content-Type-Options: nosniff'.",
    },
    "X-Frame-Options": {
        "severity": "medium",
        "description": "Sem proteção contra clickjacking. O site pode ser carregado em iframes maliciosos.",
        "recommendation": "Adicione 'X-Frame-Options: DENY' ou 'SAMEORIGIN'.",
    },
    "Referrer-Policy": {
        "severity": "low",
        "description": "Sem política de referrer. Informações de URL podem vazar para sites externos.",
        "recommendation": "Adicione 'Referrer-Policy: strict-origin-when-cross-origin'.",
    },
    "Permissions-Policy": {
        "severity": "low",
        "description": "Sem política de permissões. Recursos como câmera, microfone e geolocalização não estão restringidos.",
        "recommendation": "Configure 'Permissions-Policy' para restringir acesso a APIs sensíveis.",
    },
    "X-XSS-Protection": {
        "severity": "low",
        "description": "Header de proteção XSS ausente. Navegadores antigos ficam sem filtro XSS.",
        "recommendation": "Adicione 'X-XSS-Protection: 1; mode=block' (ou confie na CSP em navegadores modernos).",
    },
}

# Headers que expõem informação desnecessariamente
INFORMATION_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]


class HeadersAnalyzer:
    def __init__(self, url: str, timeout: int = 10):
        self.url = url
        self.timeout = timeout

    def analyze(self) -> dict:
        findings = []
        headers_found = {}

        try:
            resp = requests.get(
                self.url,
                timeout=self.timeout,
                allow_redirects=True,
                verify=False,
                headers={"User-Agent": "SecurityScanner/1.0"},
            )
            headers_found = dict(resp.headers)

            # Verificar headers de segurança ausentes
            for header_name, info in SECURITY_HEADERS.items():
                if header_name.lower() not in {k.lower() for k in resp.headers}:
                    findings.append({
                        "title": f"Header ausente: {header_name}",
                        "severity": info["severity"],
                        "description": info["description"],
                        "recommendation": info["recommendation"],
                    })

            # Verificar CSP 'unsafe-inline' ou 'unsafe-eval'
            csp = resp.headers.get("Content-Security-Policy", "")
            if csp:
                if "'unsafe-inline'" in csp:
                    findings.append({
                        "title": "CSP permite 'unsafe-inline'",
                        "severity": "medium",
                        "description": "A política CSP permite scripts inline, reduzindo a proteção contra XSS.",
                        "recommendation": "Remova 'unsafe-inline' e utilize nonces ou hashes para scripts inline.",
                    })
                if "'unsafe-eval'" in csp:
                    findings.append({
                        "title": "CSP permite 'unsafe-eval'",
                        "severity": "medium",
                        "description": "A política CSP permite eval(), facilitando exploração de XSS.",
                        "recommendation": "Remova 'unsafe-eval' da CSP e refatore o código que depende de eval().",
                    })

            # Verificar headers que vazam informação
            for header_name in INFORMATION_HEADERS:
                value = resp.headers.get(header_name)
                if value:
                    findings.append({
                        "title": f"Informação exposta: {header_name}",
                        "severity": "low",
                        "description": f"O header '{header_name}: {value}' revela tecnologia do servidor.",
                        "recommendation": f"Remova ou ofusque o header '{header_name}' na configuração do servidor.",
                    })

            # Verificar HSTS mal configurado
            hsts = resp.headers.get("Strict-Transport-Security", "")
            if hsts:
                if "includeSubDomains" not in hsts:
                    findings.append({
                        "title": "HSTS sem includeSubDomains",
                        "severity": "low",
                        "description": "HSTS não inclui subdomínios, que podem ser acessados via HTTP.",
                        "recommendation": "Adicione 'includeSubDomains' ao header HSTS.",
                    })
                # Verificar max-age mínimo
                try:
                    max_age = int(hsts.split("max-age=")[1].split(";")[0].strip())
                    if max_age < 15768000:  # 6 meses
                        findings.append({
                            "title": "HSTS com max-age curto",
                            "severity": "low",
                            "description": f"HSTS max-age é {max_age}s. Recomendado mínimo de 6 meses (15768000s).",
                            "recommendation": "Aumente o max-age do HSTS para pelo menos 31536000 (1 ano).",
                        })
                except (IndexError, ValueError):
                    pass

        except requests.exceptions.RequestException as e:
            findings.append({
                "title": "Erro ao acessar o site",
                "severity": "high",
                "description": f"Não foi possível acessar o site: {e}",
                "recommendation": "Verifique se o site está acessível.",
            })

        return {"status": "ok", "findings": findings, "headers": headers_found}
