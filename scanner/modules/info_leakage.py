"""
Módulo de Vazamento de Informação — detecta dados sensíveis expostos.
"""

import re
import requests
import logging

logger = logging.getLogger(__name__)

# Padrões de informação sensível no HTML
SENSITIVE_PATTERNS = {
    "email_addresses": {
        "pattern": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
        "severity": "low",
        "title": "Endereços de email expostos",
        "description": "Endereços de email encontrados no código-fonte podem ser alvo de phishing e spam.",
    },
    "ip_addresses": {
        "pattern": r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
        "severity": "low",
        "title": "Endereços IP internos expostos",
        "description": "IPs internos no código-fonte revelam informações da infraestrutura.",
    },
    "api_keys": {
        "pattern": r"(?:api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*['\"][a-zA-Z0-9_\-]{16,}['\"]",
        "severity": "critical",
        "title": "Possível chave de API exposta",
        "description": "Uma chave de API foi encontrada no código-fonte do site.",
    },
    "aws_keys": {
        "pattern": r"(?:AKIA|ASIA)[A-Z0-9]{16}",
        "severity": "critical",
        "title": "Possível chave AWS exposta",
        "description": "Um padrão de chave AWS foi encontrado no código-fonte.",
    },
    "private_keys": {
        "pattern": r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----",
        "severity": "critical",
        "title": "Chave privada exposta",
        "description": "Uma chave privada criptográfica foi encontrada no código-fonte.",
    },
    "jwt_tokens": {
        "pattern": r"eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]+",
        "severity": "high",
        "title": "Token JWT exposto",
        "description": "Um token JWT foi encontrado no código-fonte. Pode conter dados sensíveis.",
    },
    "password_fields": {
        "pattern": r"(?:password|passwd|pwd|secret)\s*[:=]\s*['\"][^'\"]{3,}['\"]",
        "severity": "critical",
        "title": "Possível senha hardcoded",
        "description": "Uma possível senha foi encontrada diretamente no código-fonte.",
    },
    "database_strings": {
        "pattern": r"(?:mysql|postgres|mongodb|redis)://[^\s'\"<>]+",
        "severity": "critical",
        "title": "String de conexão de banco de dados exposta",
        "description": "Uma string de conexão de banco de dados foi encontrada, possivelmente com credenciais.",
    },
    "html_comments": {
        "pattern": r"<!--[\s\S]*?(?:TODO|FIXME|HACK|BUG|password|secret|token|key|CredEntial)[\s\S]*?-->",
        "severity": "medium",
        "title": "Comentário HTML com informação sensível",
        "description": "Comentários HTML contêm termos sensíveis que podem revelar informações internas.",
    },
    "source_maps": {
        "pattern": r"//[#@]\s*sourceMappingURL=\S+\.map",
        "severity": "low",
        "title": "Source maps expostos",
        "description": "Source maps permitem reconstruir o código-fonte original do JavaScript.",
    },
}

# IPs privados
PRIVATE_IP_RANGES = [
    r"10\.\d{1,3}\.\d{1,3}\.\d{1,3}",
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}",
    r"192\.168\.\d{1,3}\.\d{1,3}",
]


class InfoLeakageScanner:
    def __init__(self, url: str, timeout: int = 10):
        self.url = url
        self.timeout = timeout

    def analyze(self) -> dict:
        findings = []
        leakage_details = {}

        try:
            resp = requests.get(
                self.url,
                timeout=self.timeout,
                verify=False,
                headers={"User-Agent": "SecurityScanner/1.0"},
            )
            html = resp.text

            for check_name, check_info in SENSITIVE_PATTERNS.items():
                matches = re.findall(check_info["pattern"], html, re.IGNORECASE)
                if matches:
                    # Filtrar IP privados do check genérico de IP
                    if check_name == "ip_addresses":
                        private_ips = []
                        for ip in matches:
                            for priv_pattern in PRIVATE_IP_RANGES:
                                if re.match(priv_pattern, ip):
                                    private_ips.append(ip)
                                    break
                        if not private_ips:
                            continue
                        matches = private_ips

                    # Limitar quantidade para não sobrecarregar relatório
                    unique_matches = list(set(matches))[:5]
                    leakage_details[check_name] = unique_matches

                    findings.append({
                        "title": check_info["title"],
                        "severity": check_info["severity"],
                        "description": f"{check_info['description']} ({len(matches)} ocorrência(s) encontrada(s)).",
                        "recommendation": "Remova informações sensíveis do código-fonte público.",
                    })

            # Verificar erro stack traces
            stack_patterns = [
                r"Traceback \(most recent call last\)",
                r"at \w+\.\w+\([\w/\\]+\.java:\d+\)",
                r"Fatal error:.*on line \d+",
                r"Unhandled Exception:",
                r"Stack Trace:",
            ]
            for pattern in stack_patterns:
                if re.search(pattern, html, re.IGNORECASE):
                    findings.append({
                        "title": "Stack trace / erro detalhado exposto",
                        "severity": "high",
                        "description": "A página exibe mensagens de erro detalhadas que revelam caminhos e estrutura interna.",
                        "recommendation": "Desative mensagens de erro detalhadas em produção. Use páginas de erro genéricas.",
                    })
                    break

            # Verificar listagem de diretório
            if "<title>Index of" in html or "Directory listing" in html.lower():
                findings.append({
                    "title": "Listagem de diretório habilitada",
                    "severity": "high",
                    "description": "O servidor permite listar o conteúdo dos diretórios.",
                    "recommendation": "Desative a listagem de diretórios na configuração do servidor web.",
                })

        except requests.exceptions.RequestException as e:
            findings.append({
                "title": "Erro na análise de vazamento",
                "severity": "info",
                "description": f"Não foi possível analisar: {e}",
                "recommendation": "Verifique a conectividade.",
            })

        return {"status": "ok", "findings": findings, "leakage_details": leakage_details}
