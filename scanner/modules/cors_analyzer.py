"""
Módulo de Análise CORS (Cross-Origin Resource Sharing).
"""

import requests
import logging

logger = logging.getLogger(__name__)


class CORSAnalyzer:
    def __init__(self, url: str, timeout: int = 10):
        self.url = url
        self.timeout = timeout

    def analyze(self) -> dict:
        findings = []
        cors_info = {}

        test_origins = [
            "https://evil.com",
            "https://attacker.example.com",
            "null",
        ]

        try:
            # Testar sem Origin
            resp = requests.options(
                self.url,
                timeout=self.timeout,
                headers={"User-Agent": "SecurityScanner/1.0"},
                verify=False,
            )
            cors_info["default_acao"] = resp.headers.get("Access-Control-Allow-Origin", "Not Set")

            # Se permite qualquer origem
            if cors_info["default_acao"] == "*":
                allow_credentials = resp.headers.get("Access-Control-Allow-Credentials", "").lower()
                if allow_credentials == "true":
                    findings.append({
                        "title": "CORS permite qualquer origem com credenciais",
                        "severity": "critical",
                        "description": "O servidor permite requisições de qualquer origem com credenciais. "
                                       "Isso permite que qualquer site malicioso acesse dados autenticados do usuário.",
                        "recommendation": "Nunca combine 'Access-Control-Allow-Origin: *' com 'Access-Control-Allow-Credentials: true'. "
                                          "Defina origens específicas permitidas.",
                    })
                else:
                    findings.append({
                        "title": "CORS permite qualquer origem (*)",
                        "severity": "medium",
                        "description": "O servidor aceita requisições de qualquer origem. "
                                       "Embora sem credenciais, dados públicos podem ser consumidos por terceiros.",
                        "recommendation": "Configure origens específicas em vez de usar wildcard '*'.",
                    })

            # Testar com origens maliciosas
            for origin in test_origins:
                try:
                    resp = requests.get(
                        self.url,
                        timeout=self.timeout,
                        headers={
                            "Origin": origin,
                            "User-Agent": "SecurityScanner/1.0",
                        },
                        verify=False,
                    )
                    acao = resp.headers.get("Access-Control-Allow-Origin", "")
                    acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()

                    if acao == origin:
                        if acac == "true":
                            findings.append({
                                "title": f"CORS reflete origem arbitrária com credenciais: {origin}",
                                "severity": "critical",
                                "description": f"O servidor reflete a origem '{origin}' e permite credenciais. "
                                               "Um atacante pode roubar dados autenticados.",
                                "recommendation": "Implemente uma whitelist de origens permitidas no servidor.",
                            })
                        else:
                            findings.append({
                                "title": f"CORS reflete origem arbitrária: {origin}",
                                "severity": "high",
                                "description": f"O servidor reflete a origem '{origin}'. "
                                               "Origens maliciosas podem fazer requisições ao site.",
                                "recommendation": "Valide origens contra uma lista de domínios autorizados.",
                            })
                        cors_info[f"reflects_{origin}"] = True
                except requests.exceptions.RequestException:
                    pass

        except requests.exceptions.RequestException as e:
            findings.append({
                "title": "Erro na análise CORS",
                "severity": "info",
                "description": f"Não foi possível testar CORS: {e}",
                "recommendation": "Verifique a conectividade.",
            })

        if not findings:
            findings.append({
                "title": "Configuração CORS adequada",
                "severity": "info",
                "description": "Não foram detectadas configurações CORS perigosas.",
                "recommendation": "Continue monitorando as políticas CORS.",
            })

        return {"status": "ok", "findings": findings, "cors_config": cors_info}
