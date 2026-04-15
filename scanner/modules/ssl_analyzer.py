"""
Módulo de Análise SSL/TLS — verifica certificado, protocolos e cifras.
"""

import ssl
import socket
from datetime import datetime, timezone
import logging

logger = logging.getLogger(__name__)


class SSLAnalyzer:
    def __init__(self, url: str, hostname: str, timeout: int = 10):
        self.url = url
        self.hostname = hostname
        self.timeout = timeout
        self.port = 443

    def analyze(self) -> dict:
        findings = []
        cert_info = {}

        if not self.url.startswith("https"):
            findings.append({
                "title": "Site não usa HTTPS",
                "severity": "critical",
                "description": "O site não utiliza conexão HTTPS. Todos os dados trafegam sem criptografia.",
                "recommendation": "Configure um certificado SSL/TLS válido e redirecione todo tráfego HTTP para HTTPS.",
            })
            return {"status": "fail", "findings": findings, "certificate": {}}

        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.hostname, self.port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                    cert = ssock.getpeercert()
                    protocol = ssock.version()
                    cipher = ssock.cipher()

                    cert_info = self._parse_cert(cert)
                    cert_info["protocol"] = protocol
                    cert_info["cipher_suite"] = cipher[0] if cipher else "Unknown"
                    cert_info["cipher_bits"] = cipher[2] if cipher else 0

                    # Verificar expiração
                    if cert_info.get("not_after"):
                        expiry = datetime.strptime(cert_info["not_after"], "%b %d %H:%M:%S %Y %Z")
                        days_left = (expiry - datetime.now()).days
                        cert_info["days_until_expiry"] = days_left

                        if days_left < 0:
                            findings.append({
                                "title": "Certificado SSL expirado",
                                "severity": "critical",
                                "description": f"O certificado expirou há {abs(days_left)} dias.",
                                "recommendation": "Renove o certificado SSL imediatamente.",
                            })
                        elif days_left < 30:
                            findings.append({
                                "title": "Certificado SSL próximo do vencimento",
                                "severity": "high",
                                "description": f"O certificado expira em {days_left} dias.",
                                "recommendation": "Renove o certificado SSL em breve.",
                            })

                    # Verificar protocolo fraco
                    if protocol in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
                        findings.append({
                            "title": f"Protocolo inseguro: {protocol}",
                            "severity": "high",
                            "description": f"O servidor utiliza {protocol}, que possui vulnerabilidades conhecidas.",
                            "recommendation": "Configure o servidor para usar TLS 1.2 ou superior.",
                        })

                    # Verificar bits da cifra
                    if cipher and cipher[2] < 128:
                        findings.append({
                            "title": "Cifra de criptografia fraca",
                            "severity": "high",
                            "description": f"A cifra utilizada tem apenas {cipher[2]} bits.",
                            "recommendation": "Configure o servidor para utilizar cifras com no mínimo 128 bits (recomendado 256).",
                        })

        except ssl.SSLCertVerificationError as e:
            findings.append({
                "title": "Certificado SSL inválido",
                "severity": "critical",
                "description": f"O certificado não pôde ser validado: {e}",
                "recommendation": "Utilize um certificado emitido por uma Autoridade Certificadora reconhecida.",
            })
        except ssl.SSLError as e:
            findings.append({
                "title": "Erro na conexão SSL",
                "severity": "high",
                "description": f"Erro ao estabelecer conexão SSL: {e}",
                "recommendation": "Verifique a configuração SSL do servidor.",
            })
        except (socket.timeout, ConnectionRefusedError, OSError) as e:
            findings.append({
                "title": "Porta 443 inacessível",
                "severity": "high",
                "description": f"Não foi possível conectar na porta 443: {e}",
                "recommendation": "Verifique se o servidor está acessível e a porta 443 está aberta.",
            })

        # Testar protocolos inseguros
        for proto_name, proto_const in [("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)]:
            if self._test_protocol(proto_const):
                findings.append({
                    "title": f"Protocolo {proto_name} habilitado",
                    "severity": "medium",
                    "description": f"O servidor aceita conexões {proto_name}, considerado inseguro.",
                    "recommendation": f"Desabilite {proto_name} no servidor.",
                })

        if not findings:
            findings.append({
                "title": "Configuração SSL/TLS adequada",
                "severity": "info",
                "description": "O certificado é válido e os protocolos estão atualizados.",
                "recommendation": "Continue monitorando a validade do certificado.",
            })

        return {"status": "ok", "findings": findings, "certificate": cert_info}

    def _test_protocol(self, tls_version) -> bool:
        """Testa se um protocolo específico está habilitado."""
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = tls_version
            ctx.maximum_version = tls_version
            with socket.create_connection((self.hostname, self.port), timeout=3) as sock:
                with ctx.wrap_socket(sock, server_hostname=self.hostname) as ssock:
                    return True
        except Exception:
            return False

    @staticmethod
    def _parse_cert(cert: dict) -> dict:
        subject = dict(x[0] for x in cert.get("subject", ()))
        issuer = dict(x[0] for x in cert.get("issuer", ()))
        san = [entry[1] for entry in cert.get("subjectAltName", ())]
        return {
            "common_name": subject.get("commonName", ""),
            "organization": subject.get("organizationName", ""),
            "issuer": issuer.get("organizationName", ""),
            "issuer_cn": issuer.get("commonName", ""),
            "not_before": cert.get("notBefore", ""),
            "not_after": cert.get("notAfter", ""),
            "serial_number": cert.get("serialNumber", ""),
            "subject_alt_names": san,
        }
