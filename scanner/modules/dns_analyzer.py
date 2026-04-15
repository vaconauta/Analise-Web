"""
Módulo de Análise DNS — verifica configurações DNS de segurança.
"""

import socket
import logging

logger = logging.getLogger(__name__)


def _safe_dns_resolve(hostname: str, record_type: str = "A") -> list:
    """Resolve DNS sem depender de dnspython."""
    results = []
    try:
        if record_type == "A":
            infos = socket.getaddrinfo(hostname, None, socket.AF_INET)
            results = list({info[4][0] for info in infos})
        elif record_type == "AAAA":
            infos = socket.getaddrinfo(hostname, None, socket.AF_INET6)
            results = list({info[4][0] for info in infos})
    except socket.gaierror:
        pass
    return results


class DNSAnalyzer:
    def __init__(self, hostname: str):
        self.hostname = hostname

    def analyze(self) -> dict:
        findings = []
        dns_info = {}

        # Resolver A records
        a_records = _safe_dns_resolve(self.hostname, "A")
        dns_info["a_records"] = a_records

        aaaa_records = _safe_dns_resolve(self.hostname, "AAAA")
        dns_info["aaaa_records"] = aaaa_records

        if not a_records and not aaaa_records:
            findings.append({
                "title": "DNS não resolve",
                "severity": "high",
                "description": f"O hostname '{self.hostname}' não resolve para nenhum endereço IP.",
                "recommendation": "Verifique a configuração DNS do domínio.",
            })
            return {"status": "ok", "findings": findings, "dns": dns_info}

        # Tentar verificar SPF, DKIM, DMARC via TXT (para domínios de email)
        try:
            import dns.resolver
            has_dnspython = True
        except ImportError:
            has_dnspython = False

        if has_dnspython:
            try:
                # SPF
                txt_records = dns.resolver.resolve(self.hostname, "TXT")
                spf_found = False
                dmarc_found = False
                txt_list = []

                for record in txt_records:
                    txt_value = record.to_text().strip('"')
                    txt_list.append(txt_value)
                    if "v=spf1" in txt_value:
                        spf_found = True
                        if "+all" in txt_value:
                            findings.append({
                                "title": "SPF com política permissiva (+all)",
                                "severity": "high",
                                "description": "O registro SPF usa '+all', permitindo que qualquer servidor envie emails em nome do domínio.",
                                "recommendation": "Altere '+all' para '-all' ou '~all' no registro SPF.",
                            })

                if not spf_found:
                    findings.append({
                        "title": "Registro SPF ausente",
                        "severity": "medium",
                        "description": "Sem SPF, emails fraudulentos podem ser enviados usando seu domínio.",
                        "recommendation": "Configure um registro SPF TXT no DNS.",
                    })

                dns_info["txt_records"] = txt_list

                # DMARC
                try:
                    dmarc_records = dns.resolver.resolve(f"_dmarc.{self.hostname}", "TXT")
                    for record in dmarc_records:
                        txt_value = record.to_text().strip('"')
                        if "v=DMARC1" in txt_value:
                            dmarc_found = True
                            if "p=none" in txt_value:
                                findings.append({
                                    "title": "DMARC em modo 'none' (apenas monitoramento)",
                                    "severity": "low",
                                    "description": "DMARC está configurado mas não rejeita emails falsificados.",
                                    "recommendation": "Altere a política DMARC para 'quarantine' ou 'reject'.",
                                })
                except Exception:
                    pass

                if not dmarc_found:
                    findings.append({
                        "title": "Registro DMARC ausente",
                        "severity": "medium",
                        "description": "Sem DMARC, não há política de autenticação de emails para o domínio.",
                        "recommendation": "Configure um registro DMARC no DNS (ex: _dmarc.seudominio.com).",
                    })

                # MX Records
                try:
                    mx_records = dns.resolver.resolve(self.hostname, "MX")
                    mx_list = [f"{r.preference} {r.exchange}" for r in mx_records]
                    dns_info["mx_records"] = mx_list
                except Exception:
                    dns_info["mx_records"] = []

                # NS Records
                try:
                    ns_records = dns.resolver.resolve(self.hostname, "NS")
                    ns_list = [str(r) for r in ns_records]
                    dns_info["ns_records"] = ns_list
                except Exception:
                    dns_info["ns_records"] = []

            except Exception as e:
                logger.debug("Erro ao consultar registros DNS: %s", e)
        else:
            findings.append({
                "title": "Análise DNS avançada indisponível",
                "severity": "info",
                "description": "O módulo 'dnspython' não está instalado. SPF, DMARC e outros registros não foram verificados.",
                "recommendation": "Instale 'dnspython' para análise DNS completa: pip install dnspython.",
            })

        return {"status": "ok", "findings": findings, "dns": dns_info}
