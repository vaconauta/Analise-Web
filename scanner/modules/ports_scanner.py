"""
Módulo de Scan de Portas — verifica portas comuns abertas.
"""

import socket
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed

logger = logging.getLogger(__name__)

# Portas comuns e seus serviços
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1434: "MSSQL Browser",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP Proxy",
    8443: "HTTPS Alt",
    27017: "MongoDB",
}

# Portas que representam risco se expostas
RISKY_PORTS = {
    21: ("medium", "FTP expõe dados de autenticação em texto puro."),
    23: ("high", "Telnet transmite tudo em texto puro incluindo senhas."),
    445: ("high", "SMB exposto é alvo frequente de ransomware e worms."),
    1433: ("critical", "Banco SQL Server exposto diretamente à internet."),
    1434: ("high", "SQL Server Browser exposto permite enumeração."),
    3306: ("critical", "Banco MySQL exposto diretamente à internet."),
    3389: ("high", "RDP exposto é alvo de ataques de força bruta."),
    5432: ("critical", "Banco PostgreSQL exposto diretamente à internet."),
    5900: ("high", "VNC exposto pode permitir acesso remoto não autorizado."),
    6379: ("critical", "Redis exposto geralmente não tem autenticação por padrão."),
    27017: ("critical", "MongoDB exposto geralmente não tem autenticação por padrão."),
}


class PortsScanner:
    def __init__(self, hostname: str, timeout: int = 10):
        self.hostname = hostname
        self.timeout = min(timeout, 3)  # timeout menor para scan de portas

    def analyze(self) -> dict:
        findings = []
        open_ports = []

        def _check_port(port: int) -> tuple:
            try:
                with socket.create_connection((self.hostname, port), timeout=self.timeout):
                    return (port, True)
            except (socket.timeout, ConnectionRefusedError, OSError):
                return (port, False)

        with ThreadPoolExecutor(max_workers=20) as executor:
            futures = {executor.submit(_check_port, port): port for port in COMMON_PORTS}
            for future in as_completed(futures):
                port, is_open = future.result()
                if is_open:
                    service = COMMON_PORTS[port]
                    open_ports.append({"port": port, "service": service})

                    if port in RISKY_PORTS:
                        severity, desc = RISKY_PORTS[port]
                        findings.append({
                            "title": f"Porta {port} ({service}) aberta",
                            "severity": severity,
                            "description": desc,
                            "recommendation": f"Feche a porta {port} ou restrinja acesso via firewall/VPN.",
                        })

        open_ports.sort(key=lambda x: x["port"])

        if not findings and open_ports:
            findings.append({
                "title": "Portas abertas sem risco elevado",
                "severity": "info",
                "description": f"Portas abertas detectadas: {', '.join(str(p['port']) for p in open_ports)}.",
                "recommendation": "Mantenha apenas portas necessárias abertas e monitore acessos.",
            })

        return {"status": "ok", "findings": findings, "open_ports": open_ports}
