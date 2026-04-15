"""
Core Security Scanner - Orquestra todos os módulos de análise.
"""

import time
import logging
from urllib.parse import urlparse
from datetime import datetime, timezone

from scanner.modules.ssl_analyzer import SSLAnalyzer
from scanner.modules.headers_analyzer import HeadersAnalyzer
from scanner.modules.cookies_analyzer import CookiesAnalyzer
from scanner.modules.ports_scanner import PortsScanner
from scanner.modules.directories_scanner import DirectoriesScanner
from scanner.modules.cors_analyzer import CORSAnalyzer
from scanner.modules.tech_fingerprint import TechFingerprint
from scanner.modules.dns_analyzer import DNSAnalyzer
from scanner.modules.injection_scanner import InjectionScanner
from scanner.modules.info_leakage import InfoLeakageScanner

logger = logging.getLogger(__name__)


class SecurityScanner:
    """Orquestra a análise de segurança completa de um site."""

    RISK_WEIGHTS = {
        "critical": 10,
        "high": 7,
        "medium": 4,
        "low": 1,
        "info": 0,
    }

    def __init__(self, url: str, timeout: int = 10):
        self.original_url = url
        self.url = self._normalize_url(url)
        self.timeout = timeout
        self.parsed = urlparse(self.url)
        self.hostname = self.parsed.hostname
        self.results = {}
        self.start_time = None
        self.end_time = None

    @staticmethod
    def _normalize_url(url: str) -> str:
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        return url.rstrip("/")

    def run_all(self) -> dict:
        """Executa todas as análises e retorna o relatório consolidado."""
        self.start_time = time.time()
        modules = [
            ("ssl_tls", SSLAnalyzer(self.url, self.hostname, self.timeout)),
            ("headers", HeadersAnalyzer(self.url, self.timeout)),
            ("cookies", CookiesAnalyzer(self.url, self.timeout)),
            ("cors", CORSAnalyzer(self.url, self.timeout)),
            ("directories", DirectoriesScanner(self.url, self.timeout)),
            ("ports", PortsScanner(self.hostname, self.timeout)),
            ("technology", TechFingerprint(self.url, self.timeout)),
            ("dns", DNSAnalyzer(self.hostname)),
            ("injection", InjectionScanner(self.url, self.timeout)),
            ("info_leakage", InfoLeakageScanner(self.url, self.timeout)),
        ]

        for name, module in modules:
            try:
                logger.info("Executando módulo: %s", name)
                self.results[name] = module.analyze()
            except Exception as exc:
                logger.exception("Erro no módulo %s", name)
                self.results[name] = {
                    "status": "error",
                    "error": str(exc),
                    "findings": [],
                }

        self.end_time = time.time()
        return self._build_report()

    def _build_report(self) -> dict:
        all_findings = []
        for module_results in self.results.values():
            all_findings.extend(module_results.get("findings", []))

        score = self._calculate_score(all_findings)
        grade = self._score_to_grade(score)

        summary = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        for f in all_findings:
            sev = f.get("severity", "info")
            if sev in summary:
                summary[sev] += 1

        return {
            "url": self.url,
            "hostname": self.hostname,
            "scan_date": datetime.now(timezone.utc).isoformat(),
            "duration_seconds": round(self.end_time - self.start_time, 2),
            "score": score,
            "grade": grade,
            "summary": summary,
            "total_findings": len(all_findings),
            "modules": self.results,
        }

    def _calculate_score(self, findings: list) -> int:
        """Calcula nota de segurança de 0 (péssimo) a 100 (excelente)."""
        if not findings:
            return 100
        penalty = sum(
            self.RISK_WEIGHTS.get(f.get("severity", "info"), 0) for f in findings
        )
        score = max(0, 100 - penalty)
        return score

    @staticmethod
    def _score_to_grade(score: int) -> str:
        if score >= 90:
            return "A"
        if score >= 75:
            return "B"
        if score >= 60:
            return "C"
        if score >= 40:
            return "D"
        return "F"
