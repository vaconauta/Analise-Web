"""
Módulo de Fingerprinting — identifica tecnologias usadas no site.
"""

import re
import requests
import logging

logger = logging.getLogger(__name__)

# Padrões de detecção no HTML / Headers
TECH_PATTERNS = {
    "WordPress": {
        "html": [r"/wp-content/", r"/wp-includes/", r"wp-json"],
        "headers": [],
    },
    "Joomla": {
        "html": [r"/media/jui/", r"/components/com_", r"Joomla!"],
        "headers": [],
    },
    "Drupal": {
        "html": [r"Drupal\.settings", r"/sites/default/files/"],
        "headers": ["X-Drupal-Cache", "X-Generator"],
    },
    "React": {
        "html": [r"react\.production\.min\.js", r"__NEXT_DATA__", r"_next/static"],
        "headers": [],
    },
    "Angular": {
        "html": [r"ng-version=", r"angular\.min\.js", r"ng-app="],
        "headers": [],
    },
    "Vue.js": {
        "html": [r"vue\.min\.js", r"vue\.runtime", r"__vue__"],
        "headers": [],
    },
    "jQuery": {
        "html": [r"jquery[\.-][\d\.]+\.min\.js", r"jquery\.min\.js"],
        "headers": [],
    },
    "Bootstrap": {
        "html": [r"bootstrap[\.-][\d\.]*\.min\.(js|css)", r"bootstrap\.min"],
        "headers": [],
    },
    "Nginx": {
        "html": [],
        "headers": ["Server:nginx"],
    },
    "Apache": {
        "html": [],
        "headers": ["Server:Apache"],
    },
    "IIS": {
        "html": [],
        "headers": ["Server:Microsoft-IIS"],
    },
    "Cloudflare": {
        "html": [],
        "headers": ["Server:cloudflare", "cf-ray"],
    },
    "PHP": {
        "html": [],
        "headers": ["X-Powered-By:PHP"],
    },
    "ASP.NET": {
        "html": [r"__VIEWSTATE", r"__EVENTVALIDATION"],
        "headers": ["X-Powered-By:ASP.NET", "X-AspNet-Version"],
    },
    "Laravel": {
        "html": [r"laravel_session"],
        "headers": [],
    },
    "Django": {
        "html": [r"csrfmiddlewaretoken", r"__admin/"],
        "headers": [],
    },
    "Express.js": {
        "html": [],
        "headers": ["X-Powered-By:Express"],
    },
    "Next.js": {
        "html": [r"__NEXT_DATA__", r"/_next/"],
        "headers": ["x-nextjs-cache"],
    },
    "Nuxt.js": {
        "html": [r"__NUXT__", r"/_nuxt/"],
        "headers": [],
    },
}


class TechFingerprint:
    def __init__(self, url: str, timeout: int = 10):
        self.url = url
        self.timeout = timeout

    def analyze(self) -> dict:
        findings = []
        technologies = []

        try:
            resp = requests.get(
                self.url,
                timeout=self.timeout,
                allow_redirects=True,
                verify=False,
                headers={"User-Agent": "SecurityScanner/1.0"},
            )
            html = resp.text
            headers = resp.headers

            for tech_name, patterns in TECH_PATTERNS.items():
                detected = False

                # Verificar padrões no HTML
                for pattern in patterns.get("html", []):
                    if re.search(pattern, html, re.IGNORECASE):
                        detected = True
                        break

                # Verificar padrões nos headers
                if not detected:
                    for header_pattern in patterns.get("headers", []):
                        if ":" in header_pattern:
                            h_name, h_value = header_pattern.split(":", 1)
                            header_val = headers.get(h_name, "")
                            if h_value.lower() in header_val.lower():
                                detected = True
                                break
                        else:
                            if header_pattern in headers:
                                detected = True
                                break

                if detected:
                    technologies.append(tech_name)

            # Extrair versões quando possível
            server_header = headers.get("Server", "")
            powered_by = headers.get("X-Powered-By", "")

            tech_details = {
                "server": server_header,
                "powered_by": powered_by,
                "detected_technologies": technologies,
            }

            # Gerar findings
            if server_header:
                version_match = re.search(r"[\d]+\.[\d]+", server_header)
                if version_match:
                    findings.append({
                        "title": f"Versão do servidor exposta: {server_header}",
                        "severity": "low",
                        "description": "A versão do servidor web está visível nos headers, facilitando ataques direcionados.",
                        "recommendation": "Oculte a versão do servidor na configuração.",
                    })

            if powered_by:
                findings.append({
                    "title": f"Framework/linguagem exposta: {powered_by}",
                    "severity": "low",
                    "description": "A tecnologia backend está visível, facilitando busca por exploits específicos.",
                    "recommendation": "Remova o header X-Powered-By.",
                })

            # CMS desatualizado warning
            for cms in ["WordPress", "Joomla", "Drupal"]:
                if cms in technologies:
                    findings.append({
                        "title": f"CMS detectado: {cms}",
                        "severity": "info",
                        "description": f"O site utiliza {cms}. Certifique-se de que está na versão mais recente.",
                        "recommendation": f"Mantenha o {cms}, seus plugins e temas sempre atualizados.",
                    })

        except requests.exceptions.RequestException as e:
            findings.append({
                "title": "Erro no fingerprinting",
                "severity": "info",
                "description": f"Não foi possível analisar as tecnologias: {e}",
                "recommendation": "Verifique a conectividade.",
            })

        return {"status": "ok", "findings": findings, "technologies": tech_details if 'tech_details' in dir() else {}}
