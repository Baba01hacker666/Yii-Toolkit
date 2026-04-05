import re

from .output import found, info, section, success, vuln, warn


class YiiFingerprinter:
    """Detect Yii 1.x and 2.x installations, version, and configuration."""

    YII1_INDICATORS = [
        "/index.php?r=site/index",
        "/protected/runtime/",
        "/framework/yii.php",
        "/framework/YiiBase.php",
        "/protected/config/main.php",
    ]

    YII2_INDICATORS = [
        "/vendor/yiisoft/yii2/Yii.php",
        "/web/index.php",
        "/backend/web/index.php",
        "/frontend/web/index.php",
        "/runtime/",
        "/vendor/",
        "/_protected/",
    ]

    YII_HEADERS = ["x-powered-by", "x-yii-version"]

    YII1_PATTERNS = [r"Yii Framework/1\.\d+", r"yii\.js", r"CWebApplication", r"protected/runtime", r"Yii::app\(\)"]
    YII2_PATTERNS = [r"Yii Framework/2\.\d+", r"yii2", r"yii\.js", r"yii/web/Application", r"vendor/yiisoft"]

    ERROR_PATTERNS = {
        "yii1": [r"CHttpException", r"CWebApplication", r"Yii::app\(\)->", r"yii-1\.\d", r"<b>Yii Application</b>"],
        "yii2": [r"yii\\web\\HttpException", r"yii\\base\\", r"Yii 2\.0", r"yii2", r"Yii::t\("],
    }

    def __init__(self, client, target: str):
        self.client = client
        self.target = target.rstrip("/")
        self.result = {
            "is_yii": False,
            "version": "unknown",
            "framework_version": None,
            "debug_mode": False,
            "gii_enabled": False,
            "error_details": False,
            "paths_found": [],
            "headers": {},
        }

    def run(self):
        section("FINGERPRINTING")
        self._check_headers()
        self._check_paths()
        self._check_error_pages()
        self._check_gii()
        self._check_debug()
        self._report()
        return self.result

    def _check_headers(self):
        info("Checking HTTP headers...")
        resp = self.client.get(self.target)
        if not resp:
            return
        for h in self.YII_HEADERS:
            for k, v in resp.headers.items():
                if k.lower() == h:
                    self.result["headers"][h] = v
                    found(f"Header: {k}: {v}")
                    self.result["is_yii"] = True
                    if "1." in v:
                        self.result["version"] = "yii1"
                        self.result["framework_version"] = v
                    elif "2." in v:
                        self.result["version"] = "yii2"
                        self.result["framework_version"] = v

        if resp.text:
            for pat in self.YII1_PATTERNS:
                if re.search(pat, resp.text, re.I):
                    self.result["is_yii"] = True
                    self.result["version"] = "yii1"
                    found(f"Yii 1.x pattern in body: {pat}")
                    break
            for pat in self.YII2_PATTERNS:
                if re.search(pat, resp.text, re.I):
                    self.result["is_yii"] = True
                    self.result["version"] = "yii2"
                    found(f"Yii 2.x pattern in body: {pat}")
                    break

    def _check_paths(self):
        info("Probing framework paths...")
        for path in self.YII1_INDICATORS + self.YII2_INDICATORS:
            url = self.target + path
            resp = self.client.get(url)
            if resp and resp.status not in (404, 410):
                found(f"[{resp.status}] {url}")
                self.result["paths_found"].append({"url": url, "status": resp.status})
                self.result["is_yii"] = True

    def _check_error_pages(self):
        info("Triggering error pages for framework leak...")
        error_urls = [
            self.target + "/index.php?r=NONEXISTENT_ROUTE_DCT",
            self.target + "/index.php?r=site/nonexistent",
            self.target + "/<>",
            self.target + "/web/index.php?r=NONEXISTENT",
        ]
        for url in error_urls:
            resp = self.client.get(url)
            if not resp:
                continue
            for ver, patterns in self.ERROR_PATTERNS.items():
                for pat in patterns:
                    if re.search(pat, resp.text, re.I):
                        found(f"Error leak → {ver} detected via: {pat}")
                        self.result["is_yii"] = True
                        self.result["version"] = ver
                        self.result["error_details"] = True
                        vm = re.search(r"(\d+\.\d+\.\d+)", resp.text)
                        if vm:
                            self.result["framework_version"] = vm.group(1)
                        break

    def _check_gii(self):
        info("Checking for Gii code generator...")
        gii_paths = ["/gii", "/index.php?r=gii", "/web/index.php?r=gii", "/index.php/gii", "/gii/default/login", "/backend/web/index.php?r=gii"]
        for path in gii_paths:
            resp = self.client.get(self.target + path)
            if resp and resp.status in (200, 302, 401, 403):
                if resp.status == 200 and ("gii" in resp.text.lower() or "code generator" in resp.text.lower()):
                    vuln(f"GII CODE GENERATOR EXPOSED! → {self.target + path}")
                    self.result["gii_enabled"] = True
                else:
                    found(f"Gii path responded [{resp.status}]: {self.target + path}")

    def _check_debug(self):
        info("Checking debug mode indicators...")
        resp = self.client.get(self.target + "/index.php?r=debug")
        if resp and resp.status == 200 and "debug" in resp.text.lower():
            vuln("Debug toolbar may be exposed!")
            self.result["debug_mode"] = True

    def _report(self):
        section("FINGERPRINT RESULTS")
        if self.result["is_yii"]:
            success("Yii Framework CONFIRMED")
            info(f"  Version    : {self.result['version']}")
            info(f"  FW Version : {self.result['framework_version'] or 'Unknown'}")
            info(f"  Debug Mode : {self.result['debug_mode']}")
            info(f"  Gii Exposed: {self.result['gii_enabled']}")
            info(f"  Error Leak : {self.result['error_details']}")
            info(f"  Paths Found: {len(self.result['paths_found'])}")
        else:
            warn("Yii not confirmed from basic checks — try deeper scan")
