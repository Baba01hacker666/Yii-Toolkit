from concurrent.futures import ThreadPoolExecutor, as_completed

from .output import found, info, section, vuln


class YiiReconScanner:
    """Enumerate Yii-specific routes, admin panels, sensitive files, and common Yii CMS exposure."""

    YII1_ROUTES = [
        "site/index", "site/login", "site/logout", "site/contact", "site/about", "site/error", "user/login", "user/register",
        "user/profile", "user/admin", "admin/index", "admin/user", "admin/site", "admin/default/index", "backend/site/index",
        "member/index", "api/index", "api/v1/index",
    ]

    YII2_ROUTES = [
        "site/index", "site/login", "site/logout", "site/signup", "site/contact", "user/default/index", "user/default/login",
        "user/default/register", "admin/default/index", "backend/site/index", "backend/user/index", "api/index", "api/v1", "api/v2",
        "gii/default/index", "debug/default/index", "debug/default/toolbar",
    ]

    SENSITIVE_FILES = [
        "/.env", "/.env.local", "/.env.production", "/config/.env", "/protected/config/db.php", "/protected/config/main.php",
        "/protected/config/params.php", "/protected/config/console.php", "/config/db.php", "/config/web.php", "/config/main.php",
        "/config/params.php", "/config/params-local.php", "/environments/prod/common/config/main-local.php",
        "/environments/dev/common/config/main-local.php", "/web.config", "/phpinfo.php", "/.git/config", "/.git/HEAD", "/composer.json",
        "/composer.lock", "/package.json", "/yarn.lock", "/runtime/logs/app.log", "/runtime/logs/", "/protected/runtime/application.log",
        "/app/config/web.php",
    ]

    ADMIN_PATHS = [
        "/admin", "/backend", "/admin/login", "/backend/web", "/cms", "/manage", "/manager", "/cpanel", "/control",
        "/administrator", "/adminpanel", "/moderator",
    ]

    CMS_SURFACES = {
        "Craft CMS (Yii2)": [
            "/admin/login",
            "/index.php?p=admin/login",
            "/craft/web/index.php?p=admin/login",
            "/config/project/project.yaml",
            "/storage/logs/web.log",
        ],
        "HumHub (Yii2)": [
            "/index.php?r=user/auth/login",
            "/index.php?r=admin/default/index",
            "/protected/config/dynamic.php",
            "/uploads/file",
        ],
        "EasyiiCMS (Yii2)": [
            "/admin/login",
            "/admin",
            "/api/admin/login",
            "/backend/web/index.php?r=admin/login",
        ],
    }

    def __init__(self, client, target: str, version: str = "yii2", threads: int = 10):
        self.client = client
        self.target = target.rstrip("/")
        self.version = version
        self.threads = threads
        self.found_routes = []
        self.found_files = []
        self.found_admin = []
        self.found_cms = []

    def run(self):
        section("RECON / DISCOVERY")
        self._scan_routes()
        self._scan_sensitive_files()
        self._scan_admin_panels()
        self._scan_cms_surfaces()
        self._report()
        return {
            "routes": self.found_routes,
            "files": self.found_files,
            "admin": self.found_admin,
            "cms": self.found_cms,
        }

    def _probe(self, url):
        return self.client.get(url, follow_redirects=False)

    def _scan_routes(self):
        info("Scanning Yii routes...")
        routes = self.YII1_ROUTES if self.version == "yii1" else self.YII2_ROUTES
        urls_to_check = [f"{self.target}/index.php?r={route}" for route in routes]
        urls_to_check.extend([f"{self.target}/index.php/{route}" for route in routes])

        with ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = {ex.submit(self._probe, url): url for url in urls_to_check}
            for fut in as_completed(futures):
                url = futures[fut]
                resp = fut.result()
                if resp and resp.status not in (404, 410):
                    found(f"[{resp.status}] {url}")
                    self.found_routes.append({"url": url, "status": resp.status})

    def _scan_sensitive_files(self):
        info("Scanning sensitive file paths...")
        with ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = {ex.submit(self._probe, self.target + p): p for p in self.SENSITIVE_FILES}
            for fut in as_completed(futures):
                path = futures[fut]
                resp = fut.result()
                if resp and resp.status not in (404, 410):
                    snippet = resp.text[:120].replace("\n", " ") if resp.text else ""
                    if resp.status == 200:
                        vuln(f"EXPOSED FILE [{resp.status}]: {self.target + path}")
                        vuln(f"  Preview: {snippet}")
                    else:
                        found(f"[{resp.status}] {self.target + path}")
                    self.found_files.append({"path": path, "status": resp.status, "preview": snippet})

    def _scan_admin_panels(self):
        info("Scanning admin/backend panels...")
        with ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = {ex.submit(self._probe, self.target + p): p for p in self.ADMIN_PATHS}
            for fut in as_completed(futures):
                path = futures[fut]
                resp = fut.result()
                if resp and resp.status not in (404, 410):
                    found(f"[{resp.status}] Admin panel: {self.target + path}")
                    self.found_admin.append({"path": path, "status": resp.status})

    def _scan_cms_surfaces(self):
        info("Scanning CMS surfaces built on Yii (Craft/HumHub/Easyii)...")
        for cms_name, paths in self.CMS_SURFACES.items():
            cms_hits = []
            for path in paths:
                resp = self.client.get(self.target + path, follow_redirects=False)
                if resp and resp.status not in (404, 410):
                    cms_hits.append({"path": path, "status": resp.status})
                    found(f"[{resp.status}] {cms_name}: {self.target + path}")
            if cms_hits:
                self.found_cms.append({"name": cms_name, "hits": cms_hits})

    def _report(self):
        section("DISCOVERY RESULTS")
        info(f"Routes found   : {len(self.found_routes)}")
        info(f"Sensitive files: {len(self.found_files)}")
        info(f"Admin panels   : {len(self.found_admin)}")
        info(f"CMS indicators : {len(self.found_cms)}")
