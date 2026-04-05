import json
from datetime import datetime

from .output import C, info, section, success


class ReportGenerator:
    def __init__(self, target: str, results: dict):
        self.target = target
        self.results = results
        self.ts = datetime.now().strftime("%Y%m%d_%H%M%S")

    def save_json(self, path: str = None):
        if not path:
            path = f"dct_yii_report_{self.ts}.json"
        data = {
            "tool": "DCT Yii Toolkit",
            "author": "baba01hacker | Doraemon Cyber Team",
            "target": self.target,
            "timestamp": self.ts,
            "results": self.results,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        success(f"JSON report saved: {path}")
        return path

    def print_summary(self):
        section("FINAL SUMMARY")
        fp = self.results.get("fingerprint", {})
        sc = self.results.get("recon", {})
        vl = self.results.get("vulns", [])

        info(f"Target       : {self.target}")
        info(f"Is Yii       : {fp.get('is_yii', False)}")
        info(f"Version      : {fp.get('version', 'unknown')}")
        info(f"FW Version   : {fp.get('framework_version', 'unknown')}")
        info(f"Debug Mode   : {fp.get('debug_mode', False)}")
        info(f"Gii Exposed  : {fp.get('gii_enabled', False)}")
        info(f"Routes Found : {len(sc.get('routes', []))}")
        info(f"Exposed Files: {len(sc.get('files', []))}")
        info(f"CMS Hits     : {len(sc.get('cms', []))}")
        info(f"Vulns Found  : {len(vl)}")

        if vl:
            print()
            for v in vl:
                sev_color = C.RED if v["severity"] in ("CRITICAL", "HIGH") else C.YELLOW
                print(f"  {sev_color}[{v['severity']}]{C.RESET} {v['name']}")

        print(f"\n{C.DIM}  baba01hacker | Doraemon Cyber Team (DCT){C.RESET}\n")
