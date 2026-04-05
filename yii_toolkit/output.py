class C:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RESET = "\033[0m"


def banner():
    print(f"""{C.CYAN}{C.BOLD}
 ██████╗  ██████╗████████╗    ██╗   ██╗██╗██╗    ████████╗ ██████╗  ██████╗ ██╗  ██╗██╗████████╗
 ██╔══██╗██╔════╝╚══██╔══╝    ╚██╗ ██╔╝██║██║    ╚══██╔══╝██╔═══██╗██╔═══██╗██║ ██╔╝██║╚══██╔══╝
 ██║  ██║██║        ██║        ╚████╔╝ ██║██║       ██║   ██║   ██║██║   ██║█████╔╝ ██║   ██║
 ██║  ██║██║        ██║         ╚██╔╝  ██║██║       ██║   ██║   ██║██║   ██║██╔═██╗ ██║   ██║
 ██████╔╝╚██████╗   ██║          ██║   ██║██║       ██║   ╚██████╔╝╚██████╔╝██║  ██╗██║   ██║
 ╚═════╝  ╚═════╝   ╚═╝          ╚═╝   ╚═╝╚═╝       ╚═╝    ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝   ╚═╝
{C.RESET}
{C.MAGENTA}                         Yii Framework Recon & Exploit Toolkit{C.RESET}
{C.DIM}                         baba01hacker | Doraemon Cyber Team (DCT){C.RESET}
{C.YELLOW}  ┌─────────────────────────────────────────────────────────────────┐
  │  For authorized penetration testing, CTF, and red team use only │
  └─────────────────────────────────────────────────────────────────┘{C.RESET}
""")


def info(msg):
    print(f"  {C.CYAN}[*]{C.RESET} {msg}")


def success(msg):
    print(f"  {C.GREEN}[+]{C.RESET} {msg}")


def warn(msg):
    print(f"  {C.YELLOW}[!]{C.RESET} {msg}")


def error(msg):
    print(f"  {C.RED}[-]{C.RESET} {msg}")


def found(msg):
    print(f"  {C.GREEN}{C.BOLD}[FOUND]{C.RESET} {msg}")


def vuln(msg):
    print(f"  {C.RED}{C.BOLD}[VULN]{C.RESET}  {msg}")


def section(msg):
    print(f"\n{C.BLUE}{C.BOLD}{'═' * 60}\n  {msg}\n{'═' * 60}{C.RESET}")
