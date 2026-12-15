"""Configuration and shared constants."""
import os
import sys
from pathlib import Path


def env(name: str, default: str = "") -> str:
    """An environment variable — falling back, on Windows, to the user environment, so a key
    saved with [Environment]::SetEnvironmentVariable(..., "User") works in an already-open shell."""
    value = os.environ.get(name)
    if not value and sys.platform == "win32":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as reg:
                value = winreg.QueryValueEx(reg, name)[0]
        except OSError:
            value = None
    return (value or default).strip()


def parse_dotenv(text: str) -> dict:
    """KEY=value pairs from a .env file: comments, blank lines, `export ` and quotes allowed."""
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        name = name.strip()
        if name.startswith("export "):
            name = name[len("export "):].strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        if name:
            values[name] = value
    return values


def load_dotenv(*paths: Path) -> None:
    """Put keys from .env files into the environment. A variable already set wins,
    and so does an earlier file; empty values are skipped. CRYPTTRACE_DOTENV=0 turns it off."""
    if os.environ.get("CRYPTTRACE_DOTENV", "").strip() == "0":
        return
    for path in paths:
        try:
            text = Path(path).read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError):
            continue
        for name, value in parse_dotenv(text).items():
            if value and not os.environ.get(name):
                os.environ[name] = value


# Data dir for cache + labels (created on first run)
DATA_DIR = Path(os.environ.get("CRYPTTRACE_HOME", Path.home() / ".crypttrace"))
DATA_DIR.mkdir(parents=True, exist_ok=True)

# API keys may live in a .env file: in the current folder, or in the data dir
# (~/.crypttrace/.env) to apply wherever crypttrace runs. See .env.example.
load_dotenv(Path.cwd() / ".env", DATA_DIR / ".env")

CACHE_DB = DATA_DIR / "cache.sqlite"

# Etherscan v2 API. One key works across all EVM chains via chainid param.
# Get a free key at https://etherscan.io/myapikey and export it:
#   export ETHERSCAN_API_KEY=xxxx
ETHERSCAN_API_KEY = env("ETHERSCAN_API_KEY")
ETHERSCAN_BASE = "https://api.etherscan.io/v2/api"

# Supported EVM chains: name -> chainid
CHAINS = {
    "eth": 1,
    "bsc": 56,
    "polygon": 137,
    "arbitrum": 42161,
    "optimism": 10,
    "base": 8453,
}
# not served on Etherscan's free plan; the API says so and crypttrace reports it
PAID_PLAN_CHAINS = {"bsc", "optimism", "base"}

WEI = 10 ** 18
