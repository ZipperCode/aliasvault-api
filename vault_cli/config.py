from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "vault_data"
SESSION_PATH = DATA_DIR / "session.json"
DEFAULT_BASE_URL = "https://app.aliasvault.net/api"
CLIENT_NAME = "chrome"
API_VERSION = "0.28.1"
CLIENT_HEADER = f"{CLIENT_NAME}-{API_VERSION}"
