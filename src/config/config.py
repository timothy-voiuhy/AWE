import sys
import os

HOME_DIR  = os.path.expanduser("~")

# Project root: two levels up from this file (<root>/src/config/config.py)
RUNDIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))) + os.sep

TELEGRAM_API_ID = ""
TELEGRAM_HASH = ""
TELEGRAM_PHONE_NUMBER = ""

if sys.platform != "win32":
    ROOT_CERT_FILE = HOME_DIR + "/AWE/proxycert/CA/rootCACert.pem"
    CERT_CACHE_DIR = HOME_DIR + "/AWE/proxycert/Certs/"
    CERT_KEYS_DIR = HOME_DIR + "/AWE/proxycert/Keys/"
    HOST_CERTS_DIR = HOME_DIR + "/AWE/proxycert/HOST_CERTS"
    PRIVATE_KEY_FILE = HOME_DIR + "/AWE/proxycert/CA/privatekey.pem"
    CERTIFICATE_FILE = HOME_DIR + "/AWE/proxycert/CA/awe_cert.crt"
    DEFAULT_WORKSPACE_DIR = HOME_DIR + "/AWE/AtomProjects/"
    WAPPALZER_RUN_DIR = HOME_DIR + "/AWE/Wappalzer/"
    CUSTOM_TOOLS_DIR = HOME_DIR + "/AWE/CustomTools/"
if sys.platform == "win32":
    CERT_CACHE_DIR = HOME_DIR + "\\AWE\\proxycert\\Certs\\"
    ROOT_CERT_FILE = HOME_DIR + "\\AWE\\proxycert\\CA\\rootCACert.pem"
    PRIVATE_KEY_FILE = HOME_DIR + "\\AWE\\proxycert\\CA\\privatekey.pem"
    DEFAULT_WORKSPACE_DIR = os.path.join(HOME_DIR, "AWE\\AtomProjects\\")
    WAPPALZER_RUN_DIR = HOME_DIR + "\\AWE\\Wappalzer\\"
    CERTIFICATE_FILE = HOME_DIR + "\\AWE\\proxycert\\CA\\awe_cert.crt"
    CERT_KEYS_DIR = HOME_DIR + "\\AWE\\proxycert\\Keys\\"
    HOST_CERTS_DIR = HOME_DIR + "\\AWE\\proxycert\\HOST_CERTS"
    CUSTOM_TOOLS_DIR = HOME_DIR + "\\AWE\\CustomTools\\"

if sys.platform != "win32":
    PROXY_DUMP_DIR =  HOME_DIR + "/AWE/AtomProjects/Proxy/"
elif sys.platform == "win32":
    PROXY_DUMP_DIR = HOME_DIR+"\\AWE\\AtomProjects\\Proxy"

# Optional desktop runtime paths; web/server defaults above remain intact.
if os.environ.get("AWE_RUNTIME_DIR"):
    _runtime = os.environ["AWE_RUNTIME_DIR"]
    ROOT_CERT_FILE = os.path.join(_runtime, "proxycert", "CA", "rootCACert.pem")
    PRIVATE_KEY_FILE = os.path.join(_runtime, "proxycert", "CA", "privatekey.pem")
    CERTIFICATE_FILE = os.path.join(_runtime, "proxycert", "CA", "awe_cert.crt")
    CERT_CACHE_DIR = os.path.join(_runtime, "proxycert", "Certs")
    CERT_KEYS_DIR = os.path.join(_runtime, "proxycert", "Keys")
    HOST_CERTS_DIR = os.path.join(_runtime, "proxycert", "HOST_CERTS")
    CUSTOM_TOOLS_DIR = os.path.join(_runtime, "custom-tools") + os.sep
    PROXY_DUMP_DIR = os.path.join(_runtime, "proxy-dumps") + os.sep
