"""
Advanced Security & Firewall Configurations
"""

DRY_RUN = True          # 🔥 SAFE MODE (keep True for demo)
ENABLE_FIREWALL = True  # master switch
BLOCK_DURATION = 180    # 3 minutes

SAFE_IPS = {
    "127.0.0.1",
    "localhost",
    "192.168.0.1",
    "192.168.1.1",
    "0.0.0.0"
}
