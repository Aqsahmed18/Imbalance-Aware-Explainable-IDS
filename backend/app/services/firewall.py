import subprocess
from app.security_config import DRY_RUN

def block_ip(ip: str) -> bool:
    cmd = f'netsh advfirewall firewall add rule name="NIDS_Block_{ip}" dir=in action=block remoteip={ip}'

    if DRY_RUN:
        print(f"[DRY RUN BLOCK] {cmd}")
        return True

    try:
        subprocess.run(cmd, shell=True, check=True)
        print(f"[FIREWALL BLOCKED] {ip}")
        return True
    except Exception as e:
        print(f"[Firewall error] {e}")
        return False


def unblock_ip(ip: str) -> bool:
    cmd = f'netsh advfirewall firewall delete rule name="NIDS_Block_{ip}"'

    if DRY_RUN:
        print(f"[DRY RUN UNBLOCK] {cmd}")
        return True

    try:
        subprocess.run(cmd, shell=True, check=True)
        print(f"[FIREWALL UNBLOCKED] {ip}")
        return True
    except Exception as e:
        print(f"[Firewall error] {e}")
        return False
