blocked_ips = set()

def block_ip(ip: str):
    if ip not in blocked_ips:
        print(f"🚫 Blocking IP: {ip}")
        blocked_ips.add(ip)

def is_blocked(ip: str) -> bool:
    return ip in blocked_ips

def get_blocked_ips():
    return list(blocked_ips)

# 🔥 Add this
blocked_ips = set()

def block_ip(ip: str):
    blocked_ips.add(ip)
    print(f"🚫 Blocking IP: {ip}")

def is_blocked(ip: str) -> bool:
    return ip in blocked_ips
