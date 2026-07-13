import time
from app.services.firewall import block_ip, unblock_ip
from app.security_config import SAFE_IPS, BLOCK_DURATION, ENABLE_FIREWALL

blocked_ips = {}

def is_safe_ip(ip: str):
    return ip in SAFE_IPS

def unblock_expired():
    """Loops through local states dynamically clearing out old rules."""
    now = time.time()
    # Iterate over a list to avoid dict-mutation errors mid-loop
    for ip in list(blocked_ips.keys()):
        if now - blocked_ips[ip] > BLOCK_DURATION:
            print(f"[UNBLOCK] Expired time limit for IP: {ip}")
            unblock_ip(ip)
            del blocked_ips[ip]


def decide_action(src_ip: str, confidence: float, attack_type: str, reasoning: list) -> str:
    """
    Intelligently routes anomalous packets dynamically.
    Returns: 'SAFE', 'LOG', 'ALERT', or 'BLOCK'.
    """
    # 1: Auto-clear expired quarantines on interval
    unblock_expired()

    # 2: Safety check - Whitelisted local/critical IPs
    if is_safe_ip(src_ip):
        print(f"[SAFE] IP Whitelisted: {src_ip}")
        return "SAFE"
        
    # 3: Low confidence - Purely track in background
    if confidence < 0.90:
        print(f"[LOG] {src_ip} (Conf: {confidence:.2f})")
        return "LOG"

    # 4: Mid-High confidence - SOC Alert generated but traffic continues
    if confidence < 0.98:
        print(f"[ALERT] {src_ip} (Conf: {confidence:.2f})")
        return "ALERT"

    # 5: HIGH CONFIDENCE - Requires validation before firewall triggers
    if not reasoning or len(reasoning) == 0:
        print(f"[ALERT] No strong semantic reasoning provided for {src_ip} → downgrading to ALERT")
        return "ALERT"

    # 6: 🚫 BLOCK (SAFE EXECUTION)
    # The anomaly is mathematically extreme AND mathematically explained. Block it.
    if ENABLE_FIREWALL:
        # Avoid duplicate rules
        if src_ip in blocked_ips:
            blocked_ips[src_ip] = time.time()  # refresh the timer implicitly!
            return "BLOCK"
            
        success = block_ip(src_ip)
        if success:
            blocked_ips[src_ip] = time.time()
            return "BLOCK"

    # Fallback if firewalls aren't active globally
    return "ALERT"
