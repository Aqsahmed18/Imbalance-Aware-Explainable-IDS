import requests
import json
from app.config import SLACK_WEBHOOK_URL
from app.core.logging import get_logger

logger = get_logger(__name__)

def send_webhook_alert(alert_dict: dict):
    """
    Sends severe alerts to Slack Webhooks asynchronously via the ingest routines.
    """
    if not SLACK_WEBHOOK_URL:
        # Failsafe abort perfectly if webhook isn't configured in production.
        return
    
    # We only care natively if this is critical and model holds high confidence.
    if alert_dict.get("severity") != "Critical" or alert_dict.get("confidence", 0) < 0.90:
        return
        
    try:
        slack_payload = {
            "text": f"🚨 *CRITICAL INTRUSION DETECTED* 🚨\n\n"
                    f"*Attack Type*: {alert_dict.get('attack_type')}\n"
                    f"*Confidence*: {alert_dict.get('confidence', 0) * 100:.1f}%\n"
                    f"*Source IP*: {alert_dict.get('src_ip')}:{alert_dict.get('src_port')}\n"
                    f"*Dest IP*: {alert_dict.get('dst_ip')}:{alert_dict.get('dst_port')}\n"
                    f"*Summary*: {alert_dict.get('summary')}"
        }
        response = requests.post(
            SLACK_WEBHOOK_URL,
            data=json.dumps(slack_payload),
            headers={'Content-Type': 'application/json'}
        )
        if response.status_code != 200:
            logger.warning(f"Failed to post to Webhook: {response.status_code} {response.text}")
    except Exception as e:
        logger.error(f"Error executing Webhook dispatch: {e}")
