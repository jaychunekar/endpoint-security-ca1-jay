import json
import time
import os
import requests
from datetime import datetime

ALERT_FILE = os.environ.get('WAZUH_ALERT_FILE', '/alerts/alerts.json')
AUDIT_LOG = os.environ.get('AUDIT_LOG', '/audit-log/actions.log')
OLLAMA_URL = os.environ.get('OLLAMA_URL', 'http://192.168.68.109:11434')

ALLOWED_ACTIONS = {
    'isolate_host': 'Block suspicious IP via iptables',
    'disable_account': 'Disable suspicious user account',
    'kill_process': 'Kill suspicious process',
    'alert_only': 'Log alert for human review'
}

def log_audit(message):
    timestamp = datetime.utcnow().isoformat()
    with open(AUDIT_LOG, 'a') as f:
        f.write(f"[{timestamp}] {message}\n")
    print(f"[{timestamp}] {message}")

def ai_summarise(alert):
    rule = alert.get('rule', {})
    agent = alert.get('agent', {})
    prompt = f"""You are a security analyst. Summarise this Wazuh security alert in one concise sentence.
Alert: {rule.get('description', 'Unknown')}
Severity Level: {rule.get('level', 0)}/15
Agent: {agent.get('name', 'Unknown')}
MITRE Technique: {rule.get('mitre', {}).get('id', ['N/A'])}
Respond in this format only:
SUMMARY: <one sentence>
ACTION: <alert_only|disable_account|isolate_host>
REASON: <brief reason>"""
    try:
        response = requests.post(
            f"{OLLAMA_URL}/api/generate",
            json={
                "model": "llama3.2:1b",
                "prompt": prompt,
                "stream": False
            },
            timeout=120
        )
        if response.status_code == 200:
            return response.json().get('response', 'Unable to summarise')
    except Exception as e:
        return f"AI unavailable: {e}"
    return "Unable to summarise"

def classify_alert(alert):
    level = alert.get('rule', {}).get('level', 0)
    groups = alert.get('rule', {}).get('groups', [])
    if level >= 12:
        return 'isolate_host', 'CRITICAL'
    elif 'authentication_failed' in groups or 'brute_force' in groups:
        return 'disable_account', 'HIGH'
    elif level >= 7:
        return 'alert_only', 'MEDIUM'
    else:
        return 'alert_only', 'LOW'

def process_alerts():
    log_audit("AI Security Stack started with Ollama LLM")
    processed = set()
    while True:
        try:
            if os.path.exists(ALERT_FILE):
                with open(ALERT_FILE, 'r') as f:
                    lines = f.readlines()
                for line in lines[-5:]:
                    line = line.strip()
                    if not line or line in processed:
                        continue
                    try:
                        alert = json.loads(line)
                        alert_id = alert.get('id', '')
                        level = alert.get('rule', {}).get('level', 0)
                        if alert_id and alert_id not in processed and level >= 3:
                            processed.add(alert_id)
                            log_audit(f"Sending alert to Ollama for analysis...")
                            ai_summary = ai_summarise(alert)
                            action, severity = classify_alert(alert)
                            log_audit(f"[{severity}] Ollama AI Analysis:")
                            log_audit(f"  {ai_summary}")
                            log_audit(f"  -> Recommended action: {ALLOWED_ACTIONS.get(action)}")
                            log_audit(f"  -> Awaiting human approval")
                    except json.JSONDecodeError:
                        pass
        except Exception as e:
            log_audit(f"Error: {e}")
        time.sleep(60)

if __name__ == '__main__':
    os.makedirs('/audit-log', exist_ok=True)
    process_alerts()
