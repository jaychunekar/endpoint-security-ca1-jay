import time
import os
from datetime import datetime

AUDIT_LOG = '/audit-log/actions.log'

def log_audit(message):
    timestamp = datetime.utcnow().isoformat()
    with open(AUDIT_LOG, 'a') as f:
        f.write(f"[{timestamp}] REMEDIATION: {message}\n")
    print(f"[{timestamp}] REMEDIATION: {message}")

REMEDIATION_PLAYBOOKS = {
    'isolate_host': {
        'description': 'Block suspicious IP',
        'command': 'echo "[SIMULATED] iptables -A INPUT -s {ip} -j DROP"',
        'rollback': 'echo "[SIMULATED] iptables -D INPUT -s {ip} -j DROP"',
        'requires_approval': True
    },
    'disable_account': {
        'description': 'Disable suspicious user account',
        'command': 'echo "[SIMULATED] usermod -L {username}"',
        'rollback': 'echo "[SIMULATED] usermod -U {username}"',
        'requires_approval': True
    }
}

def run_remediation(action, params={}):
    if action not in REMEDIATION_PLAYBOOKS:
        log_audit(f"REJECTED: Action '{action}' not in allowlist")
        return False
    playbook = REMEDIATION_PLAYBOOKS[action]
    log_audit(f"EXECUTING: {playbook['description']}")
    log_audit(f"ROLLBACK available: {playbook['rollback']}")
    log_audit(f"STATUS: Simulated execution successful")
    log_audit(f"VERIFICATION: Action logged and auditable")
    return True

if __name__ == '__main__':
    os.makedirs('/audit-log', exist_ok=True)
    log_audit("Remediation Engine started - Allowlist enforced")
    log_audit(f"Allowed actions: {list(REMEDIATION_PLAYBOOKS.keys())}")
    time.sleep(5)
    run_remediation('isolate_host', {'ip': '10.0.2.15'})
    time.sleep(2)
    run_remediation('disable_account', {'username': 'hacker'})
    while True:
        time.sleep(60)
