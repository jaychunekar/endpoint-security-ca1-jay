# Endpoint Security CA1 — B9CY110
## MSc Cybersecurity — Dublin Business School 2026

### Lab Overview
Built for Larkspur Retail Group incident response scenario.

| Component | Details |
|---|---|
| Ubuntu VM | 192.168.68.109 — Wazuh Server + Linux Endpoint |
| Windows VM | 192.168.68.110 — Windows Endpoint |
| SIEM | Wazuh v4.9.2 |
| AI Model | Ollama llama3.2:1b |
| Containers | Docker Compose — 2 services |

### Repository Contents
- alert-processor/ — AI alert analysis container
- remediation-engine/ — Automated remediation container  
- configs/ — Wazuh and auditd configurations
- docker-compose.yml — Full stack definition

### How to Start the Stack
```bash
# Start Wazuh
sudo systemctl start wazuh-manager wazuh-indexer wazuh-dashboard

# Start Ollama
sudo systemctl start ollama

# Start Docker stack
cd ~/ai-security-stack
sudo docker compose up -d
```

### MITRE ATT&CK Coverage
| Technique | ID | Platform |
|---|---|---|
| Sudo Privilege Escalation | T1548.003 | Linux |
| Create Local Account | T1136.001 | Windows |
| Account Discovery | T1087 | Windows |
| Brute Force SSH | T1110 | Linux |
| Scheduled Task | T1053 | Windows |

### AI Disclosure
Claude AI was used to assist with implementation guidance,code structure, and architecture diagram generation.
All technical implementation, configuration, and testing was performed by me.
