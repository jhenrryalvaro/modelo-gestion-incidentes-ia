# GCP VM (dvwa-gcp-new) + Wazuh Agent Setup

## Context

This guide documents linking a **fresh/empty GCP VM** to the Wazuh SIEM/XDR running on Docker (macOS), connected via Tailscale mesh network. Same pattern as `azure-metasploitable.md`, adapted for GCP + Debian.

**Architecture:**
```
macOS (Docker) — Wazuh Manager (100.92.118.44)
        ↕ Tailscale mesh
GCP VM dvwa-gcp-new (100.94.113.52)
```

**Assumes:** the VM already exists in GCP (created via Console or `gcloud compute instances create`) and is a clean Debian install with nothing configured on it yet.

---

## Part 1 — Access the VM

Use the GCP Console's built-in SSH-in-browser (Compute Engine → VM instances → SSH), or Cloud Shell:

```bash
gcloud compute ssh <VM_NAME> --zone <ZONE>
```

All commands below run **inside the VM** unless marked "on macOS laptop".

---

## Part 2 — Install Tailscale

```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up
```

Open the printed auth URL in a browser to join the VM to your tailnet.

Verify the Tailscale IP:
```bash
tailscale ip -4
# Returns: 100.x.x.x
```

---

## Part 3 — Install Wazuh Agent (version must match the manager)

Check the manager's version first — as of this setup, `tesis-ciberseguridad/docker-compose.yml` pins `wazuh/wazuh-manager:4.7.3`. **The agent must match this exactly**; a newer agent (e.g. the repo's default `4.14.5-1`) will install and start but silently fail to integrate correctly.

### 3.1 Add Wazuh Repository

```bash
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | \
  sudo gpg --no-default-keyring \
  --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg \
  --import && \
  sudo chmod 644 /usr/share/keyrings/wazuh.gpg

echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | \
  sudo tee /etc/apt/sources.list.d/wazuh.list

sudo apt-get update
```

### 3.2 Confirm the pinned version is available, then install it

```bash
apt-cache madison wazuh-agent | grep 4.7.3

sudo WAZUH_MANAGER='100.92.118.44' apt-get install -y wazuh-agent=4.7.3-1
```

> Replace `100.92.118.44` with your Wazuh manager's current Tailscale IP (check on the laptop with `tailscale ip -4`).

**If you already installed the wrong version**, fix it with:
```bash
sudo systemctl stop wazuh-agent
sudo apt-get remove --purge -y wazuh-agent
sudo WAZUH_MANAGER='100.92.118.44' apt-get install -y wazuh-agent=4.7.3-1
```

### 3.3 Set protocol to UDP and verify config

```bash
sudo sed -i 's/<protocol>tcp<\/protocol>/<protocol>udp<\/protocol>/' /var/ossec/etc/ossec.conf
sudo grep -E "address|protocol" /var/ossec/etc/ossec.conf
```

---

## Part 4 — Verify Connectivity to Manager

Minimal Debian images often don't ship `nc`. Use bash's built-in `/dev/tcp` instead:

```bash
ping -c 3 100.92.118.44

# TCP 1515 (auth port)
timeout 3 bash -c 'cat < /dev/null > /dev/tcp/100.92.118.44/1515' && echo "TCP 1515 OPEN" || echo "TCP 1515 FAILED"
```

(1514 is UDP, so a TCP probe won't apply — it's covered by the actual agent connection test in Part 7.)

---

## Part 5 — Register the Agent on the Wazuh Manager

Run on the **macOS laptop**.

### 5.1 Ensure authd is running (start if needed)

```bash
docker exec wazuh-manager /var/ossec/bin/wazuh-authd -d &
```

### 5.2 Get API Token

```bash
TOKEN=$(curl -su wazuh:wazuh -k -X GET \
  "https://localhost:55000/security/user/authenticate?raw=true")
echo $TOKEN
```

### 5.3 Register the Agent

```bash
curl -k -X POST "https://localhost:55000/agents" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name": "dvwa-gcp-new", "ip": "any"}'
```

Note the agent `id` (e.g. `002`) from the response.

### 5.4 Get the Agent Key

```bash
curl -k -X GET "https://localhost:55000/agents/002/key" \
  -H "Authorization: Bearer $TOKEN"
```

Copy the `key` value from the response.

---

## Part 6 — Import the Key on the GCP VM

```bash
sudo /var/ossec/bin/manage_agents
```

In the interactive menu:
- Press `I` to import key
- Paste the full base64 key from Step 5.4
- Confirm with `y`, then `Q` to quit

Then start the agent:
```bash
sudo systemctl daemon-reload
sudo systemctl enable wazuh-agent
sudo systemctl restart wazuh-agent
sudo tail -20 /var/ossec/logs/ossec.log
```

---

## Part 7 — Verify Connection on the Manager

On the **macOS laptop**:

```bash
docker exec wazuh-manager /var/ossec/bin/agent_control -l
```

Expected output:
```
ID: 000, Name: wazuh.manager (server), IP: 127.0.0.1, Active/Local
ID: 002, Name: dvwa-gcp-new, IP: any, Active
```

---

## Key Reference

| Item | Value |
|------|-------|
| GCP VM hostname (Tailscale) | `dvwa-gcp-new` |
| GCP VM Tailscale IP | `100.94.113.52` |
| GCP VM OS | Debian GNU/Linux 13 (trixie) |
| Wazuh Manager Tailscale IP | `100.92.118.44` |
| Wazuh API user | `wazuh` |
| Wazuh API password | `wazuh` |
| Wazuh Agent version | `4.7.3-1` (must match manager) |
| Agent protocol | `UDP` |
| Agent port | `1514` |
| Auth port | `1515` (TCP) |
| Registered agent ID | `002` |

---

## Troubleshooting

**Agent installs and starts but never shows "Active"**
→ Version mismatch between agent and manager. Check `dpkg -l | grep wazuh-agent` vs. the manager's image tag in `docker-compose.yml`, and reinstall the matching version (see Part 3.2).

**`nc: command not found`**
→ Minimal Debian images don't ship netcat. Use the `bash -c 'cat < /dev/null > /dev/tcp/HOST/PORT'` trick instead (see Part 4).

**`cannot attach stdin to a TTY-enabled container because stdin is not a terminal`**
→ Drop `-it` from `docker exec` when running non-interactively (e.g. from a script or Claude Code) — the plain `docker exec wazuh-manager ...` form works fine here.

**Agent shows "Never connected"**
→ IP mismatch. Register with `"ip": "any"` via the API (see Part 5.3).

**SSL error (5) on agent logs**
→ authd not running on the manager. Run `wazuh-authd -d &` (see Part 5.1).

**`ls: cannot open directory '/var/ossec': Permission denied`**
→ Expected for a non-root user; prefix with `sudo`.
