# Azure VM (Metasploitable) + Wazuh Agent Setup

## Context

This guide documents the deployment of a Metasploitable lab VM on Azure (Free Tier) and its integration with the Wazuh SIEM/XDR running on Docker (macOS), connected via Tailscale mesh network.

**Architecture:**
```
macOS (Docker) — Wazuh Manager (100.92.118.44)
        ↕ Tailscale mesh
Azure VM Metasploitable (100.111.252.76 / 9.205.152.218)
```

---

## Part 1 — Deploy the Azure VM

All commands run in **Azure Cloud Shell** (portal.azure.com → `>_` icon).

### 1.1 Create Resource Group

```bash
az group create \
  --name rg-thesis-metasploitable \
  --location denmarkeast
```

> **Note:** `eastus` and `eastus2` may have capacity restrictions for `Standard_B1s`. Use `denmarkeast` as fallback. To check available regions:
> ```bash
> az vm list-skus --size Standard_B1s --all --output table
> ```

### 1.2 Create Virtual Network and Subnet

```bash
az network vnet create \
  --resource-group rg-thesis-metasploitable \
  --name vnet-metasploitable \
  --address-prefix 10.10.0.0/24 \
  --subnet-name subnet-lab \
  --subnet-prefix 10.10.0.0/26
```

### 1.3 Create Network Security Group

```bash
az network nsg create \
  --resource-group rg-thesis-metasploitable \
  --name nsg-metasploitable
```

Allow SSH temporarily (lock down after Tailscale is installed):

```bash
az network nsg rule create \
  --resource-group rg-thesis-metasploitable \
  --nsg-name nsg-metasploitable \
  --name allow-ssh \
  --priority 100 \
  --source-address-prefixes '*' \
  --destination-port-ranges 22 \
  --access Allow \
  --protocol Tcp
```

### 1.4 Create the VM

```bash
az vm create \
  --resource-group rg-thesis-metasploitable \
  --name vm-metasploitable \
  --vnet-name vnet-metasploitable \
  --subnet subnet-lab \
  --nsg nsg-metasploitable \
  --image Ubuntu2204 \
  --size Standard_B1s \
  --admin-username thesisadmin \
  --generate-ssh-keys \
  --public-ip-address-allocation static \
  --location denmarkeast
```

Note the `publicIpAddress` from the output — you will need it to SSH in.

### 1.5 Get the Public IP

```bash
az vm show \
  --resource-group rg-thesis-metasploitable \
  --name vm-metasploitable \
  --show-details \
  --query publicIps \
  --output tsv
```

---

## Part 2 — SSH Access

### Cloud Shell SSH (temporary)

Azure Cloud Shell generates SSH keys during VM creation at `~/.ssh/id_rsa`. **These keys are lost when Cloud Shell resets.** To regenerate and re-push:

```bash
# Step 1 — Regenerate key pair
ssh-keygen -t rsa -b 4096 -f ~/.ssh/id_rsa -N ""

# Step 2 — Push to VM
az vm user update \
  --resource-group rg-thesis-metasploitable \
  --name vm-metasploitable \
  --username thesisadmin \
  --ssh-key-value "$(cat ~/.ssh/id_rsa.pub)"

# Step 3 — Connect
ssh thesisadmin@<PUBLIC_IP>
```

### Laptop SSH (permanent — recommended)

In Azure Cloud Shell:
```bash
cat ~/.ssh/id_rsa
```

Copy the entire output. On your **Mac terminal**:
```bash
nano ~/.ssh/azure_metasploitable
# Paste the key, Ctrl+X → Y → Enter

chmod 600 ~/.ssh/azure_metasploitable
ssh -i ~/.ssh/azure_metasploitable thesisadmin@<PUBLIC_IP>
```

---

## Part 3 — Install Tailscale on the Azure VM

Run inside the Azure VM:

```bash
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up
```

Open the authentication URL printed in the terminal in your browser to authorize the VM into your Tailscale network.

Verify the Tailscale IP:
```bash
tailscale ip -4
# Returns: 100.x.x.x
```

After Tailscale is working, lock down the NSG to only allow Tailscale traffic:
```bash
az network nsg rule update \
  --resource-group rg-thesis-metasploitable \
  --nsg-name nsg-metasploitable \
  --name allow-ssh \
  --source-address-prefixes 100.64.0.0/10
```

---

## Part 4 — Install Wazuh Agent on the Azure VM

### 4.1 Add Wazuh Repository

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

### 4.2 Install Wazuh Agent v4.7.3 (must match manager version)

```bash
sudo WAZUH_MANAGER='100.92.118.44' apt-get install wazuh-agent=4.7.3-1 -y
```

> Replace `100.92.118.44` with your Wazuh manager's Tailscale IP.
> Check it on your laptop with: `tailscale ip -4`

### 4.3 Fix Manager IP if Needed

If the install didn't apply the manager IP:
```bash
sudo sed -i 's/<address>MANAGER_IP<\/address>/<address>100.92.118.44<\/address>/' \
  /var/ossec/etc/ossec.conf

# Verify
sudo grep address /var/ossec/etc/ossec.conf
```

### 4.4 Set Protocol to UDP

```bash
sudo sed -i 's/<protocol>tcp<\/protocol>/<protocol>udp<\/protocol>/' \
  /var/ossec/etc/ossec.conf

# Verify
sudo grep protocol /var/ossec/etc/ossec.conf
```

### 4.5 Enable and Start the Agent

```bash
sudo systemctl daemon-reload
sudo systemctl enable wazuh-agent
sudo systemctl start wazuh-agent
sudo systemctl status wazuh-agent
```

### 4.6 Verify Connectivity to Manager

```bash
ping -c 3 100.92.118.44
nc -zv 100.92.118.44 1514
nc -zv 100.92.118.44 1515
```

All three should succeed.

---

## Part 5 — Register the Agent on the Wazuh Manager

Run on your **macOS laptop**.

### 5.1 Start authd (if not running)

```bash
docker exec -it wazuh-manager /var/ossec/bin/wazuh-authd -d &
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
  -d '{"name": "vm-metasploitable", "ip": "any"}'
```

Note the agent `id` (e.g. `001`) from the response.

### 5.4 Get the Agent Key

```bash
curl -k -X GET "https://localhost:55000/agents/001/key" \
  -H "Authorization: Bearer $TOKEN"
```

Copy the `key` value from the response.

---

## Part 6 — Import the Key on the Azure VM

SSH into the Azure VM and run:

```bash
sudo /var/ossec/bin/manage_agents
```

In the interactive menu:
- Press `I` to import key
- Paste the full base64 key from Step 5.4
- Confirm with `y`

Then restart the agent:
```bash
sudo systemctl restart wazuh-agent
sudo tail -20 /var/ossec/logs/ossec.log
```

---

## Part 7 — Verify Connection on the Manager

On your **macOS laptop**:

```bash
docker exec -it wazuh-manager /var/ossec/bin/agent_control -l
```

Expected output:
```
ID: 000, Name: wazuh.manager (server), IP: 127.0.0.1, Active/Local
ID: 001, Name: vm-metasploitable, IP: any, Active
```

---

## Key Reference

| Item | Value |
|------|-------|
| Azure VM public IP | `9.205.152.218` |
| Azure VM Tailscale IP | `100.111.252.76` |
| Azure VM SSH user | `thesisadmin` |
| Azure VM region | `denmarkeast` |
| Azure VM size | `Standard_B1s` |
| Wazuh Manager Tailscale IP | `100.92.118.44` |
| Wazuh API user | `wazuh` |
| Wazuh API password | `wazuh` |
| Wazuh Agent version | `4.7.3-1` |
| Agent protocol | `UDP` |
| Agent port | `1514` |

---

## docker-compose.yml Port Requirements

The Wazuh manager must expose both UDP and TCP on 1514:

```yaml
ports:
  - "1514:1514/udp"
  - "1514:1514/tcp"
  - "1515:1515"
  - "55000:55000"
```

## wazuh/config/ossec.conf Remote Block

```xml
<remote>
  <connection>secure</connection>
  <port>1514</port>
  <protocol>tcp,udp</protocol>
  <queue_size>131072</queue_size>
</remote>
```

---

## Troubleshooting

**SSH Permission denied (publickey)**
→ Cloud Shell reset and lost the key. Regenerate and re-push (see Part 2).

**Standard_B1s SkuNotAvailable**
→ Try `denmarkeast` region (see Part 1.1).

**Agent shows "Never connected"**
→ IP mismatch. Register with `"ip": "any"` via API (see Part 5).

**SSL error (5) on agent logs**
→ authd not running on manager. Run `wazuh-authd -d &` (see Part 5.1).

**Wazuh dashboard "not ready yet"**
→ Wait 3-5 minutes after stack starts. If persists, run securityadmin:
```bash
docker exec -it wazuh-indexer bash -c "
  export JAVA_HOME=/usr/share/wazuh-indexer/jdk && \
  bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
    -cd /usr/share/wazuh-indexer/opensearch-security/ \
    -nhnv \
    -cacert /usr/share/wazuh-indexer/certs/root-ca.pem \
    -cert /usr/share/wazuh-indexer/certs/admin.pem \
    -key /usr/share/wazuh-indexer/certs/admin-key.pem \
    -p 9200 -h 127.0.0.1
"
```



# connect to Azure metasploitable

```bash
ssh -i ~/.ssh/azure_metasploitable thesisadmin@9.205.152.218
```