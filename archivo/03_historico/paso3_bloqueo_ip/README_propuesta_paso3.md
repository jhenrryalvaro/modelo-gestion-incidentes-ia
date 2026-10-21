# Step 3 — Real IP block enforcement (Tracecat → Wazuh AR)

## Decision: Option 1 (Wazuh active-response on the DVWA agent), not 2 or 3

**Why not #2 (Docker socket disconnect):**
- Semantically wrong for `bloqueo_ip` — it's a *host* isolation action, not an IP-level block.
  Save it for the `aislamiento_host` playbook you already have as a separate action later;
  don't reuse it here.
- Mounting `docker.sock` into a Tracecat action container is a real privilege-escalation /
  container-escape vector (full control of the Docker daemon = root on the host). Worth a
  paragraph in your thesis's threat-model/limitations section either way, but not something
  to add casually just to make this step easier.

**Why not #3 (reverse proxy + blocklist):**
- Legitimate for production, but it's a new architectural component that isn't in your
  current diagram, and it *bypasses* the Wazuh active-response subsystem you're supposed to
  be evaluating for the thesis. It'd be a good "future work" paragraph, not this step.

**Why #1 works despite "no real host firewall":**
Each container has its own network namespace. An `iptables` rule applied *inside* the DVWA
container's netns (INPUT chain, filtering by source IP) genuinely drops packets before they
reach the DVWA process — this doesn't need a host-level firewall at all, because the
enforcement point is the target's own netns, which is exactly where Wazuh active-response
normally operates (this is precisely what the stock `firewall-drop.sh` AR script does on a
real Linux host).

**Important simplification:** Wazuh ships a default active-response script called
`firewall-drop.sh` in every agent install (`/var/ossec/active-response/bin/firewall-drop.sh`).
It already does add/delete iptables DROP rules by source IP, in the exact JSON contract the
manager sends. You do **not** need to write this from scratch. What you need is:

1. `iptables` + `NET_ADMIN`/`NET_RAW` in the DVWA container so the script can actually run.
2. A way to invoke it **on demand** from Tracecat (not bound to a Wazuh correlation rule,
   since the decision to block already happened in your LangChain/Claude analysis step).
   Wazuh's API supports this via the `!` ad-hoc prefix on `PUT /active-response` — it tells
   the manager "run this script on this agent with these args" without needing a
   `<active-response>` block wired to a rule ID.
3. A thin wrapper script (`bloqueo-ip-tesis.sh`, included here) that calls the real
   `firewall-drop.sh` logic but also writes a structured JSON line to its own log file with
   `alert_id`, `playbook`, `severity`, `source_ip` — so you have a clean, parseable artifact
   for the thesis's evaluation/metrics chapter (response latency, block confirmation, etc.)
   instead of digging through the generic Wazuh AR log.

## Flow after this step

```
Wazuh alert (DVWA signature)
  → langchain-service /alerta-web (Claude analysis)
  → despachar_tracecat() POST webhook {alert_id, playbook="bloqueo_ip", severity, source_ip, ...}
  → Tracecat workflow (Step 2, extended here):
        1. branch on playbook == "bloqueo_ip"
        2. POST /security/user/authenticate (Wazuh API) → JWT
        3. GET /agents?name=dvwa → agent_id
        4. PUT /active-response?agents_list={agent_id}
             body: {"command": "!bloqueo-ip-tesis.sh", "arguments": [source_ip, alert_id, severity]}
        5. log Tracecat action result
  → DVWA agent executes bloqueo-ip-tesis.sh → iptables -A INPUT -s {source_ip} -j DROP
  → subsequent packets from source_ip to DVWA are dropped in DVWA's own netns
```

## Files in this bundle

```
dvwa-agent/
  entrypoint.additions.sh        # snippet to merge into your existing dvwa/entrypoint.sh
  active-response/
    bloqueo-ip-tesis.sh          # custom AR wrapper script (installed on the agent/container)
docker-compose.override.dvwa.yml # cap_add + volume mount for the dvwa service
wazuh-manager/
  ossec-command-snippet.xml      # OPTIONAL — only needed if you don't use the "!" ad-hoc mode
tracecat/
  workflow-step3-bloqueo-ip.yaml # actions to append to your Step-2 Tracecat workflow
tests/
  verification.md                # exact commands to prove the block is real
```

## ⚠️ What I could not verify for you

I don't have network access to your machine, so none of this has been executed against your
actual Wazuh manager, DVWA container, or Tracecat instance. Specifically double-check before
you trust it:

- **Wazuh API version quirks.** The `!`-prefixed ad-hoc active-response call and the exact
  request body shape (`command` vs `command` + `custom: true`, argument ordering) have shifted
  slightly across Wazuh 4.3 → 4.7 → 4.9+. Check `https://<manager>:55000/` root response for
  the version, then confirm against that version's API docs
  (`GET /active-response` docs page, "Run a command"). I've written the script for the
  current-generation contract but flagged the one line most likely to need tweaking.
- **Stdin JSON shape the script actually receives.** I based the parsing on the documented AR
  contract, but first deployment you should dump raw stdin to a debug file (shown in the
  script, commented out) and confirm field names/paths before relying on the parsed values.
- **Agent ID stability.** Since DVWA auto-registers on every container restart, its agent ID
  can change. Step 3 of the workflow (`GET /agents?name=dvwa`) resolves it fresh each run —
  don't hardcode an ID anywhere.
