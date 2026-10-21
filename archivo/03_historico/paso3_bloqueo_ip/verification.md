# Verification checklist

## 0. Pre-flight (do this before triggering anything end to end)

```bash
# Confirm iptables + jq landed in the dvwa container and NET_ADMIN is effective
docker exec dvwa which iptables jq
docker exec dvwa iptables -L INPUT -n     # should run without "Operation not permitted"

# Confirm the AR script is present, root-owned, correct perms
docker exec dvwa ls -l /var/ossec/active-response/bin/bloqueo-ip-tesis.sh
# expect: -rwxr-x---  1 root root ...

# Confirm Tracecat can even reach the Wazuh API before wiring the full workflow
docker exec <a_tracecat_container> curl -sk -u wazuh:wazuh \
  -X POST https://host.docker.internal:55000/security/user/authenticate
# expect a JSON body with a "token" field, not a connection error
```

## 1. Baseline — confirm the attacker IP is NOT blocked yet

```bash
ATTACKER_IP=<ip of your attack container/host>
curl -s -o /dev/null -w "%{http_code}\n" --interface "$ATTACKER_IP" http://<dvwa_host>:<port>/
# expect 200 (or whatever DVWA normally returns)
```

## 2. Trigger a real (or simulated) DVWA attack

Use whatever you used in Steps 1–2 (e.g. a SQLi/XSS payload against DVWA from the attacker
container) so Wazuh raises the signature-based alert that feeds langchain-service.

## 3. Watch the pipeline live, in three terminals

```bash
# Terminal A — langchain-service logs (confirms /alerta-web ran + despachar_tracecat() fired)
docker logs -f langchain-service

# Terminal B — Wazuh manager's generic AR log (confirms the manager dispatched the command)
docker exec wazuh-manager tail -f /var/ossec/logs/active-response/active-responses.log

# Terminal C — your custom structured log (confirms the script itself ran and what it did)
docker exec dvwa tail -f /var/ossec/active-response/bloqueo-ip-tesis.log
```

You're looking for a line like:
```json
{"timestamp":"...","alert_id":"...","source_ip":"<attacker_ip>","severity":"...","action":"add","status":"success","detail":"iptables_drop_added"}
```

## 4. Confirm in Tracecat's own UI

Open `http://localhost:3690`, find the workflow run, and check:
- `wazuh_authenticate` returned a token (200)
- `wazuh_lookup_dvwa_agent_id` returned a non-empty `affected_items`
- `wazuh_trigger_active_response` returned 200 and an ack in `.data`
- `log_enforcement_result` shows the summarized record — this is your clean per-run artifact
  for the thesis

## 5. Confirm the rule actually exists on the DVWA agent

```bash
docker exec dvwa iptables -L INPUT -n -v | grep <attacker_ip>
# expect a DROP line matching the source IP
```

## 6. Confirm enforcement — the real test

```bash
# From the blocked IP: should now fail/timeout
curl -s --max-time 5 --interface "$ATTACKER_IP" http://<dvwa_host>:<port>/
echo "exit code: $?"   # expect non-zero (timeout), not 200

# Control: from a DIFFERENT, non-blocked IP, DVWA should still respond normally
curl -s -o /dev/null -w "%{http_code}\n" --interface "$OTHER_IP" http://<dvwa_host>:<port>/
# expect 200 — proves this is a targeted per-IP block, not an accidental full outage
```

If step 6's first curl hangs until the timeout and the second returns 200, you have an
end-to-end, verifiably-real IP block driven entirely by the Claude analysis → Tracecat →
Wazuh active-response chain — which is the thing worth screenshotting/logging for the thesis.

## 7. Cleanup / reset between test runs

```bash
docker exec dvwa iptables -D INPUT -s <attacker_ip> -j DROP
```
(Or send a "delete" command action through the same Tracecat action manually, to also
exercise/verify the removal path.)
