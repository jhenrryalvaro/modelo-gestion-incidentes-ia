#!/bin/sh
#
# bloqueo-ip-tesis.sh — custom Wazuh active-response script for the "bloqueo_ip" playbook
#
# Installed at: /var/ossec/active-response/bin/bloqueo-ip-tesis.sh on the DVWA agent
# container. Must be owned by root, mode 0750 (Wazuh refuses to run AR scripts that are
# group/world-writable or not root-owned).
#
# Invoked on demand by Tracecat via the Wazuh API ad-hoc call:
#   PUT /active-response?agents_list=<dvwa_agent_id>
#   { "command": "!bloqueo-ip-tesis.sh", "arguments": ["<source_ip>", "<alert_id>", "<severity>"] }
#
# Stdin JSON contract verified against the real Wazuh 4.7.3 manager in this lab (2026-07-22,
# ad-hoc "!" call captured on the dvwa agent):
#   {"version":1,"origin":{"name":null,"module":"wazuh-execd"},"command":"add",
#    "parameters":{"extra_args":["<source_ip>","<alert_id>","<severity>"],"alert":{},
#    "program":"active-response/bin/bloqueo-ip-tesis.sh"}}
#
# IMPORTANT: this script must always terminate. Wazuh's execd on the agent runs
# active-response invocations serially per agent — a script that blocks on stdin (e.g. `cat`
# instead of a single `read -r`) hangs forever and silently swallows every subsequent
# active-response command sent to this agent, with no error surfaced in ossec.log or the
# API response. Verified empirically in this lab. Do not change the single `read -r` below
# to anything that reads until EOF.

LOG_FILE="/var/ossec/active-response/bloqueo-ip-tesis.log"
read -r INPUT_JSON

command_action=$(echo "$INPUT_JSON" | jq -r '.command // empty')
source_ip=$(echo "$INPUT_JSON" | jq -r '.parameters.extra_args[0] // empty')
alert_id=$(echo "$INPUT_JSON" | jq -r '.parameters.extra_args[1] // "unknown"')
severity=$(echo "$INPUT_JSON" | jq -r '.parameters.extra_args[2] // "unknown"')
ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

log_json() {
    status="$1"
    detail="$2"
    printf '{"timestamp":"%s","alert_id":"%s","source_ip":"%s","severity":"%s","action":"%s","status":"%s","detail":"%s"}\n' \
        "$ts" "$alert_id" "$source_ip" "$severity" "$command_action" "$status" "$detail" >> "$LOG_FILE"
}

if [ -z "$source_ip" ]; then
    log_json "error" "missing_source_ip"
    exit 1
fi

case "$command_action" in
    add)
        # Idempotent: don't stack duplicate DROP rules if Tracecat retries.
        if ! iptables -C INPUT -s "$source_ip" -j DROP 2>/dev/null; then
            if iptables -A INPUT -s "$source_ip" -j DROP; then
                log_json "success" "iptables_drop_added"
            else
                log_json "error" "iptables_insert_failed"
                exit 1
            fi
        else
            log_json "success" "rule_already_present"
        fi
        ;;
    delete)
        if iptables -C INPUT -s "$source_ip" -j DROP 2>/dev/null; then
            if iptables -D INPUT -s "$source_ip" -j DROP; then
                log_json "success" "iptables_drop_removed"
            else
                log_json "error" "iptables_delete_failed"
                exit 1
            fi
        else
            log_json "success" "rule_not_present"
        fi
        ;;
    *)
        log_json "error" "unknown_command_action:${command_action}"
        exit 1
        ;;
esac

exit 0
