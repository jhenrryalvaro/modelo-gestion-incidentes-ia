#!/bin/sh
#
# bloqueo-ip-tesis.sh — custom Wazuh active-response script for the "bloqueo_ip" playbook
#
# Installed at: /var/ossec/active-response/bin/bloqueo-ip-tesis.sh on the DVWA agent
# container. Must be owned by root, mode 0750 (Wazuh refuses to run AR scripts that are
# group/world-writable or not root-owned — set this explicitly wherever you copy it).
#
# Invoked by the manager via the Wazuh API ad-hoc call:
#   PUT /active-response?agents_list=<dvwa_agent_id>
#   { "command": "!bloqueo-ip-tesis.sh", "arguments": ["<source_ip>", "<alert_id>", "<severity>"] }
#
# Wazuh feeds this script a JSON document on stdin, e.g.:
#   {
#     "version": 1,
#     "origin": {"name": "...", "module": "api"},
#     "command": "add",              <-- "add" or "delete"
#     "parameters": {
#       "extra_args": ["<source_ip>", "<alert_id>", "<severity>"],
#       "alert": { ... }
#     }
#   }
#
# NOTE: field names above match the current-generation Wazuh AR contract. If your version
# differs, uncomment the debug line below, trigger one manual call from the Wazuh API, and
# inspect /var/ossec/active-response/bin/bloqueo-ip-tesis.debug.json to confirm before relying
# on this in the thesis's evaluation runs.

LOCAL_DIR=$(dirname "$0")
LOG_FILE="/var/ossec/active-response/bloqueo-ip-tesis.log"
read -r INPUT_JSON

# Uncomment for first-run debugging:
# echo "$INPUT_JSON" > "${LOCAL_DIR}/bloqueo-ip-tesis.debug.json"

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
