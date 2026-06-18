#!/bin/bash
# generate-certs.sh
# Genera los certificados SSL necesarios para Wazuh en el lab de tesis
# Ejecutar UNA SOLA VEZ antes de levantar docker compose
# Requiere: docker (para usar la imagen de generación de certs de Wazuh)

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CERT_OUTPUT="${SCRIPT_DIR}/wazuh-certificates.tar"

echo "=== Generando certificados SSL para Wazuh ==="

# Descarga el script oficial de generación de certificados de Wazuh
curl -sO https://packages.wazuh.com/4.7/wazuh-certs-tool.sh
curl -sO https://packages.wazuh.com/4.7/config.yml

# Crear config.yml para el lab
cat > config.yml << 'EOF'
nodes:
  indexer:
    - name: wazuh.indexer
      ip: wazuh.indexer

  server:
    - name: wazuh.manager
      ip: wazuh.manager

  dashboard:
    - name: wazuh.dashboard
      ip: wazuh.dashboard
EOF

# Generar certificados
bash wazuh-certs-tool.sh -A

# Empaquetar en tar
tar -cvf "${CERT_OUTPUT}" -C wazuh-certificates .

echo ""
echo "✅ Certificados generados: ${CERT_OUTPUT}"
echo "   Ahora puedes ejecutar: docker compose up -d wazuh.indexer"

# Limpiar temporales
rm -f wazuh-certs-tool.sh config.yml
rm -rf wazuh-certificates/
