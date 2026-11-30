#!/bin/bash
# Set up the benchmark Vault server (run as root on the Vault host).
# Follows install_vault.sh, with these differences:
#  - all secrets (PKI, unseal key, root token) go to /root/bench-secrets (mode 700),
#    never to stdout
#  - storage on local disk (/var/lib/vault-bench), since /opt is a shared NFS mount
#  - listener bound to the data-network address $VAULT_IP
set -euo pipefail
VAULT_IP=${1:?usage: $0 <vault_ip>}
S=/root/bench-secrets
PKI=$S/pki
umask 077
mkdir -p $PKI && chmod 700 $S $PKI
cd $PKI

if [ ! -f ca.pem ]; then
  openssl genrsa -out ca.key 4096 2>/dev/null
  openssl req -x509 -new -key ca.key -days 365 -out ca.pem -subj "/O=LIHA-bench/CN=LIHA-bench-CA"
  openssl genrsa -out vault.key 2048 2>/dev/null
  openssl req -new -key vault.key -subj "/O=LIHA-bench/CN=$VAULT_IP" -out vault.csr
  printf "subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n" "$VAULT_IP" > vault-ext.cnf
  openssl x509 -req -in vault.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 \
    -out vault.pem -extfile vault-ext.cnf 2>/dev/null
  openssl genrsa -out client.key 2048 2>/dev/null
  openssl req -new -key client.key -subj "/O=LIHA-bench/CN=liha-bench-client" -out client.csr
  printf "extendedKeyUsage=clientAuth\n" > client-ext.cnf
  openssl x509 -req -in client.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 365 \
    -out client.pem -extfile client-ext.cnf 2>/dev/null
fi

install -d -o vault -g vault -m 750 /etc/vault.d/tls /var/lib/vault-bench
install -o vault -g vault -m 640 vault.pem vault.key ca.pem /etc/vault.d/tls/

cat > /etc/vault.d/vault.hcl <<EOF
ui            = false
disable_mlock = false
storage "file" {
  path = "/var/lib/vault-bench"
}
listener "tcp" {
  address            = "$VAULT_IP:8200"
  tls_cert_file      = "/etc/vault.d/tls/vault.pem"
  tls_key_file       = "/etc/vault.d/tls/vault.key"
  tls_client_ca_file = "/etc/vault.d/tls/ca.pem"
}
api_addr = "https://$VAULT_IP:8200"
EOF
chown vault:vault /etc/vault.d/vault.hcl

systemctl enable --now vault >/dev/null 2>&1
sleep 3
export VAULT_ADDR="https://$VAULT_IP:8200" VAULT_CACERT=$PKI/ca.pem

if ! vault status -format=json 2>/dev/null | grep -q '"initialized": true'; then
  vault operator init -key-shares=1 -key-threshold=1 -format=json > $S/vault-init.json
fi
UNSEAL=$(python3 -c "import json;print(json.load(open('$S/vault-init.json'))['unseal_keys_b64'][0])")
vault operator unseal "$UNSEAL" >/dev/null
python3 -c "import json;print(json.load(open('$S/vault-init.json'))['root_token'])" > $S/root-token
export VAULT_TOKEN=$(cat $S/root-token)

vault secrets list -format=json | grep -q '"secret/"' || vault secrets enable -version=2 -path=secret kv >/dev/null
vault auth list -format=json | grep -q '"cert/"' || vault auth enable cert >/dev/null
vault policy write liha-read-policy - >/dev/null <<EOF
path "secret/data/networks/*"     { capabilities = ["read", "list"] }
path "secret/metadata/networks/*" { capabilities = ["read", "list"] }
EOF
vault write auth/cert/certs/liha-ca display_name=liha-ca policies=liha-read-policy \
  certificate=@$PKI/ca.pem ttl=3600 >/dev/null
vault status | grep -E "Initialized|Sealed|Version"
