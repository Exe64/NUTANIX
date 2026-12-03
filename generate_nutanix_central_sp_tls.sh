#!/usr/bin/env bash
set -Eeuo pipefail

# Génère les clés privées et CSR TLS pour Nutanix Central et Service Provider Central.
# Par défaut, le script génère des CSR. Avec --sign, il signe les CSR
# avec une CA OpenSSL existante. --init-ca crée une CA locale protégée par mot
# de passe ; en production, préférez une CA intermédiaire dédiée et protégez
# la clé de la CA racine hors ligne.

umask 077

usage() {
  cat <<'EOF'
Usage:
  generate_nutanix_central_sp_tls.sh \
    --central-fqdn <fqdn> \
    --sp-fqdn <fqdn> \
    --organization <nom> \
    [options]

Options:
  --central-ip <ip>       Ajoute une IP au SAN Nutanix Central (répétable)
  --sp-ip <ip>            Ajoute une IP au SAN SP Central (répétable)
  --country <XX>          Pays ISO-3166 (défaut: FR)
  --state <région>        État/région (défaut: Ile-de-France)
  --locality <ville>      Ville (défaut: Paris)
  --org-unit <unité>      Unité organisationnelle (défaut: Infrastructure)
  --out-dir <répertoire>  Répertoire de sortie (défaut: ./nutanix-tls-YYYYmmdd-HHMMSS)
  --days <jours>          Validité des certificats signés/auto-signés (défaut: 825)
  --ca-dir <répertoire>   Répertoire contenant ca.crt et ca.key
  --ca-cert <fichier>     Certificat CA PEM à utiliser pour signer
  --ca-key <fichier>      Clé privée CA à utiliser pour signer
  --init-ca               Crée une CA OpenSSL locale chiffrée par mot de passe
  --sign                  Signe les CSR avec la CA indiquée ou créée
  --self-signed           Génère des certificats auto-signés pour un lab/POC
  --help                  Affiche cette aide

Exemple avec une CA OpenSSL locale :
  ./generate_nutanix_central_sp_tls.sh \
    --central-fqdn central.example.net \
    --sp-fqdn spcentral.example.net \
    --organization "Example ISP" \
    --ca-dir /etc/pki/nutanix-ca --init-ca --sign

Exemple avec une CA existante :
  ./generate_nutanix_central_sp_tls.sh \
    --central-fqdn central.example.net \
    --sp-fqdn spcentral.example.net \
    --organization "Example ISP" \
    --ca-cert /etc/pki/nutanix-ca/ca.crt \
    --ca-key /etc/pki/nutanix-ca/ca.key --sign

Exemple lab :
  ./generate_nutanix_central_sp_tls.sh \
    --central-fqdn central.lab.example.net \
    --sp-fqdn spcentral.lab.example.net \
    --organization "Example Lab" --self-signed
EOF
}

require_value() {
  [[ $# -ge 2 && -n "$2" ]] || { echo "Option sans valeur: $1" >&2; usage >&2; exit 2; }
}

CENTRAL_FQDN=""
SP_FQDN=""
ORGANIZATION=""
COUNTRY="FR"
STATE="Ile-de-France"
LOCALITY="Paris"
ORG_UNIT="Infrastructure"
OUT_DIR="./nutanix-tls-$(date +%Y%m%d-%H%M%S)"
DAYS=825
CA_DIR=""
CA_CERT=""
CA_KEY=""
INIT_CA=false
SIGN=false
SELF_SIGNED=false
declare -a CENTRAL_IPS=()
declare -a SP_IPS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --central-fqdn) require_value "$@"; CENTRAL_FQDN="$2"; shift 2 ;;
    --sp-fqdn) require_value "$@"; SP_FQDN="$2"; shift 2 ;;
    --organization) require_value "$@"; ORGANIZATION="$2"; shift 2 ;;
    --central-ip) require_value "$@"; CENTRAL_IPS+=("$2"); shift 2 ;;
    --sp-ip) require_value "$@"; SP_IPS+=("$2"); shift 2 ;;
    --country) require_value "$@"; COUNTRY="$2"; shift 2 ;;
    --state) require_value "$@"; STATE="$2"; shift 2 ;;
    --locality) require_value "$@"; LOCALITY="$2"; shift 2 ;;
    --org-unit) require_value "$@"; ORG_UNIT="$2"; shift 2 ;;
    --out-dir) require_value "$@"; OUT_DIR="$2"; shift 2 ;;
    --days) require_value "$@"; DAYS="$2"; shift 2 ;;
    --ca-dir) require_value "$@"; CA_DIR="$2"; shift 2 ;;
    --ca-cert) require_value "$@"; CA_CERT="$2"; shift 2 ;;
    --ca-key) require_value "$@"; CA_KEY="$2"; shift 2 ;;
    --init-ca) INIT_CA=true; shift ;;
    --sign) SIGN=true; shift ;;
    --self-signed) SELF_SIGNED=true; shift ;;
    --help|-h) usage; exit 0 ;;
    *) echo "Option inconnue: $1" >&2; usage >&2; exit 2 ;;
  esac
done

command -v openssl >/dev/null 2>&1 || { echo "openssl est requis." >&2; exit 1; }
[[ -n "$CENTRAL_FQDN" && -n "$SP_FQDN" && -n "$ORGANIZATION" ]] || {
  echo "--central-fqdn, --sp-fqdn et --organization sont obligatoires." >&2
  usage >&2
  exit 2
}
[[ "$COUNTRY" =~ ^[A-Za-z]{2}$ ]] || { echo "--country doit contenir 2 lettres." >&2; exit 2; }
[[ "$DAYS" =~ ^[0-9]+$ && "$DAYS" -gt 0 ]] || { echo "--days doit être un entier positif." >&2; exit 2; }
[[ "$SIGN" == false || "$SELF_SIGNED" == false ]] || { echo "--sign et --self-signed sont incompatibles." >&2; exit 2; }
[[ "$INIT_CA" == false || "$SELF_SIGNED" == false ]] || { echo "--init-ca et --self-signed sont incompatibles." >&2; exit 2; }

mkdir -p "$OUT_DIR"
chmod 700 "$OUT_DIR"

create_or_load_ca() {
  [[ "$SIGN" == true ]] || return 0

  if [[ "$INIT_CA" == true ]]; then
    [[ -n "$CA_DIR" ]] || CA_DIR="${OUT_DIR}/ca"
    mkdir -p "$CA_DIR"
    chmod 700 "$CA_DIR"
    CA_CERT="${CA_DIR}/ca.crt"
    CA_KEY="${CA_DIR}/ca.key"

    if [[ ! -e "$CA_CERT" || ! -e "$CA_KEY" ]]; then
      echo "Création de la CA OpenSSL : ${CA_DIR}"
      echo "La clé de CA sera protégée par un mot de passe."
      openssl genpkey -algorithm RSA -aes-256-cbc \
        -pkeyopt rsa_keygen_bits:4096 -out "$CA_KEY"
      openssl req -x509 -sha256 -days 3650 -key "$CA_KEY" -out "$CA_CERT" \
        -subj "/C=${COUNTRY}/ST=${STATE}/L=${LOCALITY}/O=${ORGANIZATION}/OU=${ORG_UNIT}/CN=Nutanix TLS Issuing CA" \
        -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" \
        -addext "subjectKeyIdentifier=hash"
      chmod 600 "$CA_KEY"
      chmod 644 "$CA_CERT"
    else
      echo "CA existante utilisée : ${CA_CERT}"
    fi
  fi

  [[ -n "$CA_CERT" && -n "$CA_KEY" ]] || {
    echo "Avec --sign, fournir --ca-cert et --ca-key, ou utiliser --init-ca --ca-dir <dir>." >&2
    exit 2
  }
  [[ -r "$CA_CERT" && -r "$CA_KEY" ]] || {
    echo "Certificat ou clé CA inaccessible : $CA_CERT / $CA_KEY" >&2
    exit 1
  }
  openssl x509 -in "$CA_CERT" -noout >/dev/null || { echo "Certificat CA invalide." >&2; exit 1; }
  openssl pkey -in "$CA_KEY" -pubout >/dev/null || { echo "Clé CA invalide ou mot de passe incorrect." >&2; exit 1; }
}

make_config() {
  local service="$1" fqdn="$2" config="$3"
  shift 3
  local -a ips=("$@")
  local i=1

  cat > "$config" <<EOF
[ req ]
default_bits = 2048
prompt = no
distinguished_name = dn
req_extensions = v3_req

[ dn ]
C = ${COUNTRY}
ST = ${STATE}
L = ${LOCALITY}
O = ${ORGANIZATION}
OU = ${ORG_UNIT}
CN = ${fqdn}

[ v3_req ]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names

[ alt_names ]
DNS.1 = ${fqdn}
EOF

  if [[ "$service" == "nutanix-central" ]]; then
    i=2
    printf 'DNS.%d = *.domains.%s\n' "$i" "$fqdn" >> "$config"
    i=$((i + 1)); printf 'DNS.%d = *.services.%s\n' "$i" "$fqdn" >> "$config"
    i=$((i + 1)); printf 'DNS.%d = iam.%s\n' "$i" "$fqdn" >> "$config"
    i=$((i + 1)); printf 'DNS.%d = *.transport.%s\n' "$i" "$fqdn" >> "$config"
    i=$((i + 1)); printf 'DNS.%d = ncm.data.%s\n' "$i" "$fqdn" >> "$config"
  elif [[ "$service" == "sp-central" ]]; then
    # Les URLs tenant sont de la forme tenant-name.tenants.<SP_FQDN>.
    i=2
    printf 'DNS.%d = *.tenants.%s\n' "$i" "$fqdn" >> "$config"
  fi

  local ip
  for ip in "${ips[@]}"; do
    [[ "$ip" =~ ^[0-9a-fA-F:.]+$ ]] || { echo "IP invalide: $ip" >&2; exit 2; }
    i=$((i + 1))
    printf 'IP.%d = %s\n' "$i" "$ip" >> "$config"
  done
}

sign_service() {
  local service="$1"
  local csr="${OUT_DIR}/${service}.csr"
  local crt="${OUT_DIR}/${service}.crt"
  local cfg="${OUT_DIR}/${service}-openssl.cnf"
  local serial="${CA_DIR:-${OUT_DIR}}/ca.srl"

  if [[ ! -e "$serial" ]]; then
    openssl x509 -req -sha256 -days "$DAYS" -in "$csr" \
      -CA "$CA_CERT" -CAkey "$CA_KEY" -CAcreateserial -CAserial "$serial" \
      -out "$crt" -extfile "$cfg" -extensions v3_req
  else
    openssl x509 -req -sha256 -days "$DAYS" -in "$csr" \
      -CA "$CA_CERT" -CAkey "$CA_KEY" -CAserial "$serial" \
      -out "$crt" -extfile "$cfg" -extensions v3_req
  fi
  chmod 644 "$crt"
  openssl verify -CAfile "$CA_CERT" "$crt"
  echo "     CRT : ${crt}"
}

generate_service() {
  local service="$1" fqdn="$2"
  shift 2
  local key="${OUT_DIR}/${service}.key"
  local csr="${OUT_DIR}/${service}.csr"
  local crt="${OUT_DIR}/${service}.crt"
  local cfg="${OUT_DIR}/${service}-openssl.cnf"

  make_config "$service" "$fqdn" "$cfg" "$@"

  openssl genrsa -out "$key" 2048 >/dev/null 2>&1
  openssl req -new -sha256 -key "$key" -out "$csr" -config "$cfg"
  chmod 600 "$key"
  chmod 644 "$csr" "$cfg"

  if [[ "$SELF_SIGNED" == true ]]; then
    openssl req -x509 -sha256 -days "$DAYS" -key "$key" -out "$crt" \
      -config "$cfg" -extensions v3_req
    chmod 644 "$crt"
  fi

  echo "[OK] ${service}:"
  echo "     clé : ${key}"
  echo "     CSR : ${csr}"
  [[ "$SELF_SIGNED" == true ]] && echo "     CRT : ${crt} (lab uniquement)"
  echo "     SAN :"
  openssl req -in "$csr" -noout -text | awk '/Subject Alternative Name/{getline; sub(/^ +/, ""); print; exit}' | sed 's/^/       /'
}

echo "Génération TLS Nutanix Central / Service Provider Central"
echo "Répertoire : ${OUT_DIR}"
[[ "$SELF_SIGNED" == true ]] && echo "ATTENTION : mode auto-signé, ne pas utiliser en production."

create_or_load_ca
generate_service "nutanix-central" "$CENTRAL_FQDN" "${CENTRAL_IPS[@]}"
generate_service "sp-central" "$SP_FQDN" "${SP_IPS[@]}"
if [[ "$SIGN" == true ]]; then
  sign_service "nutanix-central"
  sign_service "sp-central"
fi

cat > "${OUT_DIR}/README.txt" <<EOF
Fichiers générés
================

nutanix-central.key       Clé privée non chiffrée : protéger strictement
nutanix-central.csr       CSR Nutanix Central
nutanix-central.crt       Certificat signé si --sign ou auto-signé si --self-signed
nutanix-central-openssl.cnf  SAN du certificat Nutanix Central
sp-central.key            Clé privée non chiffrée : protéger strictement
sp-central.csr            CSR SP Central
sp-central.crt            Certificat signé si --sign ou auto-signé si --self-signed
sp-central-openssl.cnf   SAN du certificat SP Central

Après signature par la CA, préparer pour le déploiement :
* certificat serveur PEM/Base64 correspondant au CSR
* clé privée .key correspondante, non chiffrée
* chaîne CA dans un seul fichier PEM, intermédiaire(s) puis racine en dernier

SAN Nutanix Central :
* ${CENTRAL_FQDN}
* *.domains.${CENTRAL_FQDN}
* *.services.${CENTRAL_FQDN}
* iam.${CENTRAL_FQDN}
* *.transport.${CENTRAL_FQDN}
* ncm.data.${CENTRAL_FQDN}

SAN SP Central :
* ${SP_FQDN}
* *.tenants.${SP_FQDN}
EOF
chmod 644 "${OUT_DIR}/README.txt"

echo
if [[ "$SELF_SIGNED" == true ]]; then
  echo "Certificats auto-signés créés pour test uniquement."
elif [[ "$SIGN" == true ]]; then
  echo "Certificats signés par la CA OpenSSL et vérifiés avec openssl verify."
else
  echo "CSR créés. Les envoyer à la PKI, puis récupérer les certificats signés."
fi
