#!/bin/sh
set -eu

cert=/etc/nginx/certs/server.crt
key=/etc/nginx/certs/server.key
if [ ! -s "$cert" ] || [ ! -s "$key" ]; then
    server_ip="${SERVER_IP:-127.0.0.1}"
    openssl req -x509 -nodes -newkey rsa:3072 -sha256 -days 365 \
        -keyout "$key" -out "$cert" \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:${server_ip}"
    chmod 600 "$key"
    echo "Generated a self-signed development TLS certificate. Replace it with a trusted certificate for production."
fi

exec nginx -g "daemon off;"
