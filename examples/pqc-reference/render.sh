#!/bin/sh
# Renders the reference environment for one policy, or for one of the targets
# that use OpenSSL:
#   render.sh <policy> <image-reference-with-digest> <output-directory>
set -eu
[ $# -eq 3 ] || { echo "usage: $0 <classical|compatible|enforced|fallback|openssl-classical|openssl-pq> <image@sha256:digest> <output-directory>" >&2; exit 2; }
policy=$1 image=$2 output=$3 template=environment.yaml
case $policy in
  classical) level=classical-tls13 identity=ecdsa-p256 ;;
  compatible|fallback) level=pq identity=ecdsa-p256 ;;
  enforced) level=pq identity=ml-dsa-65 ;;
  openssl-classical) level=classical-tls13 identity=ecdsa-p256 template=openssl.yaml ;;
  openssl-pq) level=pq identity=ecdsa-p256 template=openssl.yaml ;;
  *) echo "$0: policy \"$policy\" is not classical, compatible, enforced, fallback, openssl-classical or openssl-pq" >&2; exit 2 ;;
esac
source=$(dirname "$0")/environment
mkdir -p "$output"
cp -R "$source/assets" "$output/"
sed -e "s|@POLICY@|$policy|g" -e "s|@DEFAULT_LEVEL@|$level|g" -e "s|@SERVER_IDENTITY_ALGORITHM@|$identity|g" -e "s|@APPLICATION_IMAGE@|$image|g" \
  "$source/$template" > "$output/environment.yaml"
