#!/usr/bin/env bash
set -euo pipefail
umask 077

probe_tmp="$(mktemp -d)"
trap 'rm -rf "$probe_tmp"' EXIT

response_file="$probe_tmp/oidc-response.json"
token_file="$probe_tmp/oidc-token.jwt"
identity_file="$probe_tmp/aws-identity.json"
error_file="$probe_tmp/aws-error.txt"

curl --fail --silent --show-error \
  -H "Authorization: bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" \
  "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=sts.amazonaws.com" \
  > "$response_file"

python3 verify_oidc.py "$response_file"
jq -r .value "$response_file" > "$token_file"

export AWS_ROLE_ARN="arn:aws:iam::118183257054:role/GreyFogSecOidcRefProtected20261217"
export AWS_WEB_IDENTITY_TOKEN_FILE="$token_file"
export AWS_ROLE_SESSION_NAME="gfs-${GITHUB_RUN_ID}"
export AWS_REGION="us-east-1"
export AWS_DEFAULT_REGION="us-east-1"

set +e
aws sts get-caller-identity --output json > "$identity_file" 2> "$error_file"
aws_status=$?
set -e

printf 'PROBE_MODE=%s\n' "$PROBE_MODE"
printf 'EVENT_CONTEXT_REF_PROTECTED=%s\n' "$EVENT_REF_PROTECTED"

if [[ "$aws_status" -ne 0 ]]; then
  printf 'AWS_RELYING_PARTY_DECISION=DENY\n'
  sed -n '1p' "$error_file"
  exit 0
fi

printf 'AWS_RELYING_PARTY_DECISION=ALLOW\n'
jq -c '{Account,Arn}' "$identity_file"

marker="$(aws ssm get-parameter \
  --name /codex/github-oidc/ref-protected/20261217/canary \
  --query Parameter.Value \
  --output text)"
marker_hash="$(printf %s "$marker" | sha256sum | cut -d' ' -f1)"
printf 'AWS_SYNTHETIC_MARKER_SHA256=%s\n' "$marker_hash"
