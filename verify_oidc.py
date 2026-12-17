#!/usr/bin/env python3
import base64
import json
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.request


def decode_segment(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


response = json.loads(pathlib.Path(sys.argv[1]).read_text())
token = response["value"]
encoded_header, encoded_payload, encoded_signature = token.split(".")
header = json.loads(decode_segment(encoded_header))
claims = json.loads(decode_segment(encoded_payload))
assert header["alg"] == "RS256"

request = urllib.request.Request(
    "https://token.actions.githubusercontent.com/.well-known/openid-configuration",
    headers={"User-Agent": "GreyFogSec-owned-oidc-freshness-test"},
)
with urllib.request.urlopen(request) as discovery_response:
    discovery = json.load(discovery_response)
request = urllib.request.Request(
    discovery["jwks_uri"],
    headers={"User-Agent": "GreyFogSec-owned-oidc-freshness-test"},
)
with urllib.request.urlopen(request) as jwks_response:
    jwks = json.load(jwks_response)
key = next(item for item in jwks["keys"] if item["kid"] == header["kid"])

certificate = "-----BEGIN CERTIFICATE-----\n"
certificate += "\n".join(
    key["x5c"][0][offset : offset + 64]
    for offset in range(0, len(key["x5c"][0]), 64)
)
certificate += "\n-----END CERTIFICATE-----\n"

with tempfile.TemporaryDirectory() as temporary_directory:
    temporary = pathlib.Path(temporary_directory)
    certificate_file = temporary / "certificate.pem"
    public_key_file = temporary / "public-key.pem"
    signing_input_file = temporary / "signing-input.bin"
    signature_file = temporary / "signature.bin"
    certificate_file.write_text(certificate)
    signing_input_file.write_bytes(
        f"{encoded_header}.{encoded_payload}".encode()
    )
    signature_file.write_bytes(decode_segment(encoded_signature))
    with public_key_file.open("wb") as output:
        subprocess.run(
            [
                "openssl",
                "x509",
                "-in",
                str(certificate_file),
                "-pubkey",
                "-noout",
            ],
            stdout=output,
            check=True,
        )
    verification = subprocess.run(
        [
            "openssl",
            "dgst",
            "-sha256",
            "-verify",
            str(public_key_file),
            "-signature",
            str(signature_file),
            str(signing_input_file),
        ],
        capture_output=True,
        text=True,
    )
    assert verification.returncode == 0, verification.stderr

now = int(time.time())
assert claims["iss"] == "https://token.actions.githubusercontent.com"
assert claims["aud"] == "sts.amazonaws.com"
assert claims["nbf"] <= now < claims["exp"]
assert claims["repository"] == "GreyFogSec/gh-oidc-ref-protected-revocation-20261217"
assert claims["repository_id"] == "1500478530"
assert claims["repository_owner_id"] == "306543091"
assert claims["ref"] == "refs/heads/deploy"

selected = {
    "actor": claims.get("actor"),
    "actor_id": claims.get("actor_id"),
    "event_name": claims.get("event_name"),
    "ref": claims.get("ref"),
    "ref_protected": claims.get("ref_protected"),
    "repository_id": claims.get("repository_id"),
    "repository_owner_id": claims.get("repository_owner_id"),
    "run_id": claims.get("run_id"),
    "sha": claims.get("sha"),
    "sub": claims.get("sub"),
    "workflow_sha": claims.get("workflow_sha"),
}
print("OIDC_SIGNATURE_VERIFIED=RS256")
print("SIGNED_OIDC_CLAIMS=" + json.dumps(selected, sort_keys=True))
