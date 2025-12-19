#!/usr/bin/env bash
set -euo pipefail

# TODO(M4/M7/M10): implement hidden holdout eval in sealed enclave.
# Acceptance: eval uses secret-sharing keys and emits only hashed receipts.
echo "Hidden eval not implemented (fail closed)." >&2
exit 1
