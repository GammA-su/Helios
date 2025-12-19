#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$ROOT_DIR/out/proof_bundle"

mkdir -p "$OUT_DIR"

PYTHONPATH="$ROOT_DIR/src" PYTHONHASHSEED=0 \
  python -u "$ROOT_DIR/src/engine.py" \
  --out "$OUT_DIR" \
  --pins "$ROOT_DIR/pins.lock.json"
