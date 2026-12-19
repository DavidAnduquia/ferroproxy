#!/usr/bin/env sh
# Compila el servidor y la UI, y deja la UI en ui/dist.
set -eu
cd "$(dirname "$0")/.."

cargo build --release -p pm-server

# dx no limpia su directorio de salida: sin esto se acumulan decenas de
# wasm antiguos (con hashes distintos) y el dist pesa decenas de MB de más.
rm -rf target/dx/pm-ui/release/web/public
(
  cd ui
  dx build --web --release
)

rm -rf ui/dist
mkdir -p ui/dist
cp -r target/dx/pm-ui/release/web/public/. ui/dist/

echo "Listo:"
echo "  binario: target/release/ferroproxy"
echo "  UI:      ui/dist"
