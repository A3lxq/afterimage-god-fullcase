#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: compiles
# memholder.c, then runs the same generate_artifacts.py this box's
# Docker build uses, serving the resulting fullcase.zip via a plain
# nginx static site. No live target anywhere in this box.
#
# Flags are STATIC (release-secret-derived), same convention as every
# other Afterimage/Fathomline VM.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"

echo "== Compiling the memholder helper =="
gcc -O0 -g -o /tmp/memholder /tmp/memholder.c

echo "== Generating the full capstone case =="
sudo mkdir -p /srv/afterimage
sudo cp /tmp/memholder /srv/afterimage/memholder
cd /srv/afterimage
sudo env CTF_SECRET="$CTF_SECRET" python3 - <<'PYEOF'
import sys, os
sys.path.insert(0, "/tmp")
import generate_artifacts as ga
ga.HELPER_PATH = "/srv/afterimage/memholder"
ga.main("/srv/afterimage")
PYEOF
sudo chmod -R a+rX /srv/afterimage
ls -la /srv/afterimage

echo "== Wiring up the static artifact-download site (nginx) =="
sudo mkdir -p /var/www/html/artifacts
sudo cp /srv/afterimage/fullcase.zip /var/www/html/artifacts/
sudo cp /tmp/index.html /var/www/html/index.html
sudo chmod -R a+rX /var/www/html
sudo systemctl enable nginx >/dev/null 2>&1 || true
sudo systemctl restart nginx

echo "Done."
