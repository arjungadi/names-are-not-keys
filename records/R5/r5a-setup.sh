#!/bin/bash
set -uo pipefail
SRC=/home/ubuntu/nak/R5src/opentofu-poc
echo "===== R5 SETUP ====="; date -u +%Y-%m-%dT%H:%M:%SZ; uname -srm
echo "--- install tofu to /usr/local/bin ---"
sudo install -m755 /home/ubuntu/nak/bin/tofu /usr/local/bin/tofu
/usr/local/bin/tofu version
echo "--- create local user nak ---"
id nak >/dev/null 2>&1 || sudo useradd -m -s /bin/bash nak
echo "--- place setup.sh + registry_server.py in /home/nak ---"
sudo cp "$SRC/setup.sh" "$SRC/registry_server.py" /home/nak/
sudo chown nak:nak /home/nak/setup.sh /home/nak/registry_server.py
echo "--- /etc/hosts entry (registry.nak.local -> 127.0.0.1) ---"
grep -q 'registry.nak.local' /etc/hosts || echo '127.0.0.1 registry.nak.local' | sudo tee -a /etc/hosts
grep 'registry.nak.local' /etc/hosts
echo "--- run the PoC setup.sh as nak (generates CA, GPG keys X/Y, provider zips, baseline registry state) ---"
sudo -u nak bash -lc 'cd ~ && bash setup.sh'
echo "--- captured key ids (short, as tofu prints them) ---"
KEYX=$(sudo cat /home/nak/tofu-poc/registry/dist/X.keyid)
KEYY=$(sudo cat /home/nak/tofu-poc/registry/dist/Y.keyid)
echo "X.keyid=$KEYX"
echo "Y.keyid=$KEYY"
echo "--- full fingerprints ---"
sudo cat /home/nak/tofu-poc/registry/dist/X.pub.asc | gpg --show-keys --with-colons 2>/dev/null | awk -F: '/^fpr:/{print "X fpr="$10; exit}'
sudo cat /home/nak/tofu-poc/registry/dist/Y.pub.asc | gpg --show-keys --with-colons 2>/dev/null | awk -F: '/^fpr:/{print "Y fpr="$10; exit}'
echo "--- trust the local CA system-wide ---"
sudo cp /home/nak/tofu-poc/ca/ca.pem /usr/local/share/ca-certificates/nak-poc-ca.crt
sudo update-ca-certificates 2>&1 | tail -2
echo "--- baseline registry state ---"
sudo cat /home/nak/tofu-poc/registry/registry_state.json
echo "===== R5 SETUP DONE ====="; date -u +%Y-%m-%dT%H:%M:%SZ
