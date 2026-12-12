#!/usr/bin/env bash
# Copy the vulnbox-side tools to your vulnbox:   ./deploy.sh user@vulnbox
set -euo pipefail
HOST="${1:?user@vulnbox}"; HERE="$(cd "$(dirname "$0")" && pwd)"
ssh "$HOST" 'mkdir -p ~/tools'
scp "$HERE/vbox/vbox.py" "$HERE/capture/capture.sh" "$HOST:~/tools/"
ssh "$HOST" 'chmod +x ~/tools/vbox.py ~/tools/capture.sh && python3 --version && command -v tcpdump patch docker || true'
cat <<TXT
on the vulnbox:
  python3 ~/tools/vbox.py discover /path/to/services      # register the service dirs
  python3 ~/tools/vbox.py snapshot -m original            # BACKUP EVERYTHING FIRST
  sudo ~/tools/capture.sh -p "<service ports>"            # start rolling capture
TXT
