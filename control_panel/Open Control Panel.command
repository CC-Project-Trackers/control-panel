#!/bin/zsh -l
# Double-click to start the control panel and open it in your browser.
cd "$(dirname "$0")/.." || exit 1
# The downloaded app brings its own Python. Nothing is written into the app, or macOS would call it damaged.
if [[ "$PWD" == *.app/Contents/Resources/panel ]]; then
  exec "${PWD:h}/python-$(/usr/bin/uname -m)/bin/python3" -B -m control_panel "$@"
fi
for python in /opt/homebrew/bin/python3 /usr/local/bin/python3 python3; do
  if command -v "$python" >/dev/null && "$python" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    exec "$python" -m control_panel "$@"
  fi
done
echo "Python 3.11 or newer is needed. Install it with: brew install python"
read -r "?Press Return to close."
