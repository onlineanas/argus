#!/usr/bin/env bash
# The same as install.sh, which works on every supported system. Kept because older guides name it.
exec bash "$(dirname "${BASH_SOURCE[0]}")/install.sh" "$@"
