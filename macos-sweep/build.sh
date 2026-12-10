#!/bin/bash
# Generate the Xcode project and build the macOS completeness sweep app.
# Before running, set DEVELOPMENT_TEAM (and the bundle identifier, if you
# like) in project.yml. Signing uses your Xcode account's automatic signing;
# no App Store Connect API key is needed.
set -euo pipefail
cd "$(dirname "$0")"
xcodegen generate
exec xcodebuild -project SESweep.xcodeproj -scheme SESweep \
  -destination 'platform=macOS' -derivedDataPath build "$@"
