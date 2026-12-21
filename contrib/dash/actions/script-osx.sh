#!/bin/bash
set -ev

export "CFLAGS=-I/usr/local/include -L/usr/local/lib"
export ARCHFLAGS="-arch x86_64"
export MACOSX_DEPLOYMENT_TARGET=10.13

echo osx build version is $DASH_ELECTRUM_VERSION

# Use the python.org framework installed by install-osx.sh on the runner.
/Library/Frameworks/Python.framework/Versions/3.10/bin/python3.10 -m venv env
source env/bin/activate
PIP_CMD="pip"

# Force compatibility for relic/bls with newer CMake
export CMAKE_POLICY_VERSION_MINIMUM=3.5
export CMAKE_ARGS="-DCMAKE_POLICY_VERSION_MINIMUM=3.5"

$PIP_CMD install git+https://github.com/pshenmic/bls-signatures.git
$PIP_CMD install --no-warn-script-location \
    -r contrib/deterministic-build/requirements.txt
$PIP_CMD install --no-warn-script-location \
    -r contrib/deterministic-build/requirements-hw.txt
$PIP_CMD install --no-warn-script-location \
    -r contrib/deterministic-build/requirements-binaries-mac.txt
$PIP_CMD install --no-warn-script-location 'x11_hash>=1.4'
$PIP_CMD install --no-warn-script-location \
    -r contrib/deterministic-build/requirements-build-mac.txt

# Fail early with the actual protobuf import error if the runtime is incompatible.
python electrum_dash/paymentrequest_pb2.py

export PATH="/usr/local/opt/gettext/bin:$PATH"
./contrib/make_locale
find . -name '*.po' -delete
find . -name '*.pot' -delete

cp contrib/osx/osx_actions.spec osx.spec
cp contrib/dash/pyi_runtimehook.py .
cp contrib/dash/pyi_tctl_runtimehook.py .

pyinstaller --clean \
    -y \
    --name electrum-dash-$DASH_ELECTRUM_VERSION.bin \
    osx.spec

# Exercise the frozen launcher without opening a wallet or connecting to a server.
app="dist/Dash Electrum.app"
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
"$app/Contents/MacOS/electrum-dash-$DASH_ELECTRUM_VERSION.bin" version -o -D "$test_dir"

sudo hdiutil create -fs HFS+ -volname "Dash Electrum" \
    -srcfolder "$app" \
    dist/Dash-Electrum-$DASH_ELECTRUM_VERSION-macosx.dmg
