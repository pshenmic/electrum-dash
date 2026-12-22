#!/bin/bash
set -ev

source ./contrib/dash/actions/osx-env.sh

echo osx build version is $DASH_ELECTRUM_VERSION

# Use the python.org framework installed by install-osx.sh on the runner.
/Library/Frameworks/Python.framework/Versions/3.10/bin/python3.10 -m venv env
source env/bin/activate
PIP_CMD="pip"

# python-bls 0.1.10 labels its macOS wheel universal2 but ships an Intel-only
# extension. Its macOS source build expects a static GMP archive in gmp/.
if [ "$ARCH" = arm64 ]; then
    bls_dir=$(mktemp -d)
    (
        cd "$bls_dir"
        curl -fsSLO https://files.pythonhosted.org/packages/source/p/python-bls/python-bls-0.1.10.tar.gz
        echo "e43854a151606891794631e8c805a8b23b087666754c8bdaeeb687ed97961754  python-bls-0.1.10.tar.gz" | shasum -a 256 -c -
        tar -xzf python-bls-0.1.10.tar.gz
        cd python-bls-0.1.10
        mkdir -p gmp
        cp "$(brew --prefix gmp)/lib/libgmp.a" gmp/
        $PIP_CMD install --no-deps --force-reinstall .
    )
    rm -rf "$bls_dir"
fi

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
python -c "import bls_py.fields_t_c, blspy, dash_hash, hid"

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
launcher="$PWD/$app/Contents/MacOS/electrum-dash-$DASH_ELECTRUM_VERSION.bin"
lipo "$launcher" -verify_arch "$ARCH"
codesign --verify --deep "$app"
test_dir=$(mktemp -d)
trap 'rm -rf "$test_dir"' EXIT
# Run outside the checkout so local dylibs cannot mask missing bundled ones.
(cd "$test_dir" && "$launcher" version -o -D "$test_dir")

hdiutil create -fs HFS+ -volname "Dash Electrum" \
    -srcfolder "$app" \
    dist/Dash-Electrum-$DASH_ELECTRUM_VERSION-macosx-$ARCH.dmg
