#!/bin/bash
set -ev

source ./contrib/dash/actions/osx-env.sh
export HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK=true

PYTHON_VERSION=3.10.11
PYFTP=https://www.python.org/ftp/python/$PYTHON_VERSION
PYPKG_NAME=python-$PYTHON_VERSION-macos11.pkg
PY_SHA256=767ed35ad688d28ea4494081ae96408a0318d0d5bb9ca0139d74d6247b231cfc
echo "$PY_SHA256  $PYPKG_NAME" > $PYPKG_NAME.sha256
curl -fLO $PYFTP/$PYPKG_NAME
shasum -a256 -s -c $PYPKG_NAME.sha256
sudo installer -pkg $PYPKG_NAME -target /
rm $PYPKG_NAME $PYPKG_NAME.sha256

LIBUSB_VER=1.0.24
LIBUSB_URI=https://github.com/libusb/libusb/releases/download
LIBUSB_SHA=7efd2685f7b327326dcfb85cee426d9b871fd70e22caa15bb68d595ce2a2b12a
LIBUSB_FILE=libusb-${LIBUSB_VER}.tar.bz2
echo "${LIBUSB_SHA}  ${LIBUSB_FILE}" > ${LIBUSB_FILE}.sha256
curl -fLO ${LIBUSB_URI}/v${LIBUSB_VER}/${LIBUSB_FILE}
shasum -a256 -s -c ${LIBUSB_FILE}.sha256
tar -xf "$LIBUSB_FILE"
pushd libusb-${LIBUSB_VER}
./configure --disable-dependency-tracking --prefix="$PWD/dist"
make -j4 install
cp dist/lib/libusb-1.0.dylib ..
popd

brew install gettext libtool automake pkg-config gmp
export GCC_STRIP_BINARIES=0

# Avoid an optional runtime dependency on Homebrew GMP.
AUTOCONF_FLAGS="--with-bignum=no" ./contrib/make_libsecp256k1.sh
cp electrum_dash/libsecp256k1.0.dylib .
AUTOCONF_FLAGS="--without-xshm" ./contrib/make_zbar.sh

for lib in libusb-1.0.dylib libsecp256k1.0.dylib libzbar.0.dylib; do
    lipo "$lib" -verify_arch "$ARCH"
done
