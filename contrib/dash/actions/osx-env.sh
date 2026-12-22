# Shared by the native dependency and application builds.
ARCH=$(uname -m)
if [ "$ARCH" != "${EXPECTED_ARCH:-$ARCH}" ]; then
    echo "Expected $EXPECTED_ARCH runner, got $ARCH" >&2
    exit 1
fi
case "$ARCH" in
    arm64) export MACOSX_DEPLOYMENT_TARGET=11.0 ;;
    x86_64) export MACOSX_DEPLOYMENT_TARGET=10.13 ;;
    *) echo "Unsupported macOS architecture: $ARCH" >&2; exit 1 ;;
esac
BREW_PREFIX=$(brew --prefix)
export ARCHFLAGS="-arch $ARCH"
export CFLAGS="$ARCHFLAGS -I$BREW_PREFIX/include"
export LDFLAGS="$ARCHFLAGS -L$BREW_PREFIX/lib -liconv"
export PATH="$BREW_PREFIX/opt/gettext/bin:$PATH"
