#!/bin/sh
# Build/cache the two real third-party WAF libraries used by the example:
#   - ModSecurity v3 (libmodsecurity 3.0.19) + yajl 2.1.0
#   - OWASP Coraza C library (libcoraza 1.9.0, Go c-shared engine)
# Defaults to the repo git-ignored cache local/third-party-waf; idempotent.
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
. "$HERE/env.sh"

if [ "$BUILD_WAF_LIBS" = "never" ]; then
    [ -f "$WAF_MODSECURITY_LIB" ] && [ -f "$WAF_CORAZA_LIB" ] || {
        echo "build-third-party-waf: BUILD_WAF_LIBS=never but libraries missing:" >&2
        echo "  $WAF_MODSECURITY_LIB" >&2; echo "  $WAF_CORAZA_LIB" >&2; exit 1;
    }
    echo "third-party WAF libraries present (build disabled)"
    exit 0
fi
if [ "$REBUILD_WAF_LIBS" != "1" ] && [ -f "$WAF_MODSECURITY_LIB" ] && [ -f "$WAF_CORAZA_LIB" ]; then
    echo "third-party WAF libraries already built: $WAF_PREFIX/lib"
    echo "  ModSecurity: $WAF_MODSECURITY_LIB"
    echo "  Coraza:      $WAF_CORAZA_LIB"
    exit 0
fi

PREFIX="$WAF_PREFIX"
CACHE="$WAF_BUILD_CACHE"
SRC="$CACHE/src"
BUILD="$CACHE/build"
mkdir -p "$SRC" "$BUILD" "$PREFIX"

for tool in gcc g++ cmake make pkg-config curl tar go; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "build-third-party-waf: missing required tool '$tool'" >&2; exit 1;
    }
done

fetch_verify() { # url dest sha256
    url=$1; dest=$2; sha=$3
    if [ ! -f "$dest" ]; then
        echo "downloading $url"
        curl -fsSL --retry 2 --max-time 180 -o "$dest.tmp" "$url"
        mv "$dest.tmp" "$dest"
    fi
    echo "$sha  $dest" | sha256sum -c - >/dev/null || {
        echo "build-third-party-waf: checksum mismatch for $dest" >&2; exit 1;
    }
}

echo "== yajl $WAF_YAJL_VERSION =="
if [ ! -f "$SRC/yajl/CMakeLists.txt" ]; then
    fetch_verify "https://github.com/lloyd/yajl/archive/refs/tags/$WAF_YAJL_VERSION.tar.gz" \
        "$SRC/yajl-$WAF_YAJL_VERSION.tar.gz" \
        "3fb73364a5a30efe615046d07e6db9d09fd2b41c763c5f7d3bfb121cd5c5ac5a"
    rm -rf "$SRC/yajl" && mkdir -p "$SRC/yajl"
    tar xzf "$SRC/yajl-$WAF_YAJL_VERSION.tar.gz" -C "$SRC/yajl" --strip-components=1
fi
rm -rf "$BUILD/yajl" && mkdir -p "$BUILD/yajl"
(cd "$BUILD/yajl" && cmake -DCMAKE_INSTALL_PREFIX="$PREFIX" \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON "$SRC/yajl" >/dev/null && \
    make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)" >/dev/null && \
    make install >/dev/null)

echo "== ModSecurity $WAF_MODSECURITY_VERSION =="
if [ ! -f "$SRC/modsec-extract/configure" ]; then
    fetch_verify "https://github.com/owasp-modsecurity/ModSecurity/releases/download/$WAF_MODSECURITY_VERSION/modsecurity-$WAF_MODSECURITY_VERSION.tar.gz" \
        "$SRC/modsecurity-$WAF_MODSECURITY_VERSION.tar.gz" \
        "4e8f62b55980e8fc922750878105be7720a8f3286faafa57a2bf8c3f5a68dc81"
    rm -rf "$SRC/modsec-extract" && mkdir -p "$SRC/modsec-extract"
    tar xzf "$SRC/modsecurity-$WAF_MODSECURITY_VERSION.tar.gz" -C "$SRC/modsec-extract" --strip-components=1
fi
( cd "$SRC/modsec-extract" && \
  PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}" \
  ./configure --prefix="$PREFIX" --with-yajl="$PREFIX" --disable-examples >/dev/null && \
  make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)" >/dev/null && \
  make install >/dev/null )

echo "== libcoraza $WAF_CORAZA_VERSION =="
if [ ! -f "$SRC/libcoraza/configure.ac" ]; then
    fetch_verify "https://github.com/corazawaf/libcoraza/archive/refs/tags/$WAF_CORAZA_VERSION.tar.gz" \
        "$SRC/libcoraza-$WAF_CORAZA_VERSION.tar.gz" \
        "dab7a3e46349ce82f688b3cea032d7c2a1efdbf7681edfa4f01988600af567b3"
    rm -rf "$SRC/libcoraza" && mkdir -p "$SRC/libcoraza"
    tar xzf "$SRC/libcoraza-$WAF_CORAZA_VERSION.tar.gz" -C "$SRC/libcoraza" --strip-components=1
fi
( cd "$SRC/libcoraza" && ./build.sh >/dev/null 2>&1 && \
  ./configure --prefix="$PREFIX" >/dev/null && \
  make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)" >/dev/null && \
  make install >/dev/null )

[ -f "$WAF_MODSECURITY_LIB" ] || { echo "build-third-party-waf: missing $WAF_MODSECURITY_LIB" >&2; exit 1; }
[ -f "$WAF_CORAZA_LIB" ] || { echo "build-third-party-waf: missing $WAF_CORAZA_LIB" >&2; exit 1; }
echo "third-party WAF libraries ready under $PREFIX/lib"
ls -l "$WAF_MODSECURITY_LIB" "$WAF_CORAZA_LIB"
