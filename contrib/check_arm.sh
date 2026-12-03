#!/bin/bash
#
# Cross-build the library for 32-bit ARM with an OpenEmbedded/Yocto SDK and run the whole
# test suite under qemu-arm (user mode).
#
# Needs: the SDK (with libpcap in its target sysroot), qemu-arm in the PATH and
# the cmocka sources, which are cross-built here as a static library because
# the SDK sysroot does not ship cmocka. Run it from a clean checkout: it builds
# in the source tree.
#
# usage: contrib/check_arm.sh <SDK environment-setup file> \
#                                  <cmocka-x.y.z.tar.xz> <work dir> [jobs]
#
sdk_env=$1; tarball=$2; work=$3; j=${4:-4}
if [ -z "$sdk_env" ] || [ -z "$tarball" ] || [ -z "$work" ] ; then
	sed -n '2,14p' "$0"
	exit 1
fi
. "$sdk_env"
log=check-arm-logs
mkdir -p "$log" "$work"
work=$(cd "$work" && pwd)
if [ ! -e "$work/prefix/include/cmocka.h" ] ; then
	mkdir -p "$work/cmocka" "$work/cmocka-build" && \
		tar -xJf "$tarball" -C "$work/cmocka" --strip-components=1
	( cd "$work/cmocka-build" && \
	  cmake -DCMAKE_TOOLCHAIN_FILE="$OECORE_NATIVE_SYSROOT/usr/share/cmake/OEToolchainConfig.cmake" \
	        -DCMAKE_INSTALL_PREFIX="$work/prefix" -DBUILD_SHARED_LIBS=OFF \
	        -DCMAKE_BUILD_TYPE=Release -DWITH_EXAMPLES=OFF ../cmocka && \
	  make -j"$j" && make install ) > "$log/cmocka.log" 2>&1 \
		|| { echo "cmocka build failed, see $log/cmocka.log"; tail -20 "$log/cmocka.log"; exit 2; }
fi
# the tests of a cross-build are only run with static libraries; the -L in
# LDFLAGS lets configure find which cmocka entry point exists, without it the
# three cmocka unit tests do not build
{ autoreconf -fi && ./configure $CONFIGURE_FLAGS --disable-shared --enable-static \
	--enable-rohc-tests --enable-rohc-debug \
	CMOCKA_CFLAGS="-I$work/prefix/include" \
	CMOCKA_LIBS="-L$work/prefix/lib -lcmocka" \
	LDFLAGS="$LDFLAGS -L$work/prefix/lib" ; } > "$log/configure.log" 2>&1 \
	|| { echo "configure failed, see $log/configure.log"; tail -25 "$log/configure.log"; exit 3; }
grep -A1 "WARNING: --enable-rohc-tests" "$log/configure.log" | tail -2
make -j"$j" > "$log/build.log" 2>&1 \
	|| { echo "build failed, see $log/build.log"; grep -n "error\|assert" "$log/build.log" | head -30; exit 4; }
echo "build ok, warnings: $(grep -c 'warning:' "$log/build.log")"
make -j"$j" -k check > "$log/check.log" 2>&1
rc=$?
grep -E "^# (TOTAL|PASS|SKIP|XFAIL|FAIL|XPASS|ERROR):" "$log/check.log" | \
	awk '{a[$2]+=$3} END{for(k in a) printf "%s %d  ", k, a[k]; print ""}'
grep -E "^(FAIL|ERROR|XPASS):" "$log/check.log" | head -40
exit $rc
