#!/bin/bash
#
# Build the library for the build machine and run the whole test suite.
#
# Needs: autoconf, automake, libtool, gcc, make, libpcap and cmocka with their
# headers. Run it from a clean checkout: it builds in the source tree.
#
# usage: contrib/check_native.sh [jobs]
#
j=${1:-4}
log=check-native-logs
mkdir -p "$log"
{ autoreconf -fi && ./configure --enable-rohc-tests --enable-rohc-debug \
	--enable-app-stats --enable-examples ; } > "$log/configure.log" 2>&1 \
	|| { echo "configure failed, see $log/configure.log"; tail -20 "$log/configure.log"; exit 3; }
make -j"$j" > "$log/build.log" 2>&1 \
	|| { echo "build failed, see $log/build.log"; grep -n "error" "$log/build.log" | head -20; exit 4; }
echo "build ok, warnings: $(grep -c 'warning:' "$log/build.log")"
make -j"$j" -k check > "$log/check.log" 2>&1
rc=$?
grep -E "^# (TOTAL|PASS|SKIP|XFAIL|FAIL|XPASS|ERROR):" "$log/check.log" | \
	awk '{a[$2]+=$3} END{for(k in a) printf "%s %d  ", k, a[k]; print ""}'
grep -E "^(FAIL|ERROR|XPASS):" "$log/check.log" | head -40
exit $rc
