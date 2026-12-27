#!/bin/sh
# Run in a REAL git checkout of stelleri (main), clean tree.
# Imports the four not-yet-vendored daemons as squashed subtrees
# at the tags pinned in cmake/*.cmake. lldpd 1.0.23 is already
# in 3rdparty/lldpd on main (292 files; upstream's 293rd entry
# is the libevent gitlink), so it is not re-imported here.
# Then: git push. Build prerequisites from subtree (tarball
# ships generated parsers, git trees do not): chrony needs
# bison, unbound needs flex+bison, gpsd needs scons+python3.
set -eu
cd "$(git rev-parse --show-toplevel)"
test -z "$(git status --porcelain)" || { echo "dirty tree, refusing"; exit 1; }
for d in gpsd chrony unbound hostap; do
    test ! -e "3rdparty/$d" || { echo "3rdparty/$d already exists, refusing"; exit 1; }
done
git subtree add --prefix=3rdparty/gpsd \
    https://gitlab.com/gpsd/gpsd.git release-3.28 --squash \
    -m "3rdparty/gpsd: subtree import release-3.28"
git subtree add --prefix=3rdparty/chrony \
    https://gitlab.com/chrony/chrony.git 4.9 --squash \
    -m "3rdparty/chrony: subtree import 4.9"
git subtree add --prefix=3rdparty/unbound \
    https://github.com/NLnetLabs/unbound.git release-1.26.3 --squash \
    -m "3rdparty/unbound: subtree import release-1.26.3"
git subtree add --prefix=3rdparty/hostap \
    https://git.w1.fi/hostap.git hostap_2_11 --squash \
    -m "3rdparty/hostap: subtree import hostap_2_11"
git log --oneline -8
echo "Now verify -DSTELLERI_BUILD_GPSD=ON -DSTELLERI_BUILD_CHRONY=ON"
echo "-DSTELLERI_BUILD_UNBOUND=ON -DSTELLERI_BUILD_WPA_SUPPLICANT=ON"
echo "-DSTELLERI_BUILD_HOSTAPD=ON configure says 'building from"
echo "3rdparty/<daemon> subtree' for each, then git push."
