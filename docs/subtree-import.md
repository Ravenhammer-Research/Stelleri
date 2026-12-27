# Subtree imports: hostap, chrony, unbound, gpsd

Status: **blocked, exact blocker: no git transport in the
environment where this work was done.** The working snapshot was
not a git checkout, so `git subtree add` could not be run, and
the only write path available (the GitLab Commits API) produces
a plain commit with no subtree merge metadata, so
`git subtree pull` could not update the result afterwards. Size
is a second, independent problem for three of the four
(measured 2026-12-27 against the pinned releases):

| Daemon | Pinned | Files | Extracted |
| --- | --- | --- | --- |
| chrony | 4.9 | 320 | 2.8 MB (fits API size, still no subtree metadata) |
| hostap | 2.11 (needed parts) | ~1624 | ~33 MB |
| unbound | 1.26.3 | 2085 | 25.8 MB |
| gpsd | 3.28 | 859 | 44.6 MB |

So none of the four is vendored in `3rdparty/` yet. Until the
import lands, `cmake/{WpaSupplicant,Chrony,Unbound,Gpsd}.cmake`
build the pinned, hash-verified release tarballs via
ExternalProject when their `STELLERI_BUILD_*` option is on, and
switch to the subtree automatically when a complete
`3rdparty/<daemon>` exists (an incomplete tree is a configure
error, not a silent tarball fallback). stellerid itself does
not need any of them built to compile: it talks to the running
daemons over their control sockets.

## The import

Run `docs/subtree-import.sh` in a real git checkout of stelleri
(main), clean tree, with network access to the upstreams. It
refuses a dirty tree or an existing `3rdparty/<daemon>`, imports
all four as squashed subtrees at the pinned tags
(gpsd `release-3.28`, chrony `4.9`, unbound `release-1.26.3`,
hostap `hostap_2_11`), and prints the verification configure
line. Then push normally.

lldpd 1.0.23 is already in `3rdparty/lldpd` and is not
re-imported.

Build prerequisites from the subtree (git trees do not ship the
generated parsers the release tarballs do): chrony needs bison,
unbound needs flex+bison, gpsd needs scons+python3.
