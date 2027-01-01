"""Configuration recording: candidate operations and the forms
that record them.

One unified grammar: shrike borrows the best spellings from Cisco
IOS, Junos, VyOS and vtysh and invents its own where none of them fit.
There are no per-vendor dialects to select and no command is hidden
behind one: the `set`/`delete` path forms, the hierarchical mode
forms and the `show ...` aliases all parse in the same session and
record the same candidate operations.

Candidate operation paths (value None deletes):
  interfaces interface <name> description|enabled|mtu|media|managed|
      network-instance|clone-type|parent-interface|vlan-id|
      tunnel-network-instance (tunnel outer FIB by instance name)
  interfaces interface <name> capabilities|media-options|groups <entry>
  interfaces interface <name> <flag|metric|ether-address|pcp|...>
      (every stelleri-interfaces leaf: arp/staticarp/promisc/monitor/
       link0-2/pointopoint/broadcast/multicast/simplex/allmulti/
       debug/stickyarp, metric, ether-address[-random], pcp,
       vlan-protocol, vlan-pcp, media-instance, ipv6-* ND6 flags)
  interfaces interface <name> bridge|lagg|gif|gre|vxlan|geneve|pfsync
      <leaf> <value>   (per-type container leaves, e.g. geneve vni)
  interfaces interface <name> bridge member <member> <leaf> <value>
  interfaces interface <name> bridge static-address <mac> <member> <vlan>
  interfaces interface <name> vxlan ftable-entry <mac> <remote>
  interfaces interface <name> carp <vhid> <leaf> <value>
  interfaces interface <name> address <family> <ip>   (value: prefix-length)
  interfaces interface <name> neighbor <family> <ip>  (value: MAC)
  interfaces interface <name>                         (delete the entry)
  protocols lldp enabled|system-name|system-description|hello-timer|ttl
  protocols lldp interface <name> enabled
  interfaces interface <name> wireless country|roaming|power-save|
      background-scan
  interfaces interface <name> wireless long-tail <leaf> <value>
      (net80211 long tail: ampdu-*/ht-*/wme/mesh-*/tdma-*/...;
      nested: desired-channel <leaf>, tx-params|roam-params
      <mode> <leaf>, wme-ac <ac> <leaf>, wep-key <index> key
      <base64>, app-ie <frame-type> data <base64>, leaf-lists
      chan-list|mac-acl-entry <entry>; deleting a leaf stops
      managing it, the kernel value stays -- no unset ioctl)
  interfaces interface <name> wireless network <ssid> security|
      passphrase|enabled|priority|hidden|bssid|eap-method|identity|
      anonymous-identity|password|phase2|ca-certificate|
      client-certificate|private-key|private-key-passphrase|
      domain-suffix-match|management-frame-protection
  interfaces interface <name> wireless network <ssid>  (delete network)
  interfaces interface <name> wireless                 (delete wireless)
  wireless radio <name> country|regdomain|tx-power-max
  wireless radio <name>                                (ensure/delete entry)
  routing static <protocol> <family> <prefix>
      (value: "gateway <ip>" | "interface <name>" | "special <kind>",
       optionally followed by "network-instance <name>")
  routing multipath true|false   (net.route.multipath, per-VNET)
  routing rib <fibN-ipv4|fibN-ipv6> lookup-algorithm <name>
      (fixed FIB lookup algorithm for that FIB and family; both are
       recorded as generic yang edits of stelleri-routing leaves)
  network-instance <name> fib|firewall-set|enabled|root-type
  network-instance <name>                             (delete the entry)
  acl <name> type|ipfw-set   (type: ipv4/ipv6/eth/mixed-eth-*-acl-type)
  acl <name> ace <ace> family|protocol|source|destination|forwarding|
      nat-instance|pipe|queue|eth-source-mac[-mask]|
      eth-destination-mac[-mask]|ethertype
      (family eth = eth-only ACE; family ipv4/ipv6 + eth-* = mixed)
  acl <name> ace <ace>                                (delete the ACE)
  acl <name>                                          (delete the ACL)
  keystore symmetric-key <name> key-format|cleartext-key|hidden|
      encrypted-value|encrypted-value-format|
      encrypted-by-symmetric-key-ref|encrypted-by-asymmetric-key-ref
  keystore symmetric-key <name>                       (delete the key)
  keystore asymmetric-key <name> public-key-format|public-key|
      private-key-format|cleartext-private-key|hidden-private-key|
      encrypted-private-key|encrypted-value-format|
      encrypted-by-symmetric-key-ref|encrypted-by-asymmetric-key-ref
  keystore asymmetric-key <name> certificate <cert> cert-data
  keystore asymmetric-key <name> certificate <cert>   (delete the cert)
  keystore asymmetric-key <name>                      (delete the key)
  truststore certificate-bag <bag> description
  truststore certificate-bag <bag> certificate <cert> cert-data
  truststore certificate-bag <bag> certificate <cert> (delete the cert)
  truststore certificate-bag <bag>                    (delete the bag)
  truststore public-key-bag <bag> description
  truststore public-key-bag <bag> public-key <key>
      public-key-format|public-key
  truststore public-key-bag <bag> public-key <key>    (delete the key)
  truststore public-key-bag <bag>                     (delete the bag)
      (key/cert values are base64 binary; secret values are masked
      in candidate/show output, never echoed)
  system <leaf> / system ntp-server|dns-server <name> <leaf> /
      system gps-device <name> path <device-or-gpsd-url>
      (dns servers are unbound root forwarders; dns search/
      timeout/attempts are stub-resolver settings, refused)
  nacm <leaf> / nacm group <name> user <user> /
      nacm rule-list <name> [group <group>] /
      nacm rule-list <name> rule <rule> <leaf>
  ipfw nat44|pipe|queue <number> <leaf>
  acl-attachment <interface> ingress|egress <acl>
  netgraph node <name> type|managed|manage-hooks|description|interface
  netgraph node <name> <container> <leaf>   (typed parameters:
      ether promiscuous|auto-source|ethernet-address, iface
      point-to-point, bridge debug-level|loop-timeout|max-staleness|
      min-stable-age|persistent, vlan encap-from-filter|
      encap-from-nomatch, pppoe mode|ethernet-address, socket
      linger, ksocket family|socket-type|protocol|bind-address|
      bind-port|connect-address|connect-port|listen-backlog,
      one2many transmit-algorithm|failure-algorithm)
  netgraph node <name> ether multicast-address <mac>
  netgraph node <name> one2many enabled-link <link>
  netgraph node <name> vlan filter <vid> <hook>
      (value: "<pcp> <cfi>", either may be "-")
  netgraph node <name> pppoe session <hook>
      (value: "client|listen|offer [service-name...]")
  netgraph node <name> bpf program <hook>
      (value: "<match-hook|-> <not-match-hook|-> <code,jt,jf,k;...>")
  netgraph node <name> ppp session <leaf...> <value>
      (bypass-daemon session bounds: enabled|daemon-socket|
      bypass-node|role|passive|restart-timer|max-* and
      lcp|auth|ipcp|ipv6cp|ccp|multilink leaves; auth password
      is never echoed; delete ppp session removes the session)
  netgraph node <name> ppp|pipe|l2tp|cisco|hub|eiface <leaf> <value>
      (pipe also downstream|upstream <leaf>; l2tp also
      initial-sequence <leaf>)
  netgraph node <name> atm cpcs <hook> <leaf> <value>
  netgraph node <name> tcpmss hook <in-hook> <leaf> <value>
  netgraph node <name> ppp link|pptpgre session|l2tp session|
      etf filter <key> <leaf> <value>
  netgraph node <name>                      (delete; shutdown if managed)
  netgraph connection <node> <hook> <peer-node> <peer-hook>
      (value "connect"; delete disconnects)
  vnet jail <name> enabled
  vnet jail <name> interface <interface>   (loan into the jail's vnet)
  vnet jail <name>                         (delete the binding;
      interfaces are reclaimed, the jail itself is not touched)
  vnet epair <epairN>                      (ensure/delete the pair)
  vnet epair <epairN> a-jail|b-jail <name> (loan that end; delete
      reclaims it to the host)
  jail <name> [leaf value ...]             (define a jail; sparverius
      supervises it, commit reconciles through it)
  jail <name> mount <dest> source <src> [fstype <type>]
  jail <name> rctl <resource> <limit>
  jail <name> exec-start|exec-stop <argv...> (argv, never a shell)
  vm <name> [leaf value ...]               (bhyve guest definition)
  vm <name> disk <disk> leaf value [...]   (source file|zvol|device)
  vm <name> network <net> leaf value [...] (host-interface, mac)
  zfs pool <name> [leaf value ...]
  zfs pool <name> vdev <vdev> type <type> device <dev> [...]
  zfs dataset <pool> <dataset> [leaf value ...]
  zfs snapshot <pool> <snapshot> [leaf value ...]
      (pool/dataset/snapshot removal only forgets unless
      destroy-on-remove was already committed true)
  yang <absolute-yang-path>   (any configurable leaf of any module,
      e.g. ietf-netconf-server/SCTP endpoints, keystore/truststore;
      value None deletes)

Every operation is validated when recorded (booleans, numerics,
addresses, prefixes); unknown hierarchical lines are errors, never
silently recorded. Commit pre-validates all operations and plans
them into one multi-domain edit batch before applying anything; the
batch is sent as a single edit-config plus a single commit, so a
failed commit applies nothing (the candidate is discarded) and the
recorded operations are kept for fixing and retrying.
"""

from __future__ import annotations

from . import output
from .session import ConfigOperation, display_value
from .tables import (
    BRIDGE_MEMBER_LEAVES, CARP_LEAVES, INTERFACE_CONTAINER_LEAVES, INTERFACE_LEAVES,
    WIRELESS_INTERFACE_LEAVES, WIRELESS_NETWORK_LEAVES, WIRELESS_RADIO_LEAVES,
    wireless_long_tail_kind,
)
from .validate import validate_operation


class ConfigMixin:
    # -- recording -------------------------------------------------------
    def record(self, operation: ConfigOperation) -> bool:
        """Validate and record one candidate operation."""
        error = validate_operation(operation)
        if error:
            output.print_error(error)
            return False
        self.session.add(operation)
        if operation.value is None:
            output.print_line(f"candidate- {' '.join(operation.path)}")
        else:
            output.print_line(
                f"candidate+ {' '.join(operation.path)} = "
                f"{display_value(operation)}")
        return True

    def record_interface(self, setting: str, value: str | None) -> None:
        name = self.context.get("interface", "")
        self.record(ConfigOperation(("interfaces", "interface", name, setting), value))

    def record_lldp(self, tail: tuple[str, ...], value: str | None) -> None:
        self.record(ConfigOperation(("protocols", "lldp", *tail), value))

    def record_wireless(self, interface: str, tail: tuple[str, ...],
                        value: str | None) -> None:
        self.record(ConfigOperation(
            ("interfaces", "interface", interface, "wireless", *tail), value))

    def record_wireless_radio(self, name: str, leaf: str | None,
                              value: str | None) -> None:
        path = ("wireless", "radio", name) + ((leaf,) if leaf else ())
        self.record(ConfigOperation(path, value))

    def record_netgraph(self, tail: tuple[str, ...],
                        value: str | None) -> None:
        self.record(ConfigOperation(("netgraph", *tail), value))

    def record_vnet(self, tail: tuple[str, ...],
                    value: str | None) -> None:
        self.record(ConfigOperation(("vnet", *tail), value))

    def _record_routing_tokens(self, tokens: list[str],
                               delete: bool) -> bool:
        """`routing multipath true|false` and
        `routing rib <fibN-ipv4|fibN-ipv6> lookup-algorithm <name>`
        (tokens after the leading `routing`), recorded as generic
        yang edits of the stelleri-routing leaves. Deleting either
        stops managing it; the kernel cannot return a fixed lookup
        algorithm to automatic selection."""
        base = "/ietf-routing:routing"
        if tokens[:1] == ["multipath"]:
            if delete and len(tokens) == 1:
                self.record(ConfigOperation(
                    ("yang", f"{base}/stelleri-routing:multipath"), None))
                return True
            if not delete and len(tokens) == 2 \
                    and tokens[1] in ("true", "false"):
                self.record(ConfigOperation(
                    ("yang", f"{base}/stelleri-routing:multipath"),
                    tokens[1]))
                return True
            output.print_error(
                "usage: routing multipath true|false "
                "(delete routing multipath stops managing it)")
            return True
        if tokens[:1] == ["rib"] and len(tokens) >= 3 \
                and tokens[2] == "lookup-algorithm":
            rib = tokens[1]
            if "'" in rib:
                output.print_error(f"invalid RIB name '{rib}'")
                return True
            path = (f"{base}/ribs/rib[name='{rib}']"
                    "/stelleri-routing:lookup-algorithm")
            if delete and len(tokens) == 3:
                self.record(ConfigOperation(("yang", path), None))
                return True
            if not delete and len(tokens) == 4:
                self.record(ConfigOperation(("yang", path), tokens[3]))
                return True
            output.print_error(
                "usage: routing rib fib<N>-ipv4|fib<N>-ipv6 "
                "lookup-algorithm <name> (radix, bsearch, "
                "radix_lockless, dpdk_lpm, dxr, ...; see "
                "'show routing')")
            return True
        return False

    def configure_line(self, tokens: list[str]) -> None:
        """Configuration lines: `set ...`/`delete ...` path forms or
        hierarchical lines for the current mode. Both record the same
        candidate operations. Unknown lines are errors."""
        if tokens[0] in ("set", "delete"):
            rest = tokens[1:]
            if not rest:
                output.print_error(f"usage: {tokens[0]} <path> [value]")
                return
            delete = tokens[0] == "delete"
            if not self.translate_set(rest, delete):
                output.print_error(f"unknown command: {' '.join(tokens)}")
            return
        if tokens[0] == "no":
            if self._configure_no(tokens[1:]):
                return
            output.print_error(f"unknown command: {' '.join(tokens)}")
            return
        if self._configure_hierarchical(tokens):
            return
        output.print_error(f"unknown command: {' '.join(tokens)}")

    def _configure_no(self, rest: list[str]) -> bool:
        """`no ...` delete forms."""
        if not rest:
            return False
        if rest == ["shutdown"] and "interface" in self.context:
            self.record_interface("enabled", "true")
            return True
        if rest and rest[0] in ("hostname", "contact", "location"):
            self.record(ConfigOperation(("system", rest[0]), None))
            return True
        if len(rest) == 3 and rest[:2] == ["ntp", "server"]:
            self.record(ConfigOperation(("system", "ntp-server", rest[2]), None))
            return True
        if len(rest) == 3 and rest[:2] in (["ip", "name-server"],
                                           ["ipv6", "name-server"]):
            self.record(ConfigOperation(("system", "dns-server", rest[2]), None))
            return True
        if "interface" in self.context and len(rest) == 3 and rest[0] in (
                "ip", "ipv6") and rest[1] in ("access-group", "traffic-filter"):
            direction = "ingress" if rest[2] == "in" else "egress"
            # ACL name is not in the no-form; delete via set/delete form.
            output.print_error(
                "use 'delete firewall acl <name> attachment ingress|egress "
                "<interface>' to detach an ACL")
            return True
        if "interface" in self.context and len(rest) == 1 and (
                rest[0] == "description" or rest[0] in INTERFACE_LEAVES):
            self.record_interface(rest[0], None)
            return True
        if "interface" in self.context and len(rest) == 2 and rest[0] in (
                "group", "groups", "media-option", "media-options",
                "member", "member-interface", "member-interfaces"):
            leaf = {"group": "groups", "media-option": "media-options",
                    "member": "member-interfaces",
                    "member-interface": "member-interfaces"}.get(
                        rest[0], rest[0])
            self.record(ConfigOperation(
                ("interfaces", "interface", self.context["interface"],
                 leaf, rest[1]), None))
            return True
        if "interface" in self.context and len(rest) == 2 and rest[0] in (
                "capability", "capabilities"):
            name = self.context["interface"]
            self.record(ConfigOperation(
                ("interfaces", "interface", name, "capabilities", rest[1]), None))
            return True
        if "interface" in self.context and len(rest) == 2 \
                and rest[0] in INTERFACE_CONTAINER_LEAVES \
                and rest[1] in INTERFACE_CONTAINER_LEAVES[rest[0]]:
            self.record(ConfigOperation(
                ("interfaces", "interface", self.context["interface"],
                 rest[0], rest[1]), None))
            return True
        if "interface" in self.context and len(rest) in (4, 5) \
                and rest[:2] == ["bridge", "member"]:
            self.record(ConfigOperation(
                ("interfaces", "interface", self.context["interface"],
                 "bridge", "member", rest[2], rest[3])
                + ((rest[4],) if len(rest) == 5 else ()), None))
            return True
        if "interface" in self.context and len(rest) in (2, 3) \
                and rest[0] == "carp":
            path = ("interfaces", "interface", self.context["interface"],
                    "carp", rest[1]) + ((rest[2],) if len(rest) == 3 else ())
            self.record(ConfigOperation(path, None))
            return True
        if "interface" in self.context and len(rest) == 3 and rest[1] == "address" \
                and rest[0] in ("ip", "ipv6"):
            return self._record_address(self.context["interface"], rest[2], None)
        if len(rest) == 3 and rest[1] == "route" and rest[0] in ("ip", "ipv6"):
            family = "ipv4" if rest[0] == "ip" else "ipv6"
            self.record(ConfigOperation(
                ("routing", "static", self.context.get("protocol", "static1"),
                 family, rest[2]), None))
            return True
        if self.mode == "config-router" and len(rest) == 2 and rest[0] == "route":
            family = "ipv6" if ":" in rest[1] else "ipv4"
            self.record(ConfigOperation(
                ("routing", "static", self.context.get("protocol", "static1"),
                 family, rest[1]), None))
            return True
        if len(rest) == 2 and rest[0] == "access-list":
            self.record(ConfigOperation(("acl", rest[1]), None))
            return True
        if len(rest) == 2 and rest[0] == "network-instance":
            self.record(ConfigOperation(("network-instance", rest[1]), None))
            return True
        if len(rest) == 2 and rest[0] == "interface":
            self.record(ConfigOperation(("interfaces", "interface", rest[1]), None))
            return True
        if rest and rest[0] == "netgraph":
            return self._record_netgraph_tokens(rest, True)
        if rest and (rest[0] == "vnet" or rest[:2] == ["create", "epair"]):
            return self._record_vnet_tokens(rest, True)
        if rest and rest[0] in ("jail", "vm", "zfs"):
            return self._record_lifecycle_tokens(rest, True)
        # `no <set-path>` as a delete, for compatibility.
        return self.translate_set(rest, True)

    def _configure_hierarchical(self, tokens: list[str]) -> bool:
        if "interface" in self.context and self.mode == "config-if":
            name = self.context["interface"]
            if tokens == ["shutdown"]:
                self.record_interface("enabled", "false")
                return True
            if tokens[0] == "description":
                if len(tokens) < 2:
                    output.print_error(
                        "description requires text (use 'no description' to remove it)")
                    return True
                self.record_interface("description", " ".join(tokens[1:]))
                return True
            if len(tokens) == 2 and tokens[0] in INTERFACE_LEAVES:
                self.record_interface(tokens[0], tokens[1])
                return True
            if len(tokens) == 2 and tokens[0] in ("member", "member-interface",
                                                  "member-interfaces"):
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "member-interfaces", tokens[1]),
                    tokens[1]))
                return True
            if len(tokens) == 4 and tokens[0] in ("ip", "ipv6") and tokens[1] in (
                    "access-group", "traffic-filter") and tokens[3] in ("in", "out"):
                direction = "ingress" if tokens[3] == "in" else "egress"
                self.record(ConfigOperation(
                    ("acl-attachment", name, direction, tokens[2]), tokens[2]))
                return True
            if len(tokens) == 2 and tokens[0] in ("capability", "capabilities"):
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "capabilities", tokens[1]),
                    tokens[1]))
                return True
            if len(tokens) == 2 and tokens[0] in ("media-option", "media-options"):
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "media-options", tokens[1]),
                    tokens[1]))
                return True
            if len(tokens) == 2 and tokens[0] in ("group", "groups"):
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "groups", tokens[1]),
                    tokens[1]))
                return True
            if len(tokens) == 3 and tokens[0] in INTERFACE_CONTAINER_LEAVES \
                    and tokens[1] in INTERFACE_CONTAINER_LEAVES[tokens[0]]:
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, tokens[0], tokens[1]),
                    tokens[2]))
                return True
            if tokens[0] == "lagg" and len(tokens) == 3 \
                    and tokens[1] == "hash":
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "lagg", "hash",
                     tokens[2]), tokens[2]))
                return True
            if len(tokens) == 5 and tokens[:2] == ["bridge", "member"] and (
                    tokens[3] in BRIDGE_MEMBER_LEAVES
                    or tokens[3] == "tagged"):
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "bridge", "member",
                     tokens[2], tokens[3]), tokens[4]))
                return True
            if len(tokens) == 5 and tokens[:2] == ["bridge", "static-address"]:
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "bridge",
                     "static-address", tokens[2], tokens[3], tokens[4]),
                    "1"))
                return True
            if len(tokens) == 4 and tokens[:2] == ["vxlan", "ftable-entry"]:
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "vxlan",
                     "ftable-entry", tokens[2], tokens[3]), "1"))
                return True
            if len(tokens) == 4 and tokens[0] == "carp" \
                    and tokens[2] in CARP_LEAVES:
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "carp", tokens[1],
                     tokens[2]), tokens[3]))
                return True
            if len(tokens) >= 3 and tokens[1] == "address" and tokens[0] in ("ip", "ipv6"):
                return self._record_address(name, tokens[2], tokens[2],
                                            tokens[3:])
            if tokens[0] == "wireless":
                # wireless network <ssid> <leaf> <value...>
                # wireless long-tail <tail...> <value>
                # wireless <interface-leaf> <value>
                if len(tokens) >= 4 and tokens[1] == "long-tail" \
                        and wireless_long_tail_kind(
                            tuple(tokens[2:-1])) is not None:
                    self.record_wireless(
                        name, ("long-tail", *tokens[2:-1]),
                        tokens[-1])
                    return True
                if len(tokens) >= 5 and tokens[1] == "network" \
                        and tokens[3] in WIRELESS_NETWORK_LEAVES:
                    self.record_wireless(name, ("network", tokens[2], tokens[3]),
                                         " ".join(tokens[4:]))
                    return True
                if len(tokens) == 3 and tokens[1] in WIRELESS_INTERFACE_LEAVES:
                    self.record_wireless(name, (tokens[1],), tokens[2])
                    return True
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            if len(tokens) == 3 and tokens[0] in ("neighbor", "arp"):
                family = "ipv6" if ":" in tokens[1] else "ipv4"
                self.record(ConfigOperation(
                    ("interfaces", "interface", name, "neighbor", family, tokens[1]),
                    tokens[2]))
                return True
            return False
        if self.mode == "config-router":
            if tokens[:1] in (["multipath"], ["rib"]):
                return self._record_routing_tokens(tokens, False)
            if len(tokens) == 3 and tokens[0] == "route":
                family = "ipv6" if ":" in tokens[1] else "ipv4"
                self._record_static_route(family, tokens[1], tokens[2])
                return True
            if len(tokens) == 2 and tokens[0] == "network-instance":
                self.context["network-instance"] = tokens[1]
                output.print_line(f"routing instance {tokens[1]}")
                return True
            return False
        if self.mode == "config":
            if tokens[:1] == ["routing"]:
                return self._record_routing_tokens(tokens[1:], False)
            if len(tokens) == 4 and tokens[1] == "route" and tokens[0] in ("ip", "ipv6"):
                family = "ipv4" if tokens[0] == "ip" else "ipv6"
                self._record_static_route(family, tokens[2], tokens[3])
                return True
            if len(tokens) >= 4 and tokens[0] == "interface" and tokens[2] == "clone-type":
                return self._record_interface_create(
                    tokens[1], tokens[3], tokens[4:], tokens)
            if tokens[:3] == ["create", "wireless", "vap"]:
                return self._record_wireless_vap_create(tokens)
            if len(tokens) == 5 and tokens[:2] == ["wireless", "radio"] \
                    and tokens[3] in WIRELESS_RADIO_LEAVES:
                self.record_wireless_radio(tokens[2], tokens[3],
                                           tokens[4])
                return True
            if len(tokens) >= 4 and tokens[:2] == ["create", "interface"]:
                return self._record_interface_create(
                    tokens[2], tokens[3], tokens[4:], tokens)
            if len(tokens) == 3 and tokens[:2] == ["delete", "interface"]:
                self.record(ConfigOperation(
                    ("interfaces", "interface", tokens[2]), None))
                return True
            if tokens[0] in ("hostname", "contact", "location") and len(tokens) >= 2:
                self.record(ConfigOperation(
                    ("system", tokens[0]), " ".join(tokens[1:])))
                return True
            if len(tokens) >= 3 and tokens[:2] == ["clock", "timezone-name"]:
                self.record(ConfigOperation(
                    ("system", "timezone-name"), " ".join(tokens[2:])))
                return True
            if len(tokens) >= 3 and tokens[:2] == ["ntp", "server"]:
                name = tokens[2]
                if any(flag not in ("prefer", "iburst")
                       for flag in tokens[3:]):
                    output.print_error(f"unknown command: {' '.join(tokens)}")
                    return True
                self.record(ConfigOperation(
                    ("system", "ntp-server", name, "address"), name))
                for flag in tokens[3:]:
                    self.record(ConfigOperation(
                        ("system", "ntp-server", name, flag), "true"))
                return True
            if len(tokens) == 3 and tokens[:2] in (["ip", "name-server"],
                                                   ["ipv6", "name-server"]):
                self.record(ConfigOperation(
                    ("system", "dns-server", tokens[2], "address"), tokens[2]))
                return True
            if len(tokens) == 3 and tokens[:2] in (["ip", "domain-list"],
                                                   ["ip", "domain-search"]):
                output.print_error(
                    "dns search domains are stub-resolver (resolv.conf) "
                    "settings and are not supported: stelleri DNS servers "
                    "are unbound root forwarders, which have no search "
                    "list; configure name-servers only")
                return True
            if tokens[0] == "netgraph":
                if self._record_netgraph_tokens(tokens, False):
                    return True
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            if tokens[0] == "vnet" or tokens[:2] == ["create", "epair"]:
                if self._record_vnet_tokens(tokens, False):
                    return True
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            if tokens[0] in ("jail", "vm", "zfs"):
                if self._record_lifecycle_tokens(tokens, False):
                    return True
                output.print_error(f"unknown command: {' '.join(tokens)}")
                return True
            if tokens[0] in ("nacm", "keystore", "truststore"):
                return self.translate_set(tokens, False)
            if tokens[0] in ("ipfw", "firewall") and len(tokens) >= 3 and tokens[1] in (
                    "nat44", "dummynet"):
                return self.translate_set(tokens, False)
            if tokens[0] == "yang" and len(tokens) >= 3:
                self.record(ConfigOperation(("yang", tokens[1]),
                                            " ".join(tokens[2:])))
                return True
            if len(tokens) == 4 and tokens[0] == "network-instance" and tokens[2] in (
                    "fib", "firewall-set", "enabled", "root-type", "description"):
                self.record(ConfigOperation(
                    ("network-instance", tokens[1], tokens[2]), tokens[3]))
                return True
        return False

    def _translate_netconf_server(self, tail: list[str], delete: bool) -> bool:
        """`set`/`delete` paths for ietf-netconf-server + stelleri-sctp-server
        + libnetconf2 unix endpoint, recorded as generic yang edits.
        Forms:
          set netconf-server idle-timeout <seconds>
          set netconf-server endpoint <name> sctp local-bind <addr> [port <n>]
          set netconf-server endpoint <name> sctp additional-local-address <addr>
          set netconf-server endpoint <name> sctp outbound-streams|inbound-streams <n>
          set netconf-server endpoint <name> sctp pam-service <name>
          set netconf-server endpoint <name> sctp server-identity
              <asymmetric-key> certificate <certificate>
          set netconf-server endpoint <name> sctp client-authentication <ref>
          delete netconf-server endpoint <name> sctp server-identity
          delete netconf-server endpoint <name> sctp client-authentication
          set netconf-server endpoint <name> unix socket-path|hidden-path <path>
          set netconf-server endpoint <name> unix mode|owner|group <value>
          set netconf-server endpoint <name> unix user-mapping <system-user> <netconf-user>
          delete netconf-server endpoint <name>
        Certificate/key material itself goes through the keystore /
        truststore config forms (set keystore ... / set truststore ...).
        server-identity names a central-keystore asymmetric key AND
        one of its certificates: ietf-keystore's
        central-asymmetric-key-certificate-ref-grouping makes each
        leaf must-reference the other, so setting asymmetric-key
        alone (the old form) can never validate; both leaves are
        recorded, in one candidate, here.
        """
        base = "/ietf-netconf-server:netconf-server/listen"

        def rec_yang(path: str, value: str = "",
                     entry: bool = False) -> bool:
            # Deleting a leaf takes no value token: a stray value
            # is an unknown command, never silently ignored. Entry
            # (list-key) leaves are the exception: the value names
            # the entry being deleted.
            if delete and value and not entry:
                return False
            self.record(ConfigOperation(("yang", path), None if delete else value))
            return True

        if len(tail) in (1, 2) and tail[0] == "idle-timeout":
            return rec_yang(f"{base}/idle-timeout", tail[1] if len(tail) == 2 else "")
        if len(tail) >= 2 and tail[0] == "endpoint":
            name = tail[1]
            endpoint = f"{base}/endpoints/endpoint[name='{name}']"
            if len(tail) == 2:
                return rec_yang(endpoint) if delete else False
            rest = tail[2:]
            if len(rest) >= 2 and rest[0] == "sctp":
                sctp = f"{endpoint}/stelleri-sctp-server:sctp"
                params = f"{sctp}/sctp-server-parameters"
                if rest[1] == "local-bind" and (
                        len(rest) == 3
                        or (len(rest) == 5 and rest[3] == "port"
                            and not delete)):
                    # Shape checked before recording anything: a
                    # malformed tail is unknown, not a half-recorded
                    # bind plus an error.
                    bind = f"{params}/local-bind[local-address='{rest[2]}']"
                    if not rec_yang(f"{bind}/local-address", rest[2],
                                    entry=True):
                        return False
                    if len(rest) == 5:
                        return rec_yang(f"{bind}/local-port", rest[4])
                    return True
                if len(rest) == 3 and rest[1] == "additional-local-address":
                    # Needs the primary bind address in the key; the
                    # generic yang form covers multihoming binds.
                    output.print_error(
                        "additional-local-address needs its local-bind key; use "
                        "set yang <path> <address> for that leaf")
                    return True
                if len(rest) in (2, 3) and rest[1] in (
                        "outbound-streams", "inbound-streams"):
                    return rec_yang(f"{params}/{rest[1]}",
                                    rest[2] if len(rest) == 3 else "")
                if len(rest) in (2, 3) and rest[1] == "pam-service":
                    return rec_yang(f"{sctp}/pam-service",
                                    rest[2] if len(rest) == 3 else "")
                if rest[1] == "server-identity":
                    identity = (f"{sctp}/tls-server-parameters"
                                "/server-identity")
                    if delete and len(rest) == 2:
                        return rec_yang(identity)
                    if not delete and len(rest) == 5 \
                            and rest[3] == "certificate":
                        reference = (f"{identity}/certificate"
                                     "/central-keystore-reference")
                        if not rec_yang(f"{reference}/asymmetric-key",
                                        rest[2]):
                            return False
                        return rec_yang(f"{reference}/certificate",
                                        rest[4])
                    return False
                if rest[1] == "client-authentication":
                    if delete and len(rest) == 2:
                        return rec_yang(
                            f"{sctp}/tls-server-parameters"
                            "/client-authentication")
                    if not delete and len(rest) == 3:
                        return rec_yang(
                            f"{sctp}/tls-server-parameters"
                            "/client-authentication/ca-certs"
                            "/central-truststore-reference", rest[2])
                    return False
                if len(rest) >= 4 and rest[1] == "cert-to-name":
                    # cert-to-name <id> fingerprint|map-type|name <value>
                    entry = (f"{sctp}/netconf-server-parameters"
                             f"/client-identity-mappings"
                             f"/ietf-x509-cert-to-name:cert-to-name[id='{rest[2]}']")
                    if len(rest) in (4, 5) and rest[3] in (
                            "fingerprint", "map-type", "name"):
                        return rec_yang(f"{entry}/{rest[3]}",
                                        rest[4] if len(rest) == 5 else "")
                return False
            if len(rest) >= 2 and rest[0] == "unix":
                unix = f"{endpoint}/libnetconf2-netconf-server:unix"
                if len(rest) in (2, 3) and rest[1] in ("socket-path", "hidden-path"):
                    return rec_yang(f"{unix}/{rest[1]}",
                                    rest[2] if len(rest) == 3 else "")
                if len(rest) in (2, 3) and rest[1] in ("mode", "owner", "group"):
                    return rec_yang(f"{unix}/socket-permissions/{rest[1]}",
                                    rest[2] if len(rest) == 3 else "")
                if rest[1] == "user-mapping" and len(rest) in (3, 4):
                    mapping = (f"{unix}/client-authentication"
                               f"/user-mapping[system-user='{rest[2]}']")
                    if delete:
                        # delete ... user-mapping <system-user>
                        return rec_yang(mapping) if len(rest) == 3 \
                            else False
                    if len(rest) != 4:
                        return False
                    if not rec_yang(f"{mapping}/system-user", rest[2],
                                    entry=True):
                        return False
                    return rec_yang(f"{mapping}/netconf-user", rest[3])
                return False
        return False

    def translate_set(self, rest: list[str], delete: bool) -> bool:
        """Maps a `set`/`delete` line onto a candidate operation.
        True when the line was recognized (validation errors are
        printed by record()).

        Friendly spellings first; when they do not recognize the
        line (and recorded nothing), the generic schema-driven
        form gets it: any path through the server-enumerated YANG
        tree, qualified or unqualified-when-unambiguous, so every
        config leaf the server implements is reachable and every
        path completion offers also executes."""
        recorded = len(self.session.operations)
        if self._translate_set_friendly(rest, delete):
            return True
        if len(self.session.operations) != recorded:
            return False
        vocabulary = self.schema_vocabulary()
        if vocabulary is None:
            return False
        translated = vocabulary.translate(rest, delete)
        if translated is None:
            return False
        path, value = translated
        self.record(ConfigOperation(("yang", path), value))
        return True

    def _translate_set_friendly(self, rest: list[str],
                                delete: bool) -> bool:
        def rec(path: tuple[str, ...], value: str = "",
                entry: bool = False) -> bool:
            # Deleting a leaf takes no value token (see rec_yang);
            # entry=True marks leaf-list/list-entry deletes whose
            # value names the entry.
            if delete and value and not entry:
                return False
            self.record(ConfigOperation(path, None if delete else value))
            return True

        if rest and rest[0] == "yang" and len(rest) >= 2:
            # set yang /module:path <value...> / delete yang /module:path
            if delete:
                return rec(("yang", rest[1])) if len(rest) == 2 else False
            if len(rest) >= 3:
                return rec(("yang", rest[1]), " ".join(rest[2:]))
            return rec(("yang", rest[1]), "")  # create container/empty leaf

        if rest and rest[0] == "system":
            tail = rest[1:]
            base = ("system",)
            scalars = {"host-name": "hostname", "hostname": "hostname",
                       "contact": "contact", "location": "location",
                       "time-zone": "timezone-name", "timezone-name": "timezone-name",
                       "timezone-utc-offset": "timezone-utc-offset"}
            if tail and tail[0] in scalars and (len(tail) >= 2 or delete):
                return rec(base + (scalars[tail[0]],), " ".join(tail[1:]))
            if tail[:1] == ["ntp"] and len(tail) >= 2:
                if tail[1] == "enabled" and len(tail) in (2, 3):
                    return rec(base + ("ntp-enabled",), tail[2] if len(tail) == 3 else "")
                if tail[1] == "server" and len(tail) >= 3:
                    name = tail[2]
                    if len(tail) == 3:
                        return rec(base + ("ntp-server", name)) if delete else \
                            rec(base + ("ntp-server", name, "address"), name)
                    if len(tail) in (4, 5) and tail[3] in (
                            "address", "association-type", "iburst", "prefer"):
                        if not delete and tail[3] != "address":
                            # The transport choice (udp/address) is
                            # mandatory for a new server entry; the
                            # grammar names servers by address, so
                            # record it alongside the leaf or a fresh
                            # entry fails validation.
                            rec(base + ("ntp-server", name, "address"), name)
                        return rec(base + ("ntp-server", name, tail[3]),
                                   tail[4] if len(tail) == 5 else "")
                return False
            if tail and tail[0] in ("name-server", "dns-server") and len(tail) >= 2:
                name = tail[1]
                if len(tail) == 2:
                    return rec(base + ("dns-server", name)) if delete else \
                        rec(base + ("dns-server", name, "address"), name)
                if len(tail) in (3, 4) and tail[2] == "address":
                    return rec(base + ("dns-server", name, "address"),
                               tail[3] if len(tail) == 4 else "")
                return False
            if tail and tail[0] in ("domain-search", "dns-search"):
                output.print_error(
                    "dns search domains are stub-resolver (resolv.conf) "
                    "settings and are not supported: stelleri DNS servers "
                    "are unbound root forwarders; configure dns-server "
                    "addresses only")
                return True
            if tail and tail[0] == "gps-device" and len(tail) >= 2:
                name = tail[1]
                if len(tail) == 2:
                    return rec(base + ("gps-device", name)) if delete else False
                if len(tail) in (3, 4) and tail[2] == "path":
                    return rec(base + ("gps-device", name, "path"),
                               tail[3] if len(tail) == 4 else "")
                return False
            if tail[:1] == ["dns"] and len(tail) >= 2 and tail[1] in (
                    "timeout", "attempts"):
                output.print_error(
                    "dns timeout/attempts are stub-resolver (resolv.conf) "
                    "settings and are not supported: stelleri DNS servers "
                    "are unbound root forwarders; configure dns-server "
                    "addresses only")
                return True
            return False

        if rest and rest[0] == "nacm":
            tail = rest[1:]
            base = ("nacm",)
            if tail and tail[0] in ("enable-nacm", "read-default", "write-default",
                                    "exec-default", "enable-external-groups") \
                    and len(tail) in (1, 2):
                return rec(base + (tail[0],), tail[1] if len(tail) == 2 else "")
            if len(tail) >= 2 and tail[0] == "group":
                if len(tail) == 2:
                    return rec(base + ("group", tail[1])) if delete else False
                if len(tail) == 4 and tail[2] == "user":
                    return rec(base + ("group", tail[1], "user", tail[3]), tail[3],
                           entry=True)
                return False
            if len(tail) >= 2 and tail[0] == "rule-list":
                name = tail[1]
                if len(tail) == 2:
                    return rec(base + ("rule-list", name)) if delete else False
                if len(tail) == 4 and tail[2] == "group":
                    return rec(base + ("rule-list", name, "group", tail[3]), tail[3],
                           entry=True)
                if len(tail) >= 4 and tail[2] == "rule":
                    rule = tail[3]
                    if len(tail) == 4:
                        return rec(base + ("rule-list", name, "rule", rule)) \
                            if delete else False
                    if len(tail) >= 5 and tail[4] in (
                            "module-name", "rpc-name", "notification-name", "path",
                            "access-operations", "action", "comment"):
                        return rec(base + ("rule-list", name, "rule", rule, tail[4]),
                                   " ".join(tail[5:]))
                return False
            return False

        if rest[:2] in (["firewall", "nat44"], ["firewall", "dummynet"],
                        ["ipfw", "nat44"], ["ipfw", "dummynet"]):
            kind = rest[1]
            tail = rest[2:]
            if kind == "nat44" and len(tail) >= 2 and tail[0] == "instance":
                number = tail[1]
                if len(tail) == 2:
                    return rec(("ipfw", "nat44", number)) if delete else False
                if len(tail) in (3, 4) and tail[2] in ("address", "interface"):
                    return rec(("ipfw", "nat44", number, tail[2]),
                               tail[3] if len(tail) == 4 else "")
                return False
            if kind == "dummynet" and len(tail) >= 2 and tail[0] in ("pipe", "queue"):
                number = tail[1]
                leaves = ("bandwidth", "delay", "burst", "queue-slots", "queue-bytes",
                          "packet-loss-rate", "noerror") if tail[0] == "pipe" else \
                    ("pipe", "weight", "queue-slots", "queue-bytes", "buckets")
                if len(tail) == 2:
                    return rec(("ipfw", tail[0], number)) if delete else False
                if len(tail) in (3, 4) and tail[2] in leaves:
                    return rec(("ipfw", tail[0], number, tail[2]),
                               tail[3] if len(tail) == 4 else "")
                return False
            return False

        if rest and rest[0] == "netgraph":
            return self._record_netgraph_tokens(rest, delete)

        if rest and (rest[0] == "vnet"
                     or rest[:2] == ["create", "epair"]):
            return self._record_vnet_tokens(rest, delete)

        if rest and rest[0] in ("jail", "vm", "zfs"):
            return self._record_lifecycle_tokens(rest, delete)

        if rest and rest[0] in ("keystore", "truststore"):
            return self._translate_keystore(rest, delete)

        if rest and rest[0] == "netconf-server":
            return self._translate_netconf_server(rest[1:], delete)


        if rest[:2] == ["protocols", "lldp"]:
            tail = rest[2:]
            base = ("protocols", "lldp")
            if tail and tail[0] == "enabled" and len(tail) in (1, 2):
                return rec(base + ("enabled",), tail[1] if len(tail) == 2 else "")
            if tail and tail[0] in ("system-name", "system-description") \
                    and (len(tail) >= 2 or delete):
                return rec(base + (tail[0],), " ".join(tail[1:]))
            if tail and tail[0] in ("hello-timer", "ttl") and len(tail) in (1, 2):
                return rec(base + (tail[0],), tail[1] if len(tail) == 2 else "")
            if tail and tail[0] in ("chassis-id", "chassis-id-type",
                                    "management-interface") and (len(tail) >= 2 or delete):
                return rec(base + (tail[0],), " ".join(tail[1:]))
            if len(tail) == 2 and tail[0] == "suppress-tlv-advertisement":
                return rec(base + ("suppress-tlv-advertisement", tail[1]), tail[1],
                           entry=True)
            if len(tail) >= 3 and tail[0] == "custom-tlv":
                # custom-tlv <name> type|oui|oui-subtype|value <value>
                if len(tail) == 3:
                    return rec(base + ("custom-tlv", tail[1])) if delete else False
                if len(tail) >= 4 and tail[2] in ("type", "oui", "oui-subtype", "value"):
                    return rec(base + ("custom-tlv", tail[1], tail[2]),
                               " ".join(tail[3:]))
                return False
            if len(tail) in (3, 4) and tail[0] == "interface" and tail[2] == "enabled":
                return rec(base + ("interface", tail[1], "enabled"),
                           tail[3] if len(tail) == 4 else "")
            if len(tail) >= 4 and tail[0] == "interface" and tail[2] in (
                    "port-description", "custom-tlv-names"):
                if tail[2] == "custom-tlv-names" and len(tail) == 4:
                    return rec(base + ("interface", tail[1], "custom-tlv-names", tail[3]),
                               tail[3], entry=True)
                return rec(base + ("interface", tail[1], tail[2]), " ".join(tail[3:]))
            return False

        if rest[:2] == ["wireless", "radio"] and len(rest) >= 3:
            name = rest[2]
            if len(rest) == 3:
                return rec(("wireless", "radio", name),
                           None if delete else name)
            if len(rest) in (4, 5) and rest[3] in WIRELESS_RADIO_LEAVES:
                return rec(("wireless", "radio", name, rest[3]),
                           rest[4] if len(rest) == 5 else "")
            return False

        if rest[:2] == ["interfaces", "interface"] and len(rest) >= 3:
            name = rest[2]
            base = ("interfaces", "interface", name)
            if len(rest) == 3:
                return rec(base) if delete else False
            setting, values = rest[3], rest[4:]
            if setting == "wireless":
                # set interfaces interface <name> wireless network
                #     <ssid> <leaf> <value...>
                # set interfaces interface <name> wireless <leaf> <value>
                # delete ... wireless [network <ssid>]
                if not values:
                    return rec(base + ("wireless",)) if delete else False
                if values[0] == "network":
                    if len(values) == 2:
                        return rec(base + ("wireless", "network", values[1])) \
                            if delete else False
                    if len(values) >= 4 and values[2] in WIRELESS_NETWORK_LEAVES:
                        return rec(base + ("wireless", "network", values[1],
                                           values[2]),
                                   " ".join(values[3:]))
                    if delete and len(values) == 3 \
                            and values[2] in WIRELESS_NETWORK_LEAVES:
                        return rec(base + ("wireless", "network", values[1],
                                           values[2]))
                    return False
                if values[0] == "long-tail" and len(values) >= 2:
                    # set ... wireless long-tail <tail...> <value>
                    # delete ... wireless long-tail <tail...>
                    if delete and wireless_long_tail_kind(
                            tuple(values[1:])) is not None:
                        return rec(base + ("wireless", *values))
                    if not delete and len(values) >= 3 \
                            and wireless_long_tail_kind(
                                tuple(values[1:-1])) is not None:
                        return rec(base + ("wireless", *values[:-1]),
                                   values[-1])
                    return False
                if values[0] in WIRELESS_INTERFACE_LEAVES and (
                        len(values) == 2 or (delete and len(values) == 1)):
                    return rec(base + ("wireless", values[0]),
                               values[1] if len(values) == 2 else "")
                return False
            if setting == "description" and (values or delete):
                return rec(base + ("description",), " ".join(values))
            if setting in INTERFACE_LEAVES \
                    and (len(values) == 1 or (delete and not values)):
                return rec(base + (setting,), values[0] if values else "")
            if setting in ("capabilities", "media-options", "member-interfaces",
                           "groups") and len(values) == 1:
                return rec(base + (setting, values[0]), values[0], entry=True)
            if setting in INTERFACE_CONTAINER_LEAVES and (
                    len(values) == 2 and values[0]
                    in INTERFACE_CONTAINER_LEAVES[setting]
                    or delete and len(values) == 1 and values[0]
                    in INTERFACE_CONTAINER_LEAVES[setting]):
                return rec(base + (setting, values[0]),
                           values[1] if len(values) == 2 else "")
            if setting == "lagg" and len(values) == 2 \
                    and values[0] == "hash":
                return rec(base + ("lagg", "hash", values[1]), values[1],
                           entry=True)
            if setting == "bridge" and values[:1] == ["member"] and (
                    len(values) == 4 and (values[2] in BRIDGE_MEMBER_LEAVES
                                          or values[2] == "tagged")
                    or delete and len(values) == 3):
                if delete and len(values) == 4 and values[2] == "tagged":
                    return rec(base + ("bridge", "member", values[1],
                                       "tagged", values[3]))
                return rec(base + ("bridge", "member", values[1], values[2]),
                           values[3] if len(values) == 4 else "")
            if setting == "bridge" and values[:1] == ["static-address"] \
                    and len(values) == 4:
                return rec(base + ("bridge", "static-address", values[1],
                                   values[2], values[3]),
                           None if delete else "1")
            if setting == "vxlan" and values[:1] == ["ftable-entry"] \
                    and len(values) == 3:
                return rec(base + ("vxlan", "ftable-entry", values[1],
                                   values[2]),
                           None if delete else "1")
            if setting == "carp" and (
                    len(values) == 3 and values[1] in CARP_LEAVES
                    or delete and len(values) in (1, 2)):
                if len(values) == 1:
                    return rec(base + ("carp", values[0]))
                return rec(base + ("carp", values[0], values[1]),
                           values[2] if len(values) == 3 else "")
            if setting == "address" and len(values) >= 1:
                return self._record_address(name, values[0],
                                            None if delete else values[0],
                                            values[1:])
            if setting == "neighbor" and (len(values) == 2 or (delete and len(values) == 1)):
                family = "ipv6" if ":" in values[0] else "ipv4"
                return rec(base + ("neighbor", family, values[0]),
                           values[1] if len(values) == 2 else "")
            return False

        if rest[:1] == ["routing"]:
            return self._record_routing_tokens(rest[1:], delete)

        if rest[:3] == ["routing-options", "static", "route"] and len(rest) >= 4:
            prefix = rest[3]
            family = "ipv6" if ":" in prefix else "ipv4"
            path = ("routing", "static", "static1", family, prefix)
            if delete and len(rest) == 4:
                return rec(path)
            if len(rest) == 6 and rest[4] == "next-hop":
                self._record_static_route(family, prefix, rest[5], protocol="static1")
                return True
            if len(rest) == 5 and rest[4] in ("discard", "reject"):
                special = "blackhole" if rest[4] == "discard" else "unreachable"
                return rec(path, f"special {special}")
            return False

        if rest[:2] == ["network-instances", "network-instance"] and len(rest) >= 3:
            name = rest[2]
            base = ("network-instance", name)
            if len(rest) == 3:
                return rec(base) if delete else rec(base + ("root-type",), "vrf-root")
            if len(rest) >= 5 and rest[3] == "description":
                return rec(base + ("description",), " ".join(rest[4:]))
            # Completion offers the schema-qualified augment spelling
            # (stelleri-fib:fib); accept it as well as the bare leaf.
            leaf = rest[3].rsplit(":", 1)[-1] if len(rest) > 3 else ""
            if len(rest) == 5 and leaf in (
                    "fib", "firewall-set", "enabled", "root-type"):
                return rec(base + (leaf,), rest[4])
            if delete and len(rest) == 4 and leaf in (
                    "fib", "firewall-set", "enabled", "description"):
                return rec(base + (leaf,))
            return False

        if rest[:2] == ["firewall", "acl"] and len(rest) >= 3:
            name = rest[2]
            base = ("acl", name)
            if len(rest) == 3:
                return rec(base) if delete else False
            if len(rest) == 5 and rest[3] in ("type", "ipfw-set"):
                return rec(base + (rest[3],), rest[4])
            if delete and len(rest) == 4 and rest[3] in ("type", "ipfw-set"):
                return rec(base + (rest[3],))
            if len(rest) == 6 and rest[3] == "attachment" and rest[4] in (
                    "ingress", "egress"):
                return rec(("acl-attachment", rest[5], rest[4], name), name,
                           entry=True)
            if len(rest) >= 5 and rest[3] == "ace":
                ace_base = base + ("ace", rest[4])
                if len(rest) == 5:
                    return rec(ace_base) if delete else False
                if len(rest) == 7 and rest[5] in (
                        "family", "protocol", "source", "destination", "forwarding",
                        "nat-instance", "pipe", "queue", "logging",
                        "ingress-interface", "egress-interface", "dscp", "ecn",
                        "length", "ttl", "flow-label", "ihl", "ipv4-flags",
                        "offset", "identification", "l4", "source-port",
                        "destination-port", "icmp-type", "icmp-code",
                        "icmp-rest-of-header", "tcp-sequence-number",
                        "tcp-acknowledgement-number", "tcp-data-offset",
                        "tcp-reserved", "tcp-flags", "tcp-window-size",
                        "tcp-urgent-pointer", "tcp-options", "udp-length",
                        "eth-source-mac", "eth-source-mac-mask",
                        "eth-destination-mac", "eth-destination-mac-mask",
                        "ethertype"):
                    return rec(ace_base + (rest[5],), rest[6])
            return False

        if "interface" in self.context:
            name = self.context["interface"]
            base = ("interfaces", "interface", name)
            if rest[0] == "description" and (len(rest) > 1 or delete):
                return rec(base + ("description",), " ".join(rest[1:]))
            if rest[0] in ("enabled", "mtu", "media", "managed", "network-instance") \
                    and len(rest) in (1, 2):
                return rec(base + (rest[0],), rest[1] if len(rest) == 2 else "")
            if rest[0] == "address" and len(rest) == 2:
                return self._record_address(name, rest[1],
                                            None if delete else rest[1])
        return False

    def _record_access_list(self, params: dict[str, str]) -> None:
        """`access-list <name> permit|deny <proto> <src> <dst>`."""
        action = {"permit": "accept", "deny": "drop"}.get(params["action"])
        if action is None:
            output.print_error(
                f"access-list action must be permit or deny, not '{params['action']}'")
            return
        protocols = {"tcp": "6", "udp": "17", "icmp": "1", "ipv6-icmp": "58"}
        protocol = protocols.get(params["protocol"], params["protocol"])
        if params["protocol"] != "ip" and not protocol.isdigit():
            output.print_error(
                f"access-list protocol must be a number, tcp, udp, icmp or ip, "
                f"not '{params['protocol']}'")
            return
        name = params["name"]
        existing = {op.path[3] for op in self.session.operations
                    if op.path[:3] == ("acl", name, "ace") and len(op.path) >= 4}
        ace = f"ace{len(existing) + 1}"
        family = "ipv6" if ":" in params["source"] else "ipv4"
        base = ("acl", name, "ace", ace)
        self.record(ConfigOperation(base + ("family",), family))
        if params["protocol"] != "ip":
            self.record(ConfigOperation(base + ("protocol",), protocol))
        self.record(ConfigOperation(base + ("source",), params["source"]))
        self.record(ConfigOperation(base + ("destination",), params["destination"]))
        self.record(ConfigOperation(base + ("forwarding",), action))

    def do_set_line(self, rest: list[str], delete: bool) -> None:
        if not self.translate_set(rest, delete):
            verb = "delete" if delete else "set"
            output.print_error(f"unknown command: {verb} {' '.join(rest)}")
