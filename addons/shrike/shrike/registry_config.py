"""Command registry, configuration forms: modes, interface/
routing/ACL/LLDP/wireless/netgraph/vnet hierarchical commands."""

from __future__ import annotations

from .session import ConfigOperation
from .tables import (
    BRIDGE_MEMBER_LEAVES, CARP_LEAVES, INTERFACE_CONTAINER_LEAVES,
    INTERFACE_LEAVES, INTERFACE_LOCAL_LEAVES, WIRELESS_INTERFACE_LEAVES,
    WIRELESS_NETWORK_LEAVES,
)


def build(cmd, L, P, modesets):
    everything, enable, config, config_if, config_router = modesets
    commands = [
        cmd((L("enable"),), lambda s, p: s.do_enable(p), frozenset({"exec"}),
            "enter privileged mode"),
        cmd((L("exit"),), lambda s, p: s.do_exit(p), everything,
            "leave this mode (logs out at the top level)"),
        cmd((L("end"),), lambda s, p: s.do_end(p), config, "return to privileged mode"),
        cmd((L("disconnect"),), lambda s, p: s.do_disconnect(p), everything,
            "disconnect from the instance"),
        cmd((L("logout"),), lambda s, p: setattr(s, "running", False), everything,
            "log out"),
        cmd((L("help"),), lambda s, p: s.do_help(p), everything, "list commands"),
        cmd((L("shrike"), L("settings")), lambda s, p: s.do_settings(p), everything,
            "show shrike settings (mode, instance)"),
        cmd((L("shrike"), L("settings"), L("advertise"), P("name")),
            lambda s, p: s.do_settings_advertise(p), everything,
            "advertise this instance through LLDP under a name",
            "shrike settings advertise lab1"),
        cmd((L("configure"), L("terminal")), lambda s, p: s.do_configure(p), enable,
            "enter configuration mode", "configure terminal"),
        cmd((L("configure"),), lambda s, p: s.do_configure(p), enable,
            "enter configuration mode"),
        cmd((L("interface"), P("interface")), lambda s, p: s.do_interface(p), config,
            "configure an interface", "interface igb0"),
        cmd((L("create"), L("interface"), P("interface"), P("clone-type")),
            lambda s, p: s._record_interface_create(
                p["interface"], p["clone-type"], [],
                ["create", "interface", p["interface"], p["clone-type"]]),
            config,
            "create a clone interface (vlan bridge lagg lo epair tap "
            "tun gif gre vxlan wg stf ovpn me carp disc enc pflog "
            "pfsync faith ppp sppp wlan); append [param value] pairs "
            "for its parameters, e.g. parent-interface/vlan-id, "
            "member-interfaces, lagg-protocol, "
            "tunnel-source/tunnel-destination, "
            "tunnel-network-instance, parent-device/mode "
            "for wlan, mtu/media/capabilities/address/description",
            "create interface vlan10 vlan parent-interface igb0 vlan-id 10"),
        cmd((L("delete"), L("interface"), P("interface")),
            lambda s, p: s.record(ConfigOperation(
                ("interfaces", "interface", p["interface"]), None)),
            config, "delete an interface on commit",
            "delete interface vlan10"),
        cmd((L("router"),), lambda s, p: s.do_router(p), config,
            "configure static routing"),
        cmd((L("router"), L("static")), lambda s, p: s.do_router(p), config,
            "configure static routing", "router static"),
        cmd((L("router"), L("static"), P("protocol")), lambda s, p: s.do_router(p),
            config, "configure a named static routing protocol",
            "router static static1"),
        cmd((L("route"), P("prefix"), P("nexthop")),
            lambda s, p: s._record_static_route(
                "ipv6" if ":" in p["prefix"] else "ipv4", p["prefix"], p["nexthop"]),
            config_router, "add a static route", "route 203.0.113.0/24 192.0.2.1"),
        cmd((L("ip"), L("route"), P("prefix"), P("nexthop")),
            lambda s, p: s._record_static_route("ipv4", p["prefix"], p["nexthop"]),
            config, "add an IPv4 static route", "ip route 203.0.113.0/24 192.0.2.1"),
        cmd((L("ipv6"), L("route"), P("prefix"), P("nexthop")),
            lambda s, p: s._record_static_route("ipv6", p["prefix"], p["nexthop"]),
            config, "add an IPv6 static route"),
        cmd((L("routing"), L("multipath"), P("state")),
            lambda s, p: s._record_routing_tokens(
                ["multipath", p["state"]], False),
            config, "enable or disable multipath routing "
            "(net.route.multipath, per-VNET)",
            "routing multipath true"),
        cmd((L("routing"), L("rib"), P("rib"), L("lookup-algorithm"),
             P("algorithm")),
            lambda s, p: s._record_routing_tokens(
                ["rib", p["rib"], "lookup-algorithm", p["algorithm"]],
                False),
            config, "fix the FIB lookup algorithm of a system RIB "
            "(fib<N>-ipv4|fib<N>-ipv6; radix, bsearch, radix_lockless, "
            "dpdk_lpm, dxr, ...)",
            "routing rib fib0-ipv4 lookup-algorithm radix_lockless"),
        cmd((L("multipath"), P("state")),
            lambda s, p: s._record_routing_tokens(
                ["multipath", p["state"]], False),
            config_router, "enable or disable multipath routing "
            "(net.route.multipath, per-VNET)"),
        cmd((L("rib"), P("rib"), L("lookup-algorithm"), P("algorithm")),
            lambda s, p: s._record_routing_tokens(
                ["rib", p["rib"], "lookup-algorithm", p["algorithm"]],
                False),
            config_router, "fix the FIB lookup algorithm of a system "
            "RIB (fib<N>-ipv4|fib<N>-ipv6)"),
        cmd((L("access-list"), P("name"), L("ipfw-set"), P("set")),
            lambda s, p: s.record(ConfigOperation(("acl", p["name"], "ipfw-set"), p["set"])),
            config, "bind an ACL to an ipfw set", "access-list edge ipfw-set 10"),
        cmd((L("access-list"), P("name"), P("action"), P("protocol"),
             P("source"), P("destination")),
            lambda s, p: s._record_access_list(p), config,
            "add an ACL entry: permit|deny <protocol> <source> <destination>",
            "access-list edge permit 6 192.0.2.0/24 203.0.113.0/24"),
        cmd((L("network-instance"), P("name"), L("fib"), P("value")),
            lambda s, p: s.record(ConfigOperation(
                ("network-instance", p["name"], "fib"), p["value"])),
            config, "set a network instance FIB"),
        cmd((L("network-instance"), P("name"), L("firewall-set"), P("value")),
            lambda s, p: s.record(ConfigOperation(
                ("network-instance", p["name"], "firewall-set"), p["value"])),
            config, "set a network instance firewall set"),
        cmd((L("network-instance"), P("name"), L("enabled"), P("state")),
            lambda s, p: s.record(ConfigOperation(
                ("network-instance", p["name"], "enabled"), p["state"])),
            config, "enable or disable a network instance"),
        # LLDP hierarchical form.
        cmd((L("protocols"), L("lldp"), L("enabled"), P("state")),
            lambda s, p: s.record_lldp(("enabled",), p["state"]), config,
            "enable or disable LLDP globally", "protocols lldp enabled true"),
        cmd((L("protocols"), L("lldp"), L("system-name"), P("text")),
            lambda s, p: s.record_lldp(("system-name",), p["text"]), config,
            "set the advertised system name", "protocols lldp system-name lab1"),
        cmd((L("protocols"), L("lldp"), L("system-description"), P("text")),
            lambda s, p: s.record_lldp(("system-description",), p["text"]), config,
            "set the advertised system description"),
        cmd((L("protocols"), L("lldp"), L("hello-timer"), P("seconds")),
            lambda s, p: s.record_lldp(("hello-timer",), p["seconds"]), config,
            "set the LLDP transmit interval in seconds"),
        cmd((L("protocols"), L("lldp"), L("ttl"), P("seconds")),
            lambda s, p: s.record_lldp(("ttl",), p["seconds"]), config,
            "set the LLDP advertisement lifetime in seconds"),
        cmd((L("protocols"), L("lldp"), L("interface"), P("interface"),
             L("enabled"), P("state")),
            lambda s, p: s.record_lldp(
                ("interface", p["interface"], "enabled"), p["state"]),
            config, "enable or disable LLDP on one interface",
            "protocols lldp interface swp0 enabled false"),
        cmd((L("wireless"), L("interface"), P("interface"), L("network"),
             P("ssid"), L("security"), P("security")),
            lambda s, p: s.record_wireless(
                p["interface"], ("network", p["ssid"], "security"),
                p["security"]), config,
            "set a wireless network security mode",
            "wireless interface wlan0 network Home security WPA2_PERSONAL"),
        cmd((L("wireless"), L("interface"), P("interface"), L("network"),
             P("ssid"), L("passphrase"), P("text")),
            lambda s, p: s.record_wireless(
                p["interface"], ("network", p["ssid"], "passphrase"),
                p["text"]), config,
            "set a wireless network passphrase",
            "wireless interface wlan0 network Home passphrase secret123"),
        cmd((L("wireless"), L("interface"), P("interface"), L("network"),
             P("ssid"), L("enabled"), P("state")),
            lambda s, p: s.record_wireless(
                p["interface"], ("network", p["ssid"], "enabled"),
                p["state"]), config,
            "enable or disable a wireless network",
            "wireless interface wlan0 network Home enabled true"),
        cmd((L("wireless"), L("interface"), P("interface"), L("network"),
             P("ssid"), L("priority"), P("number")),
            lambda s, p: s.record_wireless(
                p["interface"], ("network", p["ssid"], "priority"),
                p["number"]), config,
            "set a wireless network priority (higher wins)",
            "wireless interface wlan0 network Home priority 10"),
        cmd((L("wireless"), L("interface"), P("interface"), L("network"),
             P("ssid"), L("eap-method"), P("method")),
            lambda s, p: s.record_wireless(
                p["interface"], ("network", p["ssid"], "eap-method"),
                p["method"]), config,
            "set the EAP method of an enterprise network",
            "wireless interface wlan0 network Corp eap-method PEAP"),
        cmd((L("wireless"), L("interface"), P("interface"), L("network"),
             P("ssid"), L("identity"), P("text")),
            lambda s, p: s.record_wireless(
                p["interface"], ("network", p["ssid"], "identity"),
                p["text"]), config,
            "set the EAP identity of an enterprise network",
            "wireless interface wlan0 network Corp identity user@example.com"),
        cmd((L("wireless"), L("interface"), P("interface"), L("network"),
             P("ssid"), L("password"), P("text")),
            lambda s, p: s.record_wireless(
                p["interface"], ("network", p["ssid"], "password"),
                p["text"]), config,
            "set the EAP password of an enterprise network",
            "wireless interface wlan0 network Corp password secret"),
        cmd((L("wireless"), L("interface"), P("interface"), L("country"),
             P("code")),
            lambda s, p: s.record_wireless(
                p["interface"], ("country",), p["code"]), config,
            "set the wireless regulatory country code",
            "wireless interface wlan0 country US"),
        cmd((L("wireless"), L("interface"), P("interface"),
             L("long-tail"), P("wireless-long-tail-leaf"), P("value")),
            lambda s, p: s.record_wireless(
                p["interface"], ("long-tail", p["wireless-long-tail-leaf"]), p["value"]),
            config,
            "set a wlan long-tail leaf (ampdu/ht/wme/mesh/tdma/...; "
            "nested forms via set interfaces interface <name> "
            "wireless long-tail ...)",
            "wireless interface wlan0 long-tail ampdu-tx true"),
        cmd((L("wireless"), L("radio"), P("radio"), L("country"),
             P("code")),
            lambda s, p: s.record_wireless_radio(
                p["radio"], "country", p["code"]), config,
            "set/check the parent radio regulatory country "
            "(kernel regdomain setting needs lib80211; a mismatch "
            "fails the commit naming that)",
            "wireless radio iwlwifi0 country US"),
        cmd((L("wireless"), L("radio"), P("radio"), L("regdomain"),
             P("name")),
            lambda s, p: s.record_wireless_radio(
                p["radio"], "regdomain", p["name"]), config,
            "set the parent radio regulatory domain name "
            "(checked, not set, until lib80211 is linked)",
            "wireless radio ath0 regdomain FCC"),
        cmd((L("wireless"), L("radio"), P("radio"), L("tx-power-max"),
             P("dbm")),
            lambda s, p: s.record_wireless_radio(
                p["radio"], "tx-power-max", p["dbm"]), config,
            "cap the parent radio transmit power in dBm "
            "(IEEE80211_IOC_TXPOWMAX on its VAPs)",
            "wireless radio iwlwifi0 tx-power-max 15"),
        cmd((L("vnet"), L("jail"), P("jail")),
            lambda s, p: s._record_vnet_tokens(
                ["vnet", "jail", p["jail"]], False), config,
            "create/enable a vnet jail binding by name (the jail "
            "definition is 'jail <name> ...'; assigning interfaces "
            "to an absent jail fails the commit)",
            "vnet jail web"),
        cmd((L("vnet"), L("jail"), P("jail"), L("enabled"), P("state")),
            lambda s, p: s._record_vnet_tokens(
                ["vnet", "jail", p["jail"], "enabled", p["state"]],
                False), config,
            "enable a binding, or disable it to reclaim its "
            "interfaces to the host (the jail itself is untouched)",
            "vnet jail web enabled false"),
        cmd((L("vnet"), L("jail"), P("jail"), L("interface"),
             P("interface")),
            lambda s, p: s._record_vnet_tokens(
                ["vnet", "jail", p["jail"], "interface",
                 p["interface"]], False), config,
            "assign/move an interface into the jail's vnet on "
            "commit (it disappears from the host; host config is "
            "stripped; no vnet jail <name> interface <if> reclaims)",
            "vnet jail web interface igb1"),
        cmd((L("vnet"), L("epair"), P("epair")),
            lambda s, p: s._record_vnet_tokens(
                ["vnet", "epair", p["epair"]], False), config,
            "create an epair pair epair<N>a/epair<N>b (peers), both "
            "ends on the host until assigned to a jail",
            "vnet epair epair0"),
        cmd((L("vnet"), L("epair"), P("epair"), L("a-jail"), P("jail")),
            lambda s, p: s._record_vnet_tokens(
                ["vnet", "epair", p["epair"], "a-jail", p["jail"]],
                False), config,
            "loan the epair a-end into a jail's vnet on commit",
            "vnet epair epair0 a-jail web"),
        cmd((L("vnet"), L("epair"), P("epair"), L("b-jail"), P("jail")),
            lambda s, p: s._record_vnet_tokens(
                ["vnet", "epair", p["epair"], "b-jail", p["jail"]],
                False), config,
            "loan the epair b-end into a jail's vnet on commit "
            "(a-end stays on the host as its peer)",
            "vnet epair epair0 b-jail web"),
        cmd((L("create"), L("epair"), P("epair"), L("b-jail"),
             P("jail")),
            lambda s, p: s._record_vnet_tokens(
                ["create", "epair", p["epair"], "b-jail", p["jail"]],
                False), config,
            "create an epair pair and loan its b-end into a jail "
            "(a-end peer stays on the host)",
            "create epair epair0 b-jail web"),
        cmd((L("create"), L("epair"), P("epair"), L("a-jail"),
             P("jail")),
            lambda s, p: s._record_vnet_tokens(
                ["create", "epair", p["epair"], "a-jail", p["jail"]],
                False), config,
            "create an epair pair and loan its a-end into a jail "
            "(b-end peer stays on the host)",
            "create epair epair0 a-jail web"),
        cmd((L("create"), L("wireless"), L("vap"), P("interface"),
             L("parent"), P("radio"), L("mode"), P("mode")),
            lambda s, p: s._record_wireless_vap_create(
                ["create", "wireless", "vap", p["interface"],
                 "parent", p["radio"], "mode", p["mode"]]), config,
            "clone a wlan VAP from a parent radio in a mode "
            "(station/adhoc/ibss/mesh/monitor/hostap/wds); append "
            "[param value] pairs (mac-address, vap-bssid, "
            "unique-bssid, beacons, country, address, description)",
            "create wireless vap wlan0 parent iwlwifi0 mode station"),
        cmd((L("jail"), P("jail")),
            lambda s, p: s._record_lifecycle_tokens(
                ["jail", p["jail"]], False), config,
            "define a jail (sparverius supervises it; commit "
            "reconciles through sparverius IPC)",
            "jail web path /srv/jails/web vnet new"),
        cmd((L("jail"), P("jail"), P("jail-leaf"), P("value")),
            lambda s, p: s._record_lifecycle_tokens(
                ["jail", p["jail"], p["jail-leaf"], p["value"]], False),
            config,
            "set a jail leaf (enabled/path/dataset/hostname/persist/"
            "vnet/allow-*/children-max/enforce-statfs/devfs-ruleset/"
            "restart-policy/ip4-address/ip6-address/depends)",
            "jail web vnet new"),
        cmd((L("jail"), P("jail"), L("mount"), P("destination"),
             L("source"), P("source")),
            lambda s, p: s._record_lifecycle_tokens(
                ["jail", p["jail"], "mount", p["destination"],
                 "source", p["source"]], False), config,
            "mount a filesystem for the jail (sparverius mounts it "
            "at jail start)", "jail web mount /dev source /dev"),
        cmd((L("jail"), P("jail"), L("rctl"), P("resource"), P("limit")),
            lambda s, p: s._record_lifecycle_tokens(
                ["jail", p["jail"], "rctl", p["resource"], p["limit"]],
                False), config,
            "rctl resource limit for the jail (deny action)",
            "jail web rctl maxproc 512"),
        cmd((L("vm"), P("vm")),
            lambda s, p: s._record_lifecycle_tokens(
                ["vm", p["vm"]], False), config,
            "define a bhyve guest (sparverius supervises it)",
            "vm web memory-mib 4096 cpus 2"),
        cmd((L("vm"), P("vm"), P("vm-leaf"), P("value")),
            lambda s, p: s._record_lifecycle_tokens(
                ["vm", p["vm"], p["vm-leaf"], p["value"]], False), config,
            "set a VM leaf (enabled/cpus/memory-mib/firmware/"
            "bootrom/uuid/restart-policy/console/framebuffer/"
            "depends/passthrough)", "vm web memory-mib 4096"),
        cmd((L("vm"), P("vm"), L("disk"), P("disk"), P("vm-disk-leaf"),
             P("value")),
            lambda s, p: s._record_lifecycle_tokens(
                ["vm", p["vm"], "disk", p["disk"], p["vm-disk-leaf"],
                 p["value"]], False), config,
            "set a VM disk leaf (source file|zvol|device, path, "
            "dataset, format, readonly, boot)",
            "vm web disk root source zvol"),
        cmd((L("vm"), P("vm"), L("network"), P("network"), P("vm-network-leaf"),
             P("value")),
            lambda s, p: s._record_lifecycle_tokens(
                ["vm", p["vm"], "network", p["network"], p["vm-network-leaf"],
                 p["value"]], False), config,
            "set a VM network leaf (model, host-interface, "
            "mac-address)", "vm web network net0 host-interface tap0"),
        cmd((L("zfs"), L("pool"), P("pool")),
            lambda s, p: s._record_lifecycle_tokens(
                ["zfs", "pool", p["pool"]], False), config,
            "define/import a ZFS pool (sparverius imports it)",
            "zfs pool tank enabled true"),
        cmd((L("zfs"), L("pool"), P("pool"), P("zfs-pool-leaf"), P("value")),
            lambda s, p: s._record_lifecycle_tokens(
                ["zfs", "pool", p["pool"], p["zfs-pool-leaf"], p["value"]],
                False), config,
            "set a pool leaf (enabled/create/destroy-on-remove/"
            "altroot/cachefile/scrub)", "zfs pool tank scrub scrubbing"),
        cmd((L("zfs"), L("pool"), P("pool"), L("vdev"), P("vdev"),
             P("zfs-vdev-leaf"), P("value")),
            lambda s, p: s._record_lifecycle_tokens(
                ["zfs", "pool", p["pool"], "vdev", p["vdev"],
                 p["zfs-vdev-leaf"], p["value"]], False), config,
            "pool creation vdev (type mirror|raidz1|..., device "
            "<dev> repeated)", "zfs pool tank vdev data type mirror"),
        cmd((L("zfs"), L("dataset"), P("pool"), P("dataset")),
            lambda s, p: s._record_lifecycle_tokens(
                ["zfs", "dataset", p["pool"], p["dataset"]], False),
            config, "define a ZFS dataset",
            "zfs dataset tank tank/jails/web"),
        cmd((L("zfs"), L("dataset"), P("pool"), P("dataset"),
             P("zfs-dataset-leaf"), P("value")),
            lambda s, p: s._record_lifecycle_tokens(
                ["zfs", "dataset", p["pool"], p["dataset"],
                 p["zfs-dataset-leaf"], p["value"]], False), config,
            "set a dataset leaf (type/mountpoint/quota-mib/"
            "compression/volsize-mib/rollback-snapshot/...)",
            "zfs dataset tank tank/jails/web mountpoint /srv/jails/web"),
        cmd((L("zfs"), L("snapshot"), P("pool"), P("snapshot")),
            lambda s, p: s._record_lifecycle_tokens(
                ["zfs", "snapshot", p["pool"], p["snapshot"]], False),
            config, "create a ZFS snapshot",
            "zfs snapshot tank tank/jails/web@before-upgrade"),
        cmd((L("zfs"), L("snapshot"), P("pool"), P("snapshot"),
             P("zfs-snapshot-leaf"), P("value")),
            lambda s, p: s._record_lifecycle_tokens(
                ["zfs", "snapshot", p["pool"], p["snapshot"],
                 p["zfs-snapshot-leaf"], p["value"]], False), config,
            "set a snapshot leaf (recursive/hold/destroy-on-remove)",
            "zfs snapshot tank tank/jails/web@before-upgrade hold true"),
        # Netgraph hierarchical forms (execution also goes
        # through _record_netgraph_tokens for the long tail).
        cmd((L("netgraph"), L("node"), P("node"), L("type"), P("type")),
            lambda s, p: s._record_netgraph_tokens(
                ["netgraph", "node", p["node"], "type", p["type"]], False),
            config,
            "create/manage a netgraph node of a type (append "
            "managed/manage-hooks/interface/description pairs; "
            "typed leaves via netgraph node <name> <container> "
            "<leaf> <value>)",
            "netgraph node br0 type bridge"),
        cmd((L("netgraph"), L("node"), P("node"), L("shutdown")),
            lambda s, p: s._record_netgraph_tokens(
                ["netgraph", "node", p["node"], "shutdown"], False),
            config, "shut down/delete a managed netgraph node"),
        cmd((L("netgraph"), L("connect"), P("node"), P("hook"),
             P("peer"), P("peer-hook")),
            lambda s, p: s._record_netgraph_tokens(
                ["netgraph", "connect", p["node"], p["hook"],
                 p["peer"], p["peer-hook"]], False),
            config, "connect two netgraph hooks",
            "netgraph connect br0 link0 em0 lower"),
        cmd((L("netgraph"), L("disconnect"), P("node"), P("hook"),
             P("peer"), P("peer-hook")),
            lambda s, p: s._record_netgraph_tokens(
                ["netgraph", "disconnect", p["node"], p["hook"],
                 p["peer"], p["peer-hook"]], False),
            config, "disconnect two netgraph hooks"),
        # config-if hierarchical forms.
        cmd((L("description"), P("text")),
            lambda s, p: s.record_interface("description", p["text"]), config_if,
            "set the interface description"),
        cmd((L("enabled"), P("state")),
            lambda s, p: s.record_interface("enabled", p["state"]), config_if,
            "administratively enable or disable the interface"),
        cmd((L("mtu"), P("mtu")),
            lambda s, p: s.record_interface("mtu", p["mtu"]), config_if,
            "set the interface MTU"),
        cmd((L("shutdown"),),
            lambda s, p: s.record_interface("enabled", "false"), config_if,
            "administratively disable the interface"),
        cmd((L("media"), P("media")),
            lambda s, p: s.record_interface("media", p["media"]), config_if,
            "set the interface media", "media 1000baseT"),
        cmd((L("capability"), P("capability")),
            lambda s, p: s.record(ConfigOperation(
                ("interfaces", "interface", s.context.get("interface", ""),
                 "capabilities", p["capability"]), p["capability"])),
            config_if, "enable an interface capability"),
        cmd((L("managed"), P("state")),
            lambda s, p: s.record_interface("managed", p["state"]), config_if,
            "mark the interface managed or unmanaged"),
        cmd((L("network-instance"), P("instance")),
            lambda s, p: s.record_interface("network-instance", p["instance"]),
            config_if, "bind the interface to a network instance"),
        cmd((L("tunnel-network-instance"), P("instance")),
            lambda s, p: s.record_interface(
                "tunnel-network-instance", p["instance"]),
            config_if,
            "bind tunnel outer traffic (tunnelfib, gif/gre/vxlan/wg) "
            "to a network instance's FIB"),
        cmd((L("ip"), L("address"), P("prefix")),
            lambda s, p: s._record_address(
                s.context.get("interface", ""), p["prefix"], p["prefix"]),
            config_if, "add an IPv4 address", "ip address 192.0.2.1/24"),
        cmd((L("ipv6"), L("address"), P("prefix")),
            lambda s, p: s._record_address(
                s.context.get("interface", ""), p["prefix"], p["prefix"]),
            config_if, "add an IPv6 address"),
        cmd((L("neighbor"), P("ip"), P("mac")),
            lambda s, p: s.record(ConfigOperation(
                ("interfaces", "interface", s.context.get("interface", ""), "neighbor",
                 "ipv6" if ":" in p["ip"] else "ipv4", p["ip"]), p["mac"])),
            config_if, "add a static neighbor entry"),
    ]
    # Every remaining config-if leaf the hierarchical grammar
    # records also completes and shows in help: interface leaves,
    # per-type container leaves, and wireless interface leaves.
    registered = {"enabled", "mtu", "media", "managed",
                  "network-instance", "tunnel-network-instance"}
    for leaf in sorted(INTERFACE_LEAVES - registered):
        kind = INTERFACE_LOCAL_LEAVES.get(leaf, (None, None))[0]
        param_name = "state" if kind == "bool" else "value"
        commands.append(cmd(
            (L(leaf), P(param_name)),
            lambda s, p, leaf=leaf, param_name=param_name:
                s.record_interface(leaf, p[param_name]),
            config_if, f"set the interface {leaf} leaf"))
    for container, leaves in sorted(INTERFACE_CONTAINER_LEAVES.items()):
        for leaf, (kind, _placeholder) in sorted(leaves.items()):
            param_name = "state" if kind == "bool" else "value"
            commands.append(cmd(
                (L(container), L(leaf), P(param_name)),
                lambda s, p, container=container, leaf=leaf,
                        param_name=param_name: s.record(ConfigOperation(
                            ("interfaces", "interface",
                             s.context.get("interface", ""),
                             container, leaf), p[param_name])),
                config_if, f"set the {container} {leaf} leaf"))
    commands += [
        cmd((L("wireless"), L("network"), P("ssid"),
             P("wireless-network-leaf"), P("value")),
            lambda s, p: s.record_wireless(
                s.context.get("interface", ""),
                ("network", p["ssid"], p["wireless-network-leaf"]),
                p["value"]),
            config_if, "set a wireless network leaf",
            "wireless network Home security WPA2_PERSONAL"),
        cmd((L("wireless"), L("long-tail"),
             P("wireless-long-tail-leaf"), P("value")),
            lambda s, p: s.record_wireless(
                s.context.get("interface", ""),
                ("long-tail", p["wireless-long-tail-leaf"]),
                p["value"]),
            config_if, "set a wlan long-tail leaf",
            "wireless long-tail ampdu-tx true"),
        cmd((L("bridge"), L("member"), P("interface"),
             P("bridge-member-leaf"), P("value")),
            lambda s, p: s.record(ConfigOperation(
                ("interfaces", "interface",
                 s.context.get("interface", ""), "bridge", "member",
                 p["interface"], p["bridge-member-leaf"]), p["value"])),
            config_if, "set a bridge member leaf",
            "bridge member em1 discover true"),
        cmd((L("carp"), P("vhid"), P("carp-leaf"), P("value")),
            lambda s, p: s.record(ConfigOperation(
                ("interfaces", "interface",
                 s.context.get("interface", ""), "carp", p["vhid"],
                 p["carp-leaf"]), p["value"])),
            config_if, "set a carp leaf", "carp 1 advbase 1"),
    ]
    for leaf in sorted(WIRELESS_INTERFACE_LEAVES):
        commands.append(cmd(
            (L("wireless"), L(leaf), P("value")),
            lambda s, p, leaf=leaf: s.record_wireless(
                s.context.get("interface", ""), (leaf,), p["value"]),
            config_if, f"set the wireless {leaf} leaf"))
    return commands
