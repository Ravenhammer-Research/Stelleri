"""Command registry, `set`/`delete` path forms (in the tree so
completion and incomplete-line help work; execution goes through
translate_set, which also covers forms not listed here)."""

from __future__ import annotations


def build(cmd, L, P, modesets):
    everything, enable, config, config_if, config_router = modesets
    commands = []
    # `set`/`delete` path forms, in the command tree so completion and
    # incomplete-line help work for them (execution goes through
    # translate_set, which also covers forms not listed here).
    set_forms = [
        (("protocols", "lldp", "enabled"), "state"),
        (("protocols", "lldp", "system-name"), "text"),
        (("protocols", "lldp", "system-description"), "text"),
        (("protocols", "lldp", "hello-timer"), "seconds"),
        (("protocols", "lldp", "ttl"), "seconds"),
        (("interfaces", "interface", None, "description"), "text"),
        (("interfaces", "interface", None, "enabled"), "state"),
        (("interfaces", "interface", None, "mtu"), "mtu"),
        (("interfaces", "interface", None, "media"), "media"),
        (("interfaces", "interface", None, "managed"), "state"),
        (("interfaces", "interface", None, "network-instance"), "instance"),
        (("interfaces", "interface", None, "tunnel-network-instance"), "instance"),
        (("interfaces", "interface", None, "clone-type"), "clone"),
        (("interfaces", "interface", None, "address"), "prefix"),
        (("routing-options", "static", "route", None, "next-hop"), "nexthop"),
        (("network-instances", "network-instance", None, "fib"), "value"),
        (("network-instances", "network-instance", None, "firewall-set"), "value"),
        (("network-instances", "network-instance", None, "enabled"), "state"),
        (("firewall", "acl", None, "ipfw-set"), "set"),
        (("firewall", "acl", None, "type"), "type"),
        (("system", "host-name"), "text"),
        (("system", "contact"), "text"),
        (("system", "location"), "text"),
        (("system", "time-zone"), "text"),
        (("nacm", "enable-nacm"), "state"),
        (("nacm", "read-default"), "action"),
        (("nacm", "write-default"), "action"),
        (("nacm", "exec-default"), "action"),
        (("netconf-server", "idle-timeout"), "seconds"),
        (("yang",), "path"),
    ]
    for words, param_name in set_forms:
        tree_words = tuple(
            P("interface") if word is None and words[0] == "interfaces"
            else P("name") if word is None and words[0] in ("network-instances", "firewall")
            else P("prefix") if word is None
            else L(word)
            for word in words)
        commands.append(cmd(
            (L("set"), *tree_words, P(param_name)),
            lambda s, p, w=words, pn=param_name: s.do_set_line(
                [p["interface"] if word is None and w[0] == "interfaces"
                 else p["name"] if word is None and w[0] in ("network-instances", "firewall")
                 else p["prefix"] if word is None
                 else word for word in w] + [p[pn]], False),
            config, f"set {' '.join(word or '<name>' for word in words)}"))
    delete_forms = [
        ("protocols", "lldp", "enabled"),
        ("protocols", "lldp", "system-name"),
        ("protocols", "lldp", "system-description"),
        ("protocols", "lldp", "hello-timer"),
        ("protocols", "lldp", "ttl"),
        ("interfaces", "interface", None, "description"),
        ("interfaces", "interface", None, "enabled"),
        ("interfaces", "interface", None, "mtu"),
        ("interfaces", "interface", None, "media"),
        ("interfaces", "interface", None),
        ("routing-options", "static", "route", None),
        ("network-instances", "network-instance", None),
        ("firewall", "acl", None),
    ]
    for words in delete_forms:
        tree_words = tuple(
            P("interface") if word is None and words[0] == "interfaces"
            else P("name") if word is None and words[0] in ("network-instances", "firewall")
            else P("prefix") if word is None
            else L(word)
            for word in words)
        commands.append(cmd(
            (L("delete"), *tree_words),
            lambda s, p, w=words: s.do_set_line(
                [p["interface"] if word is None and w[0] == "interfaces"
                 else p["name"] if word is None and w[0] in ("network-instances", "firewall")
                 else p["prefix"] if word is None
                 else word for word in w], True),
            config, f"delete {' '.join(word or '<name>' for word in words)}"))
    commands += [
        cmd((L("set"), L("routing"), L("multipath"), P("state")),
            lambda s, p: s.do_set_line(
                ["routing", "multipath", p["state"]], False),
            config, "enable or disable multipath routing "
            "(net.route.multipath, per-VNET)",
            "set routing multipath true"),
        cmd((L("delete"), L("routing"), L("multipath")),
            lambda s, p: s.do_set_line(["routing", "multipath"], True),
            config, "stop managing multipath routing (kernel value "
            "is left as it is)"),
        cmd((L("set"), L("routing"), L("rib"), P("rib"),
             L("lookup-algorithm"), P("algorithm")),
            lambda s, p: s.do_set_line(
                ["routing", "rib", p["rib"], "lookup-algorithm",
                 p["algorithm"]], False),
            config, "fix the FIB lookup algorithm of a system RIB "
            "(fib<N>-ipv4|fib<N>-ipv6)",
            "set routing rib fib0-ipv4 lookup-algorithm radix_lockless"),
        cmd((L("delete"), L("routing"), L("rib"), P("rib"),
             L("lookup-algorithm")),
            lambda s, p: s.do_set_line(
                ["routing", "rib", p["rib"], "lookup-algorithm"], True),
            config, "stop managing a RIB lookup algorithm (the kernel "
            "cannot return it to automatic selection)"),
        cmd((L("set"), L("protocols"), L("lldp"), L("interface"), P("interface"),
             L("enabled"), P("state")),
            lambda s, p: s.do_set_line(
                ["protocols", "lldp", "interface", p["interface"], "enabled",
                 p["state"]], False),
            config, "enable or disable LLDP on one interface",
            "set protocols lldp interface swp0 enabled false"),
        cmd((L("delete"), L("protocols"), L("lldp"), L("interface"), P("interface"),
             L("enabled")),
            lambda s, p: s.do_set_line(
                ["protocols", "lldp", "interface", p["interface"], "enabled"], True),
            config, "delete the per-interface LLDP enabled setting"),
        # Keystore/truststore + ACL eth set/delete forms in the tree
        # for completion/help; execution goes through translate_set
        # (which also covers the remaining leaves).
        cmd((L("set"), L("keystore"), L("symmetric-key"), P("name"),
             L("cleartext-key"), P("value")),
            lambda s, p: s.do_set_line(
                ["keystore", "symmetric-key", p["name"], "cleartext-key",
                 p["value"]], False),
            config, "set a keystore symmetric key (base64; also "
            "key-format/hidden/encrypted-value/... leaves; masked "
            "in candidate/show output)",
            "set keystore symmetric-key wifi-psk cleartext-key c2VjcmV0"),
        cmd((L("set"), L("keystore"), L("asymmetric-key"), P("name"),
             L("cleartext-private-key"), P("value")),
            lambda s, p: s.do_set_line(
                ["keystore", "asymmetric-key", p["name"],
                 "cleartext-private-key", p["value"]], False),
            config, "set a keystore asymmetric private key (base64; "
            "also public-key-format/public-key/private-key-format/"
            "certificate leaves)",
            "set keystore asymmetric-key host cleartext-private-key <b64>"),
        cmd((L("delete"), L("keystore"), L("symmetric-key"), P("name")),
            lambda s, p: s.do_set_line(
                ["keystore", "symmetric-key", p["name"]], True),
            config, "delete a keystore symmetric key"),
        cmd((L("delete"), L("keystore"), L("asymmetric-key"), P("name")),
            lambda s, p: s.do_set_line(
                ["keystore", "asymmetric-key", p["name"]], True),
            config, "delete a keystore asymmetric key"),
        cmd((L("set"), L("truststore"), L("certificate-bag"), P("bag"),
             L("certificate"), P("name"), L("cert-data"), P("value")),
            lambda s, p: s.do_set_line(
                ["truststore", "certificate-bag", p["bag"], "certificate",
                 p["name"], "cert-data", p["value"]], False),
            config, "add a truststore certificate (base64 cert-data)",
            "set truststore certificate-bag ca certificate root "
            "cert-data <b64>"),
        cmd((L("set"), L("truststore"), L("public-key-bag"), P("bag"),
             L("public-key"), P("name"), L("public-key"), P("value")),
            lambda s, p: s.do_set_line(
                ["truststore", "public-key-bag", p["bag"], "public-key",
                 p["name"], "public-key", p["value"]], False),
            config, "add a truststore public key (base64; set "
            "public-key-format too)"),
        cmd((L("delete"), L("truststore"), L("certificate-bag"), P("bag")),
            lambda s, p: s.do_set_line(
                ["truststore", "certificate-bag", p["bag"]], True),
            config, "delete a truststore certificate bag"),
        cmd((L("delete"), L("truststore"), L("public-key-bag"), P("bag")),
            lambda s, p: s.do_set_line(
                ["truststore", "public-key-bag", p["bag"]], True),
            config, "delete a truststore public-key bag"),
        cmd((L("set"), L("firewall"), L("acl"), P("name"), L("ace"),
             P("ace"), L("eth-source-mac"), P("mac")),
            lambda s, p: s.do_set_line(
                ["firewall", "acl", p["name"], "ace", p["ace"],
                 "eth-source-mac", p["mac"]], False),
            config, "match source MAC in an eth/mixed ACL ACE (also "
            "eth-source-mac-mask/eth-destination-mac[-mask]/ethertype; "
            "set the ACL type eth-acl-type/mixed-eth-*-acl-type)",
            "set firewall acl l2 ace a1 eth-source-mac aa:bb:cc:dd:ee:ff"),
        cmd((L("set"), L("firewall"), L("acl"), P("name"), L("ace"),
             P("ace"), L("ethertype"), P("type")),
            lambda s, p: s.do_set_line(
                ["firewall", "acl", p["name"], "ace", p["ace"],
                 "ethertype", p["type"]], False),
            config, "match ethertype in an eth/mixed ACL ACE "
            "(ietf-ethertypes name or decimal)",
            "set firewall acl l2 ace a1 ethertype arp"),
        # Netgraph/vnet/lifecycle set/delete forms in the tree
        # for completion/help; execution goes through
        # translate_set (which also covers the remaining forms).
        cmd((L("set"), L("netgraph"), L("node"), P("node"),
             L("type"), P("type")),
            lambda s, p: s.do_set_line(
                ["netgraph", "node", p["node"], "type", p["type"]],
                False),
            config, "create/manage a netgraph node of a type",
            "set netgraph node br0 type bridge"),
        cmd((L("delete"), L("netgraph"), L("node"), P("node")),
            lambda s, p: s.do_set_line(
                ["netgraph", "node", p["node"]], True),
            config, "delete a netgraph node"),
        cmd((L("set"), L("vnet"), L("jail"), P("jail"),
             L("interface"), P("interface")),
            lambda s, p: s.do_set_line(
                ["vnet", "jail", p["jail"], "interface",
                 p["interface"]], False),
            config, "loan an interface into a jail's vnet",
            "set vnet jail web interface igb1"),
        cmd((L("delete"), L("vnet"), L("jail"), P("jail"),
             L("interface"), P("interface")),
            lambda s, p: s.do_set_line(
                ["vnet", "jail", p["jail"], "interface",
                 p["interface"]], True),
            config, "reclaim an interface from a jail's vnet"),
        cmd((L("set"), L("vnet"), L("epair"), P("epair"),
             L("b-jail"), P("jail")),
            lambda s, p: s.do_set_line(
                ["vnet", "epair", p["epair"], "b-jail", p["jail"]],
                False),
            config, "loan the epair b-end into a jail",
            "set vnet epair epair0 b-jail web"),
        cmd((L("set"), L("jail"), P("jail"), P("jail-leaf"), P("value")),
            lambda s, p: s.do_set_line(
                ["jail", p["jail"], p["jail-leaf"], p["value"]], False),
            config, "set a jail leaf", "set jail web vnet new"),
        cmd((L("delete"), L("jail"), P("jail")),
            lambda s, p: s.do_set_line(["jail", p["jail"]], True),
            config, "delete a jail definition"),
        cmd((L("delete"), L("jail"), P("jail"), P("jail-leaf")),
            lambda s, p: s.do_set_line(
                ["jail", p["jail"], p["jail-leaf"]], True),
            config, "delete one jail leaf"),
        cmd((L("set"), L("vm"), P("vm"), P("vm-leaf"), P("value")),
            lambda s, p: s.do_set_line(
                ["vm", p["vm"], p["vm-leaf"], p["value"]], False),
            config, "set a VM leaf", "set vm web memory-mib 4096"),
        cmd((L("delete"), L("vm"), P("vm")),
            lambda s, p: s.do_set_line(["vm", p["vm"]], True),
            config, "delete a VM definition"),
        cmd((L("set"), L("zfs"), L("pool"), P("pool"),
             P("zfs-pool-leaf"), P("value")),
            lambda s, p: s.do_set_line(
                ["zfs", "pool", p["pool"], p["zfs-pool-leaf"],
                 p["value"]], False),
            config, "set a ZFS pool leaf",
            "set zfs pool tank enabled true"),
        cmd((L("delete"), L("zfs"), L("pool"), P("pool")),
            lambda s, p: s.do_set_line(
                ["zfs", "pool", p["pool"]], True),
            config, "forget a ZFS pool definition"),
        cmd((L("set"), L("description"), P("text")),
            lambda s, p: s.do_set_line(["description", p["text"]], False),
            config_if, "set the interface description"),
        cmd((L("set"), L("enabled"), P("state")),
            lambda s, p: s.do_set_line(["enabled", p["state"]], False),
            config_if, "administratively enable/disable the interface"),
        cmd((L("set"), L("mtu"), P("mtu")),
            lambda s, p: s.do_set_line(["mtu", p["mtu"]], False),
            config_if, "set the interface MTU"),
        cmd((L("delete"), L("description")),
            lambda s, p: s.do_set_line(["description"], True),
            config_if, "delete the interface description"),
        cmd((L("delete"), L("enabled")),
            lambda s, p: s.do_set_line(["enabled"], True),
            config_if, "delete the interface enabled setting"),
        cmd((L("delete"), L("mtu")),
            lambda s, p: s.do_set_line(["mtu"], True),
            config_if, "delete the interface MTU"),
    ]
    return commands
