#include "plugins/InterfacesPlugin.hpp"

#include "core/YangUtils.hpp"
#include "kernel/Interface.hpp"
#include "kernel/Neighbor.hpp"
#include "plugins/LocalYang.hpp"
#include "plugins/NetworkInstance.hpp"

#include <arpa/inet.h>
#include <net/if.h>
#include <net/if_types.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace stelleri {

namespace {

std::optional<kernel::Address> parseAddress(const std::string &text,
                                            std::uint8_t prefixLength) {
  kernel::Address address;
  address.prefixLength = prefixLength;
  if (text.find(':') != std::string::npos) {
    address.family = AF_INET6;
    in6_addr parsed{};
    if (::inet_pton(AF_INET6, text.c_str(), &parsed) != 1) {
      return std::nullopt;
    }
    std::memcpy(address.bytes.data(), &parsed, 16);
    return address;
  }
  address.family = AF_INET;
  in_addr parsed{};
  if (::inet_pton(AF_INET, text.c_str(), &parsed) != 1) {
    return std::nullopt;
  }
  std::memcpy(address.bytes.data(), &parsed, 4);
  return address;
}

std::optional<std::uint8_t> netmaskToPrefix(const std::string& text)
{
  in_addr parsed{};
  if (::inet_pton(AF_INET, text.c_str(), &parsed) != 1) {
    return std::nullopt;
  }
  std::uint32_t v = ntohl(parsed.s_addr);
  bool zero = false;
  std::uint8_t prefix = 0;
  for (int i = 31; i >= 0; --i) {
    const bool bit = (v & (std::uint32_t{1} << i)) != 0;
    if (bit) {
      if (zero) {
        return std::nullopt;
      }
      ++prefix;
    } else {
      zero = true;
    }
  }
  return prefix;
}

Result<std::vector<kernel::Address>>
interfaceAddresses(const libyang::DataNode &iface) {
  std::vector<kernel::Address> result;
  for (const auto *familyName : {"ipv4", "ipv6"}) {
    auto family = yang::child(iface, familyName, "ietf-ip");
    if (!family) {
      continue;
    }
    for (auto address : yang::children(*family, "address", "ietf-ip")) {
      auto ip = yang::value(address, "ip", "ietf-ip");
      auto prefixLength = yang::u16(address, "prefix-length", "ietf-ip");
      if (!ip) {
        return fail("ietf-ip address entry missing ip");
      }
      std::optional<std::uint8_t> prefix;
      if (prefixLength) {
        prefix = static_cast<std::uint8_t>(*prefixLength);
      } else if (std::string_view(familyName) == "ipv4") {
        if (auto netmask = yang::value(address, "netmask", "ietf-ip")) {
          prefix = netmaskToPrefix(*netmask);
        }
      }
      if (!prefix) {
        return fail("ietf-ip address " + *ip + " missing prefix-length/netmask");
      }
      auto parsed = parseAddress(*ip, *prefix);
      if (!parsed) {
        return fail("invalid ietf-ip address '" + *ip + "'");
      }
      const int wantFamily = std::string_view(familyName) == "ipv4" ? AF_INET : AF_INET6;
      if (parsed->family != wantFamily) {
        return fail("ietf-ip address '" + *ip + "' is in the wrong family container");
      }
      result.push_back(*parsed);
    }
  }
  return result;
}

struct Neighbor {
  kernel::Address ip;
  std::array<std::uint8_t, 6> mac{};

  bool operator==(const Neighbor &) const = default;
};

std::optional<std::array<std::uint8_t, 6>> parseMac(const std::string &text) {
  std::array<std::uint8_t, 6> mac{};
  int index = 0;
  std::size_t i = 0;
  while (i < text.size() && index < 6) {
    if ((text[i] == ':' || text[i] == '-') && index > 0) {
      ++i;
      continue;
    }
    if (i + 1 >= text.size() || !std::isxdigit(static_cast<unsigned char>(text[i])) ||
        !std::isxdigit(static_cast<unsigned char>(text[i + 1]))) {
      return std::nullopt;
    }
    char* end = nullptr;
    const auto value = std::strtoul(text.substr(i, 2).c_str(), &end, 16);
    if (!end || *end != '\0' || value > 255) {
      return std::nullopt;
    }
    mac[index++] = static_cast<std::uint8_t>(value);
    i += 2;
  }
  if (index != 6 || i != text.size()) {
    return std::nullopt;
  }
  return mac;
}

Result<std::vector<Neighbor>> interfaceNeighbors(const libyang::DataNode &iface) {
  std::vector<Neighbor> result;
  for (const auto *familyName : {"ipv4", "ipv6"}) {
    const int family =
        std::string_view(familyName) == "ipv4" ? AF_INET : AF_INET6;
    auto container = yang::child(iface, familyName, "ietf-ip");
    if (!container) {
      continue;
    }
    for (auto neighbor : yang::children(*container, "neighbor", "ietf-ip")) {
      auto ip = yang::value(neighbor, "ip", "ietf-ip");
      auto mac = yang::value(neighbor, "link-layer-address", "ietf-ip");
      if (!ip || !mac) {
        return fail("neighbor entry missing ip or link-layer-address");
      }
      auto parsedMac = parseMac(*mac);
      Neighbor entry;
      entry.ip.family = family;
      entry.ip.prefixLength = family == AF_INET ? 32 : 128;
      if (::inet_pton(family, ip->c_str(), entry.ip.bytes.data()) != 1) {
        return fail("invalid neighbor ip '" + *ip + "'");
      }
      if (!parsedMac) {
        return fail("invalid neighbor link-layer-address '" + *mac + "'");
      }
      entry.mac = *parsedMac;
      result.push_back(entry);
    }
  }
  return result;
}

std::map<std::string, std::vector<Neighbor>>
configuredNeighbors(const std::optional<libyang::DataNode> &tree) {
  std::map<std::string, std::vector<Neighbor>> result;
  auto collect = [&result](const libyang::DataNode &container) {
    for (auto iface :
         yang::children(container, "interface", "ietf-interfaces")) {
      auto name = yang::value(iface, "name", "ietf-interfaces");
      if (!name) {
        continue;
      }
      auto parsed = interfaceNeighbors(iface);
      if (parsed) {
        auto &neighbors = result[*name];
        neighbors.insert(neighbors.end(), parsed->begin(), parsed->end());
      }
    }
  };

  if (auto interfaces = yang::subtree(tree, "/ietf-interfaces:interfaces")) {
    collect(*interfaces);
  }
  if (auto instances =
          yang::subtree(tree, "/ietf-network-instance:network-instances")) {
    for (auto instance : yang::children(*instances, "network-instance",
                                        "ietf-network-instance")) {
      for (const char* rootName : {"vrf-root", "vsi-root", "vv-root"}) {
        auto rootNode = yang::child(instance, rootName, "ietf-network-instance");
        if (!rootNode) {
          continue;
        }
        if (auto mounted = yang::child(*rootNode, "interfaces", "ietf-interfaces")) {
          collect(*mounted);
        }
      }
    }
  }
  return result;
}

bool contains(const std::vector<Neighbor> &neighbors,
              const Neighbor &neighbor) {
  return std::find(neighbors.begin(), neighbors.end(), neighbor) !=
         neighbors.end();
}

std::map<std::string, std::vector<kernel::Address>>
configuredAddresses(const std::optional<libyang::DataNode> &tree) {
  std::map<std::string, std::vector<kernel::Address>> result;
  auto interfaces = yang::subtree(tree, "/ietf-interfaces:interfaces");
  if (!interfaces) {
    return result;
  }
  auto collect = [&result](const libyang::DataNode &container) {
    for (auto iface :
         yang::children(container, "interface", "ietf-interfaces")) {
      auto name = yang::value(iface, "name", "ietf-interfaces");
      if (!name) {
        continue;
      }
      auto &addresses = result[*name];
      if (auto configured = interfaceAddresses(iface)) {
        addresses.insert(addresses.end(), configured->begin(), configured->end());
      }
    }
  };
  collect(*interfaces);

  if (auto instances =
          yang::subtree(tree, "/ietf-network-instance:network-instances")) {
    for (auto instance : yang::children(*instances, "network-instance",
                                        "ietf-network-instance")) {
      for (const char* rootName : {"vrf-root", "vsi-root", "vv-root"}) {
        auto rootNode = yang::child(instance, rootName, "ietf-network-instance");
        if (!rootNode) {
          continue;
        }
        if (auto mounted = yang::child(*rootNode, "interfaces", "ietf-interfaces")) {
          collect(*mounted);
        }
      }
    }
  }
  return result;
}

std::string formatTime(std::uint64_t epochSeconds) {
  const auto time = static_cast<std::time_t>(epochSeconds);
  std::tm brokenDown{};
  ::gmtime_r(&time, &brokenDown);
  char buffer[32] = {};
  ::strftime(buffer, sizeof(buffer), "%Y-%m-%dT%H:%M:%SZ", &brokenDown);
  return buffer;
}

std::map<std::string, libyang::DataNode>
interfaceEntries(const std::optional<libyang::DataNode> &tree) {
  std::map<std::string, libyang::DataNode> result;
  auto collect = [&result](const libyang::DataNode &container) {
    for (auto iface :
         yang::children(container, "interface", "ietf-interfaces")) {
      if (auto name = yang::value(iface, "name", "ietf-interfaces")) {
        result.emplace(*name, iface);
      }
    }
  };

  if (auto interfaces = yang::subtree(tree, "/ietf-interfaces:interfaces")) {
    collect(*interfaces);
  }
  if (auto instances =
          yang::subtree(tree, "/ietf-network-instance:network-instances")) {
    for (auto instance : yang::children(*instances, "network-instance",
                                        "ietf-network-instance")) {
      for (const char* rootName : {"vrf-root", "vsi-root", "vv-root"}) {
        auto rootNode = yang::child(instance, rootName, "ietf-network-instance");
        if (!rootNode) {
          continue;
        }
        if (auto mounted = yang::child(*rootNode, "interfaces", "ietf-interfaces")) {
          collect(*mounted);
        }
      }
    }
  }
  return result;
}

/// epair instances are named epair<N>a/b but must be created as epair<N>.
std::string cloneCreateName(const std::string &cloneType,
                            const std::string &name) {
  if (cloneType == "epair" && name.size() > 6 && name.starts_with("epair") &&
      (name.back() == 'a' || name.back() == 'b')) {
    return name.substr(0, name.size() - 1);
  }
  return name;
}

bool contains(const std::vector<kernel::Address> &addresses,
              const kernel::Address &address) {
  return std::find(addresses.begin(), addresses.end(), address) !=
         addresses.end();
}

} // namespace

std::vector<std::string> InterfacesPlugin::roots() const {
  return {"/ietf-interfaces:interfaces",
          "/ietf-network-instance:network-instances"};
}

Result<> InterfacesPlugin::ensureLoopback() {
  // Kernel state only: loopback is not configuration data and nothing is
  // written into the datastore for it.
  auto state = kernel::Interface::get("lo0");
  if (!state) {
    return fail("loopback interface lo0 not found: " + state.error().message);
  }
  kernel::Interface handle("lo0");
  for (const auto& [text, prefix] :
       {std::pair{"127.0.0.1", std::uint8_t{8}}, std::pair{"::1", std::uint8_t{128}}}) {
    auto address = parseAddress(text, prefix);
    if (!address) {
      return fail(std::string("cannot parse loopback address ") + text);
    }
    if (!contains(state->addresses, *address)) {
      if (auto res = handle.addAddress(*address); !res) {
        return res;
      }
    }
  }
  if (!state->enabled()) {
    if (auto res = handle.setEnabled(true); !res) {
      return res;
    }
  }
  return {};
}

Result<>
InterfacesPlugin::apply(const std::optional<libyang::DataNode> &candidate,
                        const std::optional<libyang::DataNode> &running) {
  const auto fibs = networkInstanceFibs(candidate);
  const auto previousAddresses = configuredAddresses(running);
  const auto previousEntries = interfaceEntries(running);
  const auto previousNeighbors = configuredNeighbors(running);

  auto configure = [&](const libyang::DataNode &iface,
                       std::optional<int> forcedFib,
                       const std::string& rootName = "") -> Result<> {
    auto name = yang::value(iface, "name", "ietf-interfaces");
    if (!name) {
      return {};
    }
    if (auto managed = localyang::boolean(iface, "managed");
        managed && !*managed) {
      return {};
    }
    // link-up-down-trap-enable has no FreeBSD mechanism (no SNMP trap
    // generation in stelleri); explicit presence is rejected rather
    // than silently ignored.
    if (yang::value(iface, "link-up-down-trap-enable", "ietf-interfaces")) {
      return fail("interface " + *name + ": link-up-down-trap-enable is not supported (no SNMP trap mechanism)");
    }
    const bool hasIpv4 = yang::child(iface, "ipv4", "ietf-ip").has_value();
    const bool hasIpv6 = yang::child(iface, "ipv6", "ietf-ip").has_value();
    if (auto res = localyang::checkRootAllows(rootName, hasIpv4 || hasIpv6,
            "IP configuration on interface " + *name); !res) {
      return res;
    }
    std::optional<std::uint32_t> desiredMtu;
    std::optional<bool> ipv6Enabled;
    std::optional<bool> acceptRtadv;
    std::optional<bool> noDad;
    if (auto ipv4 = yang::child(iface, "ipv4", "ietf-ip")) {
      // FreeBSD has no per-interface IPv4 disable; enabled=false would
      // have to mean removing addresses, which is not the same thing.
      if (auto enabled = yang::boolean(*ipv4, "enabled", "ietf-ip");
          enabled && !*enabled) {
        return fail("interface " + *name + ": ietf-ip ipv4 enabled=false is not supported (FreeBSD has no per-interface IPv4 disable)");
      }
      if (auto forwarding = yang::boolean(*ipv4, "forwarding", "ietf-ip");
          forwarding && *forwarding) {
        return fail("interface " + *name + ": ietf-ip ipv4 forwarding is a global sysctl (net.inet.ip.forwarding), not per-interface");
      }
      if (auto mtu = yang::u16(*ipv4, "mtu", "ietf-ip")) {
        desiredMtu = *mtu;
      }
    }
    if (auto ipv6 = yang::child(iface, "ipv6", "ietf-ip")) {
      ipv6Enabled = yang::boolean(*ipv6, "enabled", "ietf-ip");
      if (auto forwarding = yang::boolean(*ipv6, "forwarding", "ietf-ip");
          forwarding && *forwarding) {
        return fail("interface " + *name + ": ietf-ip ipv6 forwarding is a global sysctl (net.inet6.ip6.forwarding), not per-interface");
      }
      if (auto dad = yang::u32(*ipv6, "dup-addr-detect-transmits", "ietf-ip")) {
        if (*dad == 0) {
          noDad = true; // ND6_IFF_NO_DAD
        } else {
          return fail("interface " + *name + ": dup-addr-detect-transmits=" + std::to_string(*dad) + " is not supported (FreeBSD has no per-interface DAD transmit count; 0 maps to ND6_IFF_NO_DAD)");
        }
      }
      if (auto autoconf = yang::child(*ipv6, "autoconf", "ietf-ip")) {
        acceptRtadv = yang::boolean(*autoconf, "create-global-addresses", "ietf-ip");
        if (auto temporary = yang::boolean(*autoconf, "create-temporary-addresses", "ietf-ip");
            temporary && *temporary) {
          return fail("interface " + *name + ": autoconf create-temporary-addresses is a global sysctl (net.inet6.ip6.use_tempaddr), not per-interface");
        }
        if (yang::value(*autoconf, "temporary-valid-lifetime", "ietf-ip") ||
            yang::value(*autoconf, "temporary-preferred-lifetime", "ietf-ip")) {
          return fail("interface " + *name + ": autoconf temporary lifetimes are global sysctls, not per-interface");
        }
      }
      if (auto mtu = yang::u32(*ipv6, "mtu", "ietf-ip")) {
        if (desiredMtu && *desiredMtu != *mtu) {
          return fail("interface " + *name + ": conflicting ietf-ip ipv4/ipv6 mtu values");
        }
        desiredMtu = *mtu;
      }
    }

    kernel::Interface handle(*name);
    const auto cloneType = localyang::value(iface, "clone-type");
    const auto typeIdentity = yang::value(iface, "type", "ietf-interfaces")
        ? std::optional<std::string>(yang::identitySuffix(
              *yang::value(iface, "type", "ietf-interfaces")))
        : std::nullopt;
    // stelleri-if-type identities (epair/tap/tun/gif) and the IANA
    // identities with one driver mapping name the clone driver; the
    // rest (ethernetCsmacd, ieee80211 physical; tunnel/other/
    // propVirtual ambiguous) do not.
    std::optional<std::string> driverFromType;
    if (typeIdentity) {
      driverFromType = kernel::cloneDriverForIanaType(*typeIdentity);
    }
    if (cloneType && driverFromType && *cloneType != *driverFromType) {
      return fail("interface " + *name + ": type '" + *typeIdentity +
                  "' conflicts with clone-type '" + *cloneType + "'");
    }
    const std::optional<std::string> effectiveClone =
        cloneType ? cloneType : driverFromType;
    if (effectiveClone) {
      if (*effectiveClone == "bridge" && rootName == "vrf-root") {
        return fail("interface " + *name +
                    ": bridge clone below a vrf-root (L3) network instance");
      }
      if (!kernel::Interface::isCloneType(*effectiveClone)) {
        return fail("interface " + *name + ": '" + *effectiveClone +
                    "' is not a FreeBSD clone type (SIOCGIFCLONERS)");
      }
      const std::string driver = kernel::stelleriIfType(*name);
      if (driver != *effectiveClone && *effectiveClone != "lo") {
        return fail("interface " + *name + ": name does not match clone-type '" +
                    *effectiveClone + "'");
      }
    }

    auto state = kernel::Interface::get(*name);
    if (!state) {
      if (!effectiveClone) {
        return fail("interface " + *name +
                    " does not exist and has no clone-type or mappable type "
                    "(physical and tunnel/other/propVirtual types need clone-type)");
      }
      const auto createName = cloneCreateName(*effectiveClone, *name);
      if (auto res = kernel::Interface::create(createName);
          !res && res.error().code != EEXIST) {
        return res;
      }
      state = kernel::Interface::get(*name);
      if (!state) {
        return fail("created clone interface " + createName + " but " + *name +
                    " did not appear");
      }
    } else if (typeIdentity) {
      // Existing interface: the configured type must match the kernel.
      const std::string driver = kernel::stelleriIfType(*name);
      const bool stelleriIdentity = *typeIdentity == "epair"
          || *typeIdentity == "tap" || *typeIdentity == "tun"
          || *typeIdentity == "gif";
      if (stelleriIdentity && driver != *typeIdentity) {
        return fail("interface " + *name + ": type '" + *typeIdentity +
                    "' does not match the existing interface");
      }
      if (!stelleriIdentity && !effectiveClone
          && kernel::ianaIfType(state->ifType) != *typeIdentity
          && !(*typeIdentity == "ieee8021dBridge"
               && kernel::ianaIfType(state->ifType) == "bridge")) {
        return fail("interface " + *name + ": type '" + *typeIdentity +
                    "' does not match kernel type '" +
                    kernel::ianaIfType(state->ifType) + "'");
      }
    }

    // Capture the pre-stelleri baseline once, before changing anything.
    auto& baseline = m_baselines[*name];
    if (!baseline.mtu) {
      baseline.mtu = state->mtu;
    }
    if (!baseline.capsEnabled) {
      if (auto caps = handle.getCapabilities()) {
        baseline.capsEnabled = caps->enabled;
      }
    }
    if (!baseline.media) {
      if (auto media = handle.getMedia()) {
        baseline.media = media->current;
      }
    }

    // Member/parent configuration per clone type. The member leaves
    // (member-interfaces, lagg-protocol, tunnel-source,
    // tunnel-destination) are the stelleri-interfaces augment leaves,
    // read by leaf name like the other local leaves.
    const auto members = localyang::values(iface, "member-interfaces");
    const std::string clone = effectiveClone.value_or("");
    if (clone == "vlan") {
      const auto parent = localyang::value(iface, "parent-interface");
      const auto tag = localyang::u16(iface, "vlan-id");
      if (!parent || !tag) {
        return fail("VLAN interface " + *name +
                    " needs parent-interface and vlan-id");
      }
      if (auto res = handle.setVlan(*parent, *tag); !res) {
        return res;
      }
    } else if (clone == "bridge") {
      auto current = handle.bridgeMembers();
      if (!current) {
        return fail("interface " + *name + ": " + current.error().message);
      }
      for (const auto& member : members) {
        if (std::find(current->begin(), current->end(), member) == current->end()) {
          if (auto res = handle.addBridgeMember(member); !res) {
            return res;
          }
        }
      }
      // Removing a member from the leaf-list (or the whole list)
      // removes exactly the members stelleri previously configured.
      if (auto prev = previousEntries.find(*name); prev != previousEntries.end()) {
        for (const auto& member : localyang::values(prev->second, "member-interfaces")) {
          if (std::find(members.begin(), members.end(), member) == members.end()
              && std::find(current->begin(), current->end(), member) != current->end()) {
            if (auto res = handle.removeBridgeMember(member); !res) {
              return res;
            }
          }
        }
      }
    } else if (clone == "lagg") {
      if (auto protocol = localyang::value(iface, "lagg-protocol")) {
        if (auto res = handle.setLaggProtocol(*protocol); !res) {
          return res;
        }
      }
      auto current = handle.laggPorts();
      if (!current) {
        return fail("interface " + *name + ": " + current.error().message);
      }
      for (const auto& member : members) {
        if (std::find(current->begin(), current->end(), member) == current->end()) {
          if (auto res = handle.addLaggPort(member); !res) {
            return res;
          }
        }
      }
      if (auto prev = previousEntries.find(*name); prev != previousEntries.end()) {
        for (const auto& member : localyang::values(prev->second, "member-interfaces")) {
          if (std::find(members.begin(), members.end(), member) == members.end()
              && std::find(current->begin(), current->end(), member) != current->end()) {
            if (auto res = handle.removeLaggPort(member); !res) {
              return res;
            }
          }
        }
        if (!localyang::value(iface, "lagg-protocol")
            && localyang::value(prev->second, "lagg-protocol")) {
          if (auto res = handle.setLaggProtocol("failover"); !res) {
            return res;
          }
        }
      }
    } else if (clone == "gif" || clone == "gre" || clone == "vxlan") {
      const auto source = localyang::value(iface, "tunnel-source");
      const auto destination = localyang::value(iface, "tunnel-destination");
      if (source || destination) {
        if (!source || !destination) {
          return fail("interface " + *name +
                      ": tunnel-source and tunnel-destination must be set together");
        }
        auto src = parseAddress(*source, 0);
        auto dst = parseAddress(*destination, 0);
        if (!src || !dst) {
          return fail("interface " + *name + ": invalid tunnel endpoint");
        }
        if (auto res = handle.setTunnel(*src, *dst); !res) {
          return res;
        }
      }
    } else if (!members.empty()) {
      return fail("interface " + *name + ": member-interfaces is only valid "
                  "for bridge/lagg clone types");
    }
    if (localyang::value(iface, "lagg-protocol") && clone != "lagg") {
      return fail("interface " + *name + ": lagg-protocol is only valid for lagg");
    }
    if ((localyang::value(iface, "tunnel-source")
         || localyang::value(iface, "tunnel-destination"))
        && clone != "gif" && clone != "gre" && clone != "vxlan") {
      return fail("interface " + *name +
                  ": tunnel endpoints are only valid for gif/gre/vxlan");
    }

    if (auto prev = previousEntries.find(*name); prev != previousEntries.end()) {
      const std::string prevClone =
          localyang::value(prev->second, "clone-type").value_or("");
      if (prevClone == "vlan" && clone != "vlan") {
        if (auto res = handle.clearVlan(); !res) {
          return res;
        }
      }
      if ((prevClone == "gif" || prevClone == "gre" || prevClone == "vxlan")
          && !localyang::value(iface, "tunnel-source")
          && localyang::value(prev->second, "tunnel-source")) {
        if (auto res = handle.clearTunnel(); !res) {
          return res;
        }
      }
    }

    if (desiredMtu) {
      if (auto res = handle.setMtu(*desiredMtu); !res) {
        return res;
      }
    } else if (baseline.mtu && state->mtu != *baseline.mtu) {
      // mtu leaf removed: revert to the captured baseline.
      if (auto res = handle.setMtu(*baseline.mtu); !res) {
        return res;
      }
    }
    const auto description = yang::value(iface, "description", "ietf-interfaces").value_or("");
    if (auto res = handle.setDescription(description); !res) {
      return res;
    }

    const auto mediaOptions = localyang::values(iface, "media-options");
    const auto media = localyang::value(iface, "media");
    if (auto currentMedia = handle.getMedia()) {
      std::optional<std::uint32_t> desired;
      if (!media && mediaOptions.empty() && baseline.media) {
        desired = baseline.media; // leaves removed: revert
      } else {
        const auto desiredSubtype = media ? media : std::optional<std::string>("autoselect");
        auto composed = kernel::composeMedia(currentMedia->current,
            desiredSubtype, mediaOptions);
        if (!composed) {
          return fail("interface " + *name + ": " + composed.error().message);
        }
        desired = *composed;
        // The requested media must be one the interface supports.
        if (media && !currentMedia->supported.empty()
            && std::find(currentMedia->supported.begin(),
                   currentMedia->supported.end(), *desired)
                == currentMedia->supported.end()
            && *media != "autoselect") {
          return fail("interface " + *name + ": media '" + *media
              + "' is not in the supported media list");
        }
      }
      if (desired && *desired != currentMedia->current) {
        const bool wasUp = state->enabled();
        // The kernel only accepts a media change on a down interface.
        if (auto res = handle.setEnabled(false); !res) {
          return res;
        }
        if (auto res = handle.setMedia(*desired); !res) {
          return res;
        }
        if (wasUp) {
          if (auto res = handle.setEnabled(true); !res) {
            return fail("interface " + *name +
                        " came up after a media change but its address " +
                        "family no longer has a link-local: " +
                        res.error().message +
                        " (SLAAC/DAD may not recover until manually "
                        "toggled)");
          }
        }
        state = kernel::Interface::get(*name);
        if (!state) {
          return fail("interface " + *name +
                      " disappeared after a media change");
        }
      }
    }

    const auto capabilityChanges =
        localyang::values(iface, "capabilities");
    {
      auto caps = handle.getCapabilities();
      if (!caps) {
        return fail("interface " + *name + ": " + caps.error().message);
      }
      std::optional<int> desiredCaps;
      if (!capabilityChanges.empty()) {
        auto applied = kernel::applyCapabilityChanges(
            caps->enabled, caps->supported, capabilityChanges);
        if (!applied) {
          return fail("interface " + *name + ": " + applied.error().message);
        }
        desiredCaps = *applied;
      } else if (baseline.capsEnabled
          && previousEntries.contains(*name)
          && !localyang::values(previousEntries.at(*name), "capabilities").empty()) {
        desiredCaps = baseline.capsEnabled; // leaf-list removed: revert
      }
      if (desiredCaps) {
        if (auto res = handle.setCapabilities(*desiredCaps); !res) {
          return res;
        }
      }
    }


    auto desiredResult = interfaceAddresses(iface);
    if (!desiredResult) {
      return fail("interface " + *name + ": " + desiredResult.error().message);
    }
    const auto& desired = *desiredResult;
    for (const auto &address : desired) {
      if (!contains(state->addresses, address)) {
        if (auto res = handle.addAddress(address); !res) {
          return res;
        }
      }
    }

    const auto previousIt = previousAddresses.find(*name);
    if (previousIt != previousAddresses.end()) {
      for (const auto &address : previousIt->second) {
        if (!contains(desired, address) &&
            contains(state->addresses, address)) {
          if (auto res = handle.removeAddress(address); !res) {
            return res;
          }
        }
      }
    }

    const auto desiredNeighbors = interfaceNeighbors(iface);
    if (!desiredNeighbors) {
      return fail("interface " + *name + ": " + desiredNeighbors.error().message);
    }
    if (!desiredNeighbors->empty() || (previousNeighbors.contains(*name) &&
                                       !previousNeighbors.at(*name).empty())) {
      auto neighbors = kernel::NeighborSocket::open();
      if (!neighbors) {
        return fail(neighbors.error().message);
      }
      auto currentNeighbors = neighbors->list();
      if (!currentNeighbors) {
        return fail(currentNeighbors.error().message);
      }
      for (const auto &neighbor : *desiredNeighbors) {
        const auto present = std::find_if(
            currentNeighbors->begin(), currentNeighbors->end(),
            [&](const kernel::NeighborEntry &entry) {
              return entry.ip == neighbor.ip && entry.mac == neighbor.mac;
            });
        if (present == currentNeighbors->end()) {
          if (auto res = neighbors->add(*name, neighbor.ip, neighbor.mac);
              !res) {
            return res;
          }
        }
      }
      if (auto it = previousNeighbors.find(*name);
          it != previousNeighbors.end()) {
        for (const auto &neighbor : it->second) {
          if (!contains(*desiredNeighbors, neighbor)) {
            if (auto res = neighbors->remove(*name, neighbor.ip);
                !res && res.error().code != ESRCH &&
                res.error().code != ENOENT) {
              return res;
            }
          }
        }
      }
    }

    if (forcedFib) {
      if (auto res = handle.setFib(static_cast<std::uint32_t>(*forcedFib));
          !res) {
        return res;
      }
    } else if (auto networkInstance =
                   yang::value(iface, "bind-ni-name", "ietf-network-instance")) {
      const auto it = fibs.find(*networkInstance);
      if (it == fibs.end()) {
        return fail("interface " + *name +
                    " references unknown or disabled network instance " + *networkInstance);
      }
      if (auto res = handle.setFib(it->second); !res) {
        return res;
      }
    } else {
      if (auto res = handle.setFib(0); !res) {
        return res;
      }
    }

    if (ipv6Enabled || acceptRtadv || noDad) {
      auto flags = handle.nd6Flags();
      if (!flags) {
        return fail("interface " + *name + ": " + flags.error().message);
      }
      if (ipv6Enabled) {
        flags->ifDisabled = !*ipv6Enabled;
      }
      if (acceptRtadv) {
        flags->acceptRtadv = *acceptRtadv;
      }
      if (noDad) {
        flags->noDad = *noDad;
      }
      if (auto res = handle.setNd6Flags(*flags); !res) {
        return res;
      }
    }

    const auto enabled = yang::boolean(iface, "enabled", "ietf-interfaces").value_or(true);
    if (auto res = handle.setEnabled(enabled); !res) {
      return res;
    }
    return {};
  };

  if (auto interfaces =
          yang::subtree(candidate, "/ietf-interfaces:interfaces")) {
    for (auto iface :
         yang::children(*interfaces, "interface", "ietf-interfaces")) {
      auto res = configure(iface, std::nullopt);
      if (!res) {
        return res;
      }
    }
  }

  // Mounted interfaces below a network instance are bound to that
  // instance's FIB.
  if (auto instances = yang::subtree(
          candidate, "/ietf-network-instance:network-instances")) {
    for (auto instance : yang::children(*instances, "network-instance",
                                        "ietf-network-instance")) {
      if (!localyang::instanceEnabled(instance)) {
        continue; // disabled instance: mounted config is not applied
      }
      int fib = 0;
      if (auto name = yang::value(instance, "name", "ietf-network-instance")) {
        const auto it = fibs.find(*name);
        if (it != fibs.end()) {
          fib = static_cast<int>(it->second);
        }
      }
      for (const char* rootName : {"vrf-root", "vsi-root", "vv-root"}) {
        auto rootNode = yang::child(instance, rootName, "ietf-network-instance");
        if (!rootNode) {
          continue;
        }
        auto mounted = yang::child(*rootNode, "interfaces", "ietf-interfaces");
        if (!mounted) {
          continue;
        }
        for (auto iface :
             yang::children(*mounted, "interface", "ietf-interfaces")) {
          auto res = configure(iface, fib, rootName);
          if (!res) {
            return res;
          }
        }
      }
    }
  }

  // Remove configured addresses/neighbors for interfaces removed from config.
  const auto previous = interfaceEntries(running);
  const auto current = interfaceEntries(candidate);
  for (const auto &[name, entry] : previous) {
    if (current.contains(name)) {
      continue;
    }
    if (auto managed = localyang::boolean(entry, "managed");
        managed && !*managed) {
      continue;
    }
    if (!kernel::Interface::exists(name)) {
      continue;
    }
    kernel::Interface handle(name);
    if (auto it = previousAddresses.find(name); it != previousAddresses.end()) {
      for (const auto &address : it->second) {
        if (auto res = handle.removeAddress(address);
            !res && res.error().code != EADDRNOTAVAIL &&
            res.error().code != ENOENT) {
          return res;
        }
      }
    }
    if (auto it = previousNeighbors.find(name); it != previousNeighbors.end()) {
      auto neighbors = kernel::NeighborSocket::open();
      if (!neighbors) {
        return fail(neighbors.error().message);
      }
      for (const auto &neighbor : it->second) {
        if (auto res = neighbors->remove(name, neighbor.ip);
            !res && res.error().code != ESRCH && res.error().code != ENOENT) {
          return res;
        }
      }
    }
  }

  // Destroy clone interfaces that stelleri created from a previous
  // configuration and that are no longer present.
  for (const auto &[name, entry] : previous) {
    if (current.contains(name)) {
      continue;
    }
    if (auto managed = localyang::boolean(entry, "managed");
        managed && !*managed) {
      continue;
    }
    if (!localyang::value(entry, "clone-type")) {
      continue;
    }
    if (kernel::Interface::exists(name)) {
      if (auto res = kernel::Interface(name).destroy();
          !res && res.error().code != ENOENT) {
        return res;
      }
    }
  }
  return {};
}

Result<>
InterfacesPlugin::provideOperational(std::optional<libyang::DataNode> &root,
                                     libyang::Context &) {
  if (!root) {
    return {};
  }

  // Dynamic neighbor cache, grouped by interface, for the ietf-ip
  // neighbor operational entries (origin/state/is-router).
  std::map<std::string, std::vector<kernel::NeighborEntry>> neighborsByIface;
  if (auto socket = kernel::NeighborSocket::open()) {
    if (auto entries = socket->list()) {
      for (auto& entry : *entries) {
        neighborsByIface[entry.interface].push_back(std::move(entry));
      }
    }
  }

  auto formatMac = [](const std::array<std::uint8_t, 6>& mac) {
    char buffer[18] = {};
    std::snprintf(buffer, sizeof(buffer), "%02x:%02x:%02x:%02x:%02x:%02x",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return std::string(buffer);
  };

  // One fill function for configured, mounted and unmanaged interfaces
  // so mounted entries have full parity. Broadcast packet counters are
  // not exposed by FreeBSD if_data, so in/out-broadcast-pkts are left
  // absent rather than fabricated.
  auto fill = [&](libyang::DataNode iface, const kernel::InterfaceState& state) {
    const std::string& name = state.name;
    auto add = [&iface](const std::string& path, const std::string& value) {
      iface.newPath(path, value, libyang::CreationOptions::Update);
    };
    add("ietf-interfaces:admin-status", (state.flags & IFF_UP) ? "up" : "down");
    const char* status = "down";
    if (state.flags & IFF_UP) {
      status = (state.flags & IFF_RUNNING) ? "up" : "lower-layer-down";
    }
    add("ietf-interfaces:oper-status", status);
    if (state.lastChange != 0) {
      add("ietf-interfaces:last-change", formatTime(state.lastChange));
    }
    if (state.ifIndex != 0) {
      add("ietf-interfaces:if-index", std::to_string(state.ifIndex));
    }
    if (!state.physAddress.empty()) {
      add("ietf-interfaces:phys-address", state.physAddress);
    }
    if (state.speed != 0) {
      add("ietf-interfaces:speed", std::to_string(state.speed));
    }
    // Lower-layer interfaces for the clone kinds that have them.
    kernel::Interface handle(name);
    const std::string driver = kernel::stelleriIfType(name);
    std::vector<std::string> lower;
    if (driver == "bridge") {
      if (auto members = handle.bridgeMembers()) {
        lower = *members;
      }
    } else if (driver == "lagg") {
      if (auto ports = handle.laggPorts()) {
        lower = *ports;
      }
    }
    for (const auto& member : lower) {
      add("ietf-interfaces:lower-layer-if", member);
    }
    if (auto media = handle.getMedia()) {
      localyang::add(iface, "media-state/current", kernel::mediaName(media->current), true);
      localyang::add(iface, "media-state/active", kernel::mediaName(media->active), true);
      localyang::add(iface, "media-state/active-now",
          media->activeNow() ? "true" : "false", true);
      for (const auto word : media->supported) {
        localyang::add(iface, "media-state/supported", kernel::mediaName(word));
      }
    }
    if (auto caps = handle.getCapabilities()) {
      for (const auto& cap : kernel::capabilityNames(caps->enabled)) {
        localyang::add(iface, "capability-state/enabled", cap);
      }
      for (const auto& cap : kernel::capabilityNames(caps->supported)) {
        localyang::add(iface, "capability-state/supported", cap);
      }
    }
    const auto& counters = state.counters;
    add("ietf-interfaces:statistics/discontinuity-time",
        formatTime(counters.discontinuityTime));
    add("ietf-interfaces:statistics/in-octets", std::to_string(counters.inOctets));
    add("ietf-interfaces:statistics/in-unicast-pkts", std::to_string(counters.inPackets));
    add("ietf-interfaces:statistics/in-multicast-pkts", std::to_string(counters.inMulticast));
    add("ietf-interfaces:statistics/in-discards", std::to_string(counters.inDrops));
    add("ietf-interfaces:statistics/in-errors", std::to_string(counters.inErrors));
    add("ietf-interfaces:statistics/in-unknown-protos", std::to_string(counters.unknownProtocols));
    add("ietf-interfaces:statistics/out-octets", std::to_string(counters.outOctets));
    add("ietf-interfaces:statistics/out-unicast-pkts", std::to_string(counters.outPackets));
    add("ietf-interfaces:statistics/out-multicast-pkts", std::to_string(counters.outMulticast));
    add("ietf-interfaces:statistics/out-discards", std::to_string(counters.outDrops));
    add("ietf-interfaces:statistics/out-errors", std::to_string(counters.outErrors));
    // Kernel addresses with origin/status.
    for (const auto& info : state.addressInfo) {
      char ip[INET6_ADDRSTRLEN] = {};
      ::inet_ntop(info.address.family, info.address.bytes.data(), ip, sizeof(ip));
      const std::string family = info.address.family == AF_INET ? "ipv4" : "ipv6";
      const std::string base = "ietf-ip:" + family + "/address[ip='" + ip + "']";
      add(base + "/prefix-length", std::to_string(info.address.prefixLength));
      add(base + "/origin", info.origin);
      if (info.address.family == AF_INET6) {
        add(base + "/status", info.status);
      }
    }
    // Neighbor cache entries for this interface.
    if (auto it = neighborsByIface.find(name); it != neighborsByIface.end()) {
      for (const auto& entry : it->second) {
        char ip[INET6_ADDRSTRLEN] = {};
        ::inet_ntop(entry.ip.family, entry.ip.bytes.data(), ip, sizeof(ip));
        const std::string family = entry.ip.family == AF_INET ? "ipv4" : "ipv6";
        const std::string base = "ietf-ip:" + family + "/neighbor[ip='" + ip + "']";
        if (entry.hasMac) {
          add(base + "/link-layer-address", formatMac(entry.mac));
        }
        add(base + "/origin", entry.permanent ? "static" : "dynamic");
        if (entry.ip.family == AF_INET6) {
          add(base + "/is-router", entry.isRouter ? "true" : "false");
          if (auto stateName = kernel::neighborStateName(entry.state, entry.hasMac)) {
            add(base + "/state", *stateName);
          }
        }
      }
    }
  };

  std::vector<std::string> configured;
  auto fillContainer = [&](const libyang::DataNode& container) {
    for (auto iface : yang::children(container, "interface", "ietf-interfaces")) {
      auto name = yang::value(iface, "name", "ietf-interfaces");
      if (!name) {
        continue;
      }
      if (std::find(configured.begin(), configured.end(), *name) == configured.end()) {
        configured.push_back(*name);
      }
      if (auto state = kernel::Interface::get(*name)) {
        fill(iface, *state);
      }
    }
  };

  if (auto interfaces = yang::subtree(root, "/ietf-interfaces:interfaces")) {
    fillContainer(*interfaces);
  }
  if (auto instances = yang::subtree(root, "/ietf-network-instance:network-instances")) {
    for (auto instance : yang::children(*instances, "network-instance",
                                        "ietf-network-instance")) {
      for (const auto& mountedRoot : localyang::mountedRoots(instance)) {
        if (auto mounted = yang::child(mountedRoot.node, "interfaces",
                                       "ietf-interfaces")) {
          fillContainer(*mounted);
        }
      }
    }
  }

  // Kernel interfaces that are not configured: unmanaged, with the
  // real type (stelleri-if-type identity for epair/tap/tun/gif, else
  // the iana-if-type identity for the kernel ifi_type; never guessed).
  auto kernelInterfaces = kernel::Interface::list();
  if (!kernelInterfaces) {
    return {};
  }
  for (const auto& state : *kernelInterfaces) {
    if (std::find(configured.begin(), configured.end(), state.name)
        != configured.end()) {
      continue;
    }
    const std::string base =
        "/ietf-interfaces:interfaces/interface[name='" + state.name + "']";
    const std::string driver = kernel::stelleriIfType(state.name);
    std::string type;
    if (driver == "epair" || driver == "tap" || driver == "tun"
        || driver == "gif") {
      type = "stelleri-if-type:" + driver;
    } else {
      type = "iana-if-type:" + kernel::ianaIfType(state.ifType);
    }
    auto node = root->newPath(base + "/type", type,
        libyang::CreationOptions::Update);
    if (!node) {
      continue;
    }
    // Walk back to the interface list entry.
    auto iface = *node;
    while (iface.parent()
        && iface.schema().name() != "interface") {
      iface = *iface.parent();
    }
    fill(iface, state);
    localyang::add(iface, "managed", "false", true);
  }
  return {};
}

} // namespace stelleri
