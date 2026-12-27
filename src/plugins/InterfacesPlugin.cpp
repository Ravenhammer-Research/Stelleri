#include "plugins/InterfacesPlugin.hpp"

#include "core/YangUtils.hpp"
#include "kernel/Interface.hpp"
#include "kernel/Neighbor.hpp"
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

std::vector<kernel::Address>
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
        continue;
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
        continue;
      }
      if (auto parsed = parseAddress(*ip, *prefix)) {
        result.push_back(*parsed);
      }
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
      const auto configured = interfaceAddresses(iface);
      addresses.insert(addresses.end(), configured.begin(), configured.end());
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
  const auto previousNeighbors = configuredNeighbors(running);

  auto configure = [&](const libyang::DataNode &iface,
                       std::optional<int> forcedFib) -> Result<> {
    auto name = yang::value(iface, "name", "ietf-interfaces");
    if (!name) {
      return {};
    }
    if (auto managed = yang::boolean(iface, "managed", "stelleri");
        managed && !*managed) {
      return {};
    }
    if (yang::value(iface, "link-up-down-trap-enable", "ietf-interfaces")) {
      return fail("interface " + *name + ": link-up-down-trap-enable is not supported");
    }
    std::optional<std::uint32_t> desiredMtu;
    if (auto ipv4 = yang::child(iface, "ipv4", "ietf-ip")) {
      if (yang::value(*ipv4, "enabled", "ietf-ip") || yang::value(*ipv4, "forwarding", "ietf-ip")) {
        return fail("interface " + *name + ": ietf-ip ipv4 enabled/forwarding is not supported");
      }
      if (auto mtu = yang::u16(*ipv4, "mtu", "ietf-ip")) {
        desiredMtu = *mtu;
      }
    }
    if (auto ipv6 = yang::child(iface, "ipv6", "ietf-ip")) {
      if (yang::value(*ipv6, "enabled", "ietf-ip") || yang::value(*ipv6, "forwarding", "ietf-ip") ||
          yang::value(*ipv6, "dup-addr-detect-transmits", "ietf-ip")) {
        return fail("interface " + *name + ": ietf-ip ipv6 enabled/forwarding/dup-addr-detect-transmits is not supported");
      }
      auto autoconf = yang::child(*ipv6, "autoconf", "ietf-ip");
      if (autoconf) {
        if (yang::value(*autoconf, "create-global-addresses", "ietf-ip") ||
            yang::value(*autoconf, "create-temporary-addresses", "ietf-ip") ||
            yang::value(*autoconf, "temporary-valid-lifetime", "ietf-ip") ||
            yang::value(*autoconf, "temporary-preferred-lifetime", "ietf-ip")) {
          return fail("interface " + *name + ": ietf-ip ipv6 autoconf is not supported");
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
    auto state = kernel::Interface::get(*name);
    if (!state) {
      auto cloneType = yang::value(iface, "clone-type", "stelleri");
      if (!cloneType) {
        if (auto ifType = yang::value(iface, "type", "ietf-interfaces")) {
          const auto t = yang::identitySuffix(*ifType);
          if (t == "l2vlan") {
            cloneType = "vlan";
          } else if (t == "ieee8023adLag") {
            cloneType = "lagg";
          } else if (t == "ieee8021dBridge" || t == "bridge") {
            cloneType = "bridge";
          } else if (t == "softwareLoopback") {
            cloneType = "lo";
          } else if (t == "other" || t == "propVirtual") {
            // No single driver mapping; require explicit clone-type.
          } else if (t == "ethernetCsmacd" || t == "ieee80211") {
            // Physical interfaces are not cloned.
          } else {
            // Best-effort: use the IANA identity name as the FreeBSD clone driver.
            cloneType = t;
          }
        }
      }
      if (!cloneType) {
        return fail("interface " + *name +
                    " does not exist and has no stelleri:clone-type (or mappable ietf-interfaces:type)");
      }
      const auto createName = cloneCreateName(*cloneType, *name);
      if (auto res = kernel::Interface::create(createName);
          !res && res.error().code != EEXIST) {
        return res;
      }
      state = kernel::Interface::get(*name);
      if (!state) {
        return fail("created clone interface " + createName + " but " + *name +
                    " did not appear");
      }
    }

    if (auto ifType = yang::value(iface, "type", "ietf-interfaces")) {
      const auto t = yang::identitySuffix(*ifType);
      const auto cloneType = yang::value(iface, "clone-type", "stelleri");
      if (cloneType && *cloneType == "vlan" && t != "l2vlan") {
        return fail("interface " + *name + ": ietf-interfaces type '" + t + "' conflicts with vlan clone-type");
      }
      if (cloneType && (*cloneType == "bridge") && t != "bridge" && t != "ieee8021dBridge") {
        return fail("interface " + *name + ": ietf-interfaces type '" + t + "' conflicts with bridge clone-type");
      }
      if (cloneType && *cloneType == "lagg" && t != "ieee8023adLag") {
        return fail("interface " + *name + ": ietf-interfaces type '" + t + "' conflicts with lagg clone-type");
      }
    }

    if (yang::value(iface, "clone-type", "stelleri").value_or("") == "vlan") {
      const auto parent = yang::value(iface, "parent-interface", "stelleri");
      const auto tag = yang::u16(iface, "vlan-id", "stelleri");
      if (!parent || !tag) {
        return fail("VLAN interface " + *name +
                    " needs parent-interface and vlan-id");
      }
      if (auto res = handle.setVlan(*parent, *tag); !res) {
        return res;
      }
    }

    if (desiredMtu) {
      if (auto res = handle.setMtu(*desiredMtu); !res) {
        return res;
      }
    }
    const auto description = yang::value(iface, "description", "ietf-interfaces").value_or("");
    if (auto res = handle.setDescription(description); !res) {
      return res;
    }

    const auto mediaOptions = yang::values(iface, "media-options", "stelleri");
    const auto media = yang::value(iface, "media", "stelleri");
    if (auto currentMedia = handle.getMedia()) {
      const auto desiredSubtype = media ? media : std::optional<std::string>("autoselect");
      const auto desiredOptions = (!media && mediaOptions.empty()) ? std::vector<std::string>{} : mediaOptions;
      auto desired =
          kernel::composeMedia(currentMedia->current, desiredSubtype, desiredOptions);
      if (!desired) {
        return fail("interface " + *name + ": " + desired.error().message);
      }
      if (*desired != currentMedia->current) {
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
        yang::values(iface, "capabilities", "stelleri");
    if (!capabilityChanges.empty()) {
      auto caps = handle.getCapabilities();
      if (!caps) {
        return fail("interface " + *name + ": " + caps.error().message);
      }
      auto desired = kernel::applyCapabilityChanges(
          caps->enabled, caps->supported, capabilityChanges);
      if (!desired) {
        return fail("interface " + *name + ": " + desired.error().message);
      }
      if (auto res = handle.setCapabilities(*desired); !res) {
        return res;
      }
    }


    const auto desired = interfaceAddresses(iface);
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
                    " references unknown network instance " + *networkInstance);
      }
      if (auto res = handle.setFib(it->second); !res) {
        return res;
      }
    } else {
      if (auto res = handle.setFib(0); !res) {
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
          auto res = configure(iface, fib);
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
    if (auto managed = yang::boolean(entry, "managed", "stelleri");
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
    if (auto managed = yang::boolean(entry, "managed", "stelleri");
        managed && !*managed) {
      continue;
    }
    if (!yang::value(entry, "clone-type", "stelleri")) {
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

  std::vector<std::string> configured;
  if (auto interfaces = yang::subtree(root, "/ietf-interfaces:interfaces")) {
    for (auto iface :
         yang::children(*interfaces, "interface", "ietf-interfaces")) {
      auto name = yang::value(iface, "name", "ietf-interfaces");
      if (!name) {
        continue;
      }
      configured.push_back(*name);
      auto state = kernel::Interface::get(*name);
      if (!state) {
        continue;
      }

      if (!yang::child(iface, "admin-status", "ietf-interfaces")) {
        iface.newPath("ietf-interfaces:admin-status",
                      (state->flags & IFF_UP) ? "up" : "down");
      }
      if (!yang::child(iface, "oper-status", "ietf-interfaces")) {
        const char *status = "down";
        if (state->flags & IFF_UP) {
          status = (state->flags & IFF_RUNNING) ? "up" : "lower-layer-down";
        }
        iface.newPath("ietf-interfaces:oper-status", status);
      }

      if (!yang::child(iface, "if-index", "ietf-interfaces") &&
          state->ifIndex != 0) {
        iface.newPath("ietf-interfaces:if-index",
                      std::to_string(state->ifIndex));
      }
      if (!yang::child(iface, "phys-address", "ietf-interfaces") &&
          !state->physAddress.empty()) {
        iface.newPath("ietf-interfaces:phys-address", state->physAddress);
      }
      if (!yang::child(iface, "speed", "ietf-interfaces") &&
          state->speed != 0) {
        iface.newPath("ietf-interfaces:speed", std::to_string(state->speed));
      }

      if (!yang::child(iface, "media-state", "stelleri")) {
        if (auto media = kernel::Interface(*name).getMedia(); media) {
          iface.newPath("stelleri:media-state/current",
                        kernel::mediaName(media->current));
          iface.newPath("stelleri:media-state/active",
                        kernel::mediaName(media->active));
          iface.newPath("stelleri:media-state/active-now",
                        media->activeNow() ? "true" : "false");
          for (const auto word : media->supported) {
            iface.newPath("stelleri:media-state/supported",
                          kernel::mediaName(word));
          }
        }
      }
      if (!yang::child(iface, "capability-state", "stelleri")) {
        if (auto caps = kernel::Interface(*name).getCapabilities(); caps) {
          for (const auto &cap : kernel::capabilityNames(caps->enabled)) {
            iface.newPath("stelleri:capability-state/enabled", cap);
          }
          for (const auto &cap : kernel::capabilityNames(caps->supported)) {
            iface.newPath("stelleri:capability-state/supported", cap);
          }
        }
      }
      if (!yang::child(iface, "statistics", "ietf-interfaces")) {
        const auto &counters = state->counters;
        iface.newPath("ietf-interfaces:statistics/discontinuity-time",
                      formatTime(counters.discontinuityTime));
        iface.newPath("ietf-interfaces:statistics/in-octets",
                      std::to_string(counters.inOctets));
        iface.newPath("ietf-interfaces:statistics/in-unicast-pkts",
                      std::to_string(counters.inPackets));
        iface.newPath("ietf-interfaces:statistics/in-multicast-pkts",
                      std::to_string(counters.inMulticast));
        iface.newPath("ietf-interfaces:statistics/in-discards",
                      std::to_string(counters.inDrops));
        iface.newPath("ietf-interfaces:statistics/in-errors",
                      std::to_string(counters.inErrors));
        iface.newPath("ietf-interfaces:statistics/in-unknown-protos",
                      std::to_string(counters.unknownProtocols));
        iface.newPath("ietf-interfaces:statistics/out-octets",
                      std::to_string(counters.outOctets));
        iface.newPath("ietf-interfaces:statistics/out-unicast-pkts",
                      std::to_string(counters.outPackets));
        iface.newPath("ietf-interfaces:statistics/out-multicast-pkts",
                      std::to_string(counters.outMulticast));
        iface.newPath("ietf-interfaces:statistics/out-discards",
                      std::to_string(counters.outDrops));
        iface.newPath("ietf-interfaces:statistics/out-errors",
                      std::to_string(counters.outErrors));
      }

      // The kernel is the source of truth for the addresses in use: the
      // configuration may not list them (e.g. an interface managed only for
      // its description).
      for (const auto &address : state->addresses) {
        char ip[INET6_ADDRSTRLEN] = {};
        ::inet_ntop(address.family, address.bytes.data(), ip, sizeof(ip));
        const std::string family = address.family == AF_INET ? "ipv4" : "ipv6";
        iface.newPath(
            "ietf-ip:" + family + "/address[ip='" + ip + "']/prefix-length",
            std::to_string(address.prefixLength), libyang::CreationOptions::Update);
      }
    }
  }

  // Fill mounted interfaces and include their names so they are not duplicated as unmanaged.
  if (auto instances = yang::subtree(root, "/ietf-network-instance:network-instances")) {
    for (auto instance : yang::children(*instances, "network-instance", "ietf-network-instance")) {
      for (const char* rootName : {"vrf-root", "vsi-root", "vv-root"}) {
        auto rootNode = yang::child(instance, rootName, "ietf-network-instance");
        if (!rootNode) continue;
        auto mounted = yang::child(*rootNode, "interfaces", "ietf-interfaces");
        if (!mounted) continue;
        for (auto iface : yang::children(*mounted, "interface", "ietf-interfaces")) {
          auto name = yang::value(iface, "name", "ietf-interfaces");
          if (!name) continue;
          if (std::find(configured.begin(), configured.end(), *name) == configured.end()) {
            configured.push_back(*name);
          }
          auto state = kernel::Interface::get(*name);
          if (!state) continue;
          if (!yang::child(iface, "admin-status", "ietf-interfaces")) {
            iface.newPath("ietf-interfaces:admin-status", (state->flags & IFF_UP) ? "up" : "down");
          }
          if (!yang::child(iface, "oper-status", "ietf-interfaces")) {
            const char *status = "down";
            if (state->flags & IFF_UP) status = (state->flags & IFF_RUNNING) ? "up" : "lower-layer-down";
            iface.newPath("ietf-interfaces:oper-status", status);
          }
          if (!yang::child(iface, "if-index", "ietf-interfaces") && state->ifIndex != 0) {
            iface.newPath("ietf-interfaces:if-index", std::to_string(state->ifIndex));
          }
          if (!yang::child(iface, "phys-address", "ietf-interfaces") && !state->physAddress.empty()) {
            iface.newPath("ietf-interfaces:phys-address", state->physAddress);
          }
          if (!yang::child(iface, "speed", "ietf-interfaces") && state->speed != 0) {
            iface.newPath("ietf-interfaces:speed", std::to_string(state->speed));
          }
        }
      }
    }
  }

  // Interfaces that exist in the kernel but are not configured: report them
  // as unmanaged so operational data reflects the whole system. The leading
  // '/' creates the interfaces container as a new top-level sibling when the
  // configuration does not have one.
  auto kernelInterfaces = kernel::Interface::list();
  if (!kernelInterfaces) {
    return {};
  }
  for (const auto &state : *kernelInterfaces) {
    if (std::find(configured.begin(), configured.end(), state.name) !=
        configured.end()) {
      continue;
    }
    const std::string base =
        "/ietf-interfaces:interfaces/interface[name='" + state.name + "']";
    // Update: an operational entry from an earlier boot may already exist and
    // newPath() never overwrites existing nodes.
    const auto add = [&root, &base](const std::string& path, const std::string& value) {
      root->newPath(base + path, value, libyang::CreationOptions::Update);
    };
    // type is mandatory, so the list entry is created together with it.
    const char* ifType = "iana-if-type:other";
    switch (state.ifType) {
    case IFT_LOOP: ifType = "iana-if-type:softwareLoopback"; break;
    case IFT_ETHER: ifType = "iana-if-type:ethernetCsmacd"; break;
    case IFT_BRIDGE: ifType = "iana-if-type:bridge"; break;
    case IFT_L2VLAN: ifType = "iana-if-type:l2vlan"; break;
    case IFT_GIF: ifType = "iana-if-type:tunnel"; break;
    case IFT_WIREGUARD: ifType = "iana-if-type:tunnel"; break;
    default:
        if ((state.flags & IFF_LOOPBACK) != 0) {
            ifType = "iana-if-type:softwareLoopback";
        } else if ((state.flags & IFF_POINTOPOINT) != 0) {
            ifType = "iana-if-type:tunnel";
        } else {
            ifType = "iana-if-type:ethernetCsmacd";
        }
        break;
    }
    if (!root->newPath(base + "/type", ifType)) {
      continue;
    }
    add("/admin-status", (state.flags & IFF_UP) != 0 ? "up" : "down");
    const char *status = "down";
    if ((state.flags & IFF_UP) != 0) {
      status = (state.flags & IFF_RUNNING) != 0 ? "up" : "lower-layer-down";
    }
    add("/oper-status", status);
    if (state.ifIndex != 0) {
      add("/if-index", std::to_string(state.ifIndex));
    }
    if (!state.physAddress.empty()) {
      add("/phys-address", state.physAddress);
    }
    if (state.speed != 0) {
      add("/speed", std::to_string(state.speed));
    }
    if (auto media = kernel::Interface(state.name).getMedia(); media) {
      add("/stelleri:media-state/current", kernel::mediaName(media->current));
      add("/stelleri:media-state/active", kernel::mediaName(media->active));
      for (const auto word : media->supported) {
        add("/stelleri:media-state/supported", kernel::mediaName(word));
      }
    }
    if (auto caps = kernel::Interface(state.name).getCapabilities(); caps) {
      for (const auto& cap : kernel::capabilityNames(caps->enabled)) {
        add("/stelleri:capability-state/enabled", cap);
      }
      for (const auto& cap : kernel::capabilityNames(caps->supported)) {
        add("/stelleri:capability-state/supported", cap);
      }
    }
    const auto& counters = state.counters;
    add("/ietf-interfaces:statistics/discontinuity-time", formatTime(counters.discontinuityTime));
    add("/ietf-interfaces:statistics/in-octets", std::to_string(counters.inOctets));
    add("/ietf-interfaces:statistics/out-octets", std::to_string(counters.outOctets));
    add("/ietf-interfaces:statistics/in-unicast-pkts", std::to_string(counters.inPackets));
    add("/ietf-interfaces:statistics/out-unicast-pkts", std::to_string(counters.outPackets));
    add("/ietf-interfaces:statistics/in-errors", std::to_string(counters.inErrors));
    add("/ietf-interfaces:statistics/out-errors", std::to_string(counters.outErrors));
    add("/ietf-interfaces:statistics/in-discards", std::to_string(counters.inDrops));
    add("/ietf-interfaces:statistics/out-discards", std::to_string(counters.outDrops));
    add("/ietf-interfaces:statistics/in-unknown-protos", std::to_string(counters.unknownProtocols));
    add("/ietf-interfaces:statistics/in-multicast-pkts", std::to_string(counters.inMulticast));
    add("/ietf-interfaces:statistics/out-multicast-pkts", std::to_string(counters.outMulticast));
    for (const auto& address : state.addresses) {
      char ip[INET6_ADDRSTRLEN] = {};
      ::inet_ntop(address.family, address.bytes.data(), ip, sizeof(ip));
      const std::string family = address.family == AF_INET ? "ipv4" : "ipv6";
      add("/ietf-ip:" + family + "/address[ip='" + ip + "']/prefix-length",
          std::to_string(address.prefixLength));
    }
    add("/stelleri:managed", "false");
  }
  return {};
}

} // namespace stelleri
