#pragma once

#include "core/YangUtils.hpp"
#include "plugins/LocalYang.hpp"

#include <cstdint>
#include <limits>
#include <map>
#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri {

struct NetworkInstanceInfo {
    std::string name;
    bool enabled = true;
    std::uint32_t fib = 0;
    std::optional<std::uint16_t> firewallSet;
    std::string rootName; // vrf-root/vsi-root/vv-root/fib-root, empty if none
};

/// All configured network instances. Disabled instances are included with
/// enabled=false so callers can distinguish "disabled" from "unknown" and
/// refuse/skip deliberately instead of falling back to FIB 0.
inline std::vector<NetworkInstanceInfo> networkInstances(
    const std::optional<libyang::DataNode>& tree)
{
    std::vector<NetworkInstanceInfo> result;
    auto instances = yang::subtree(tree, "/ietf-network-instance:network-instances");
    if (!instances) {
        return result;
    }
    for (auto instance : yang::children(*instances, "network-instance", "ietf-network-instance")) {
        auto name = yang::value(instance, "name", "ietf-network-instance");
        if (!name) {
            continue;
        }
        NetworkInstanceInfo info;
        info.name = *name;
        info.enabled = localyang::instanceEnabled(instance);
        info.fib = localyang::u32(instance, "fib").value_or(0);
        info.firewallSet = localyang::u16(instance, "firewall-set");
        for (const auto& root : localyang::mountedRoots(instance)) {
            info.rootName = root.rootName;
        }
        if (info.rootName.empty() && localyang::child(instance, "fib-root")) {
            info.rootName = "fib-root";
        }
        result.push_back(std::move(info));
    }
    return result;
}

inline std::optional<NetworkInstanceInfo> findNetworkInstance(
    const std::optional<libyang::DataNode>& tree, const std::string& name)
{
    for (auto& info : networkInstances(tree)) {
        if (info.name == name) {
            return info;
        }
    }
    return std::nullopt;
}

/// Map of enabled network-instance name to the FIB configured for it.
/// Instances whose FIB does not fit in int are omitted (callers that need
/// to distinguish that from "unknown" use networkInstances()).
inline std::map<std::string, std::uint32_t> networkInstanceFibs(const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, std::uint32_t> result;
    for (const auto& info : networkInstances(tree)) {
        if (!info.enabled) {
            continue;
        }
        if (info.fib > static_cast<std::uint32_t>(std::numeric_limits<int>::max())) {
            continue;
        }
        result[info.name] = info.fib;
    }
    return result;
}

} // namespace stelleri
