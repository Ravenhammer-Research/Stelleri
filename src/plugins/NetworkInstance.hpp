#pragma once

#include "core/YangUtils.hpp"

#include <cstdint>
#include <limits>
#include <map>

namespace stelleri {

/// Map of network-instance name to the FIB configured for it.
inline std::map<std::string, std::uint32_t> networkInstanceFibs(const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, std::uint32_t> result;
    auto instances = yang::subtree(tree, "/ietf-network-instance:network-instances");
    if (!instances) {
        return result;
    }
    for (auto instance : yang::children(*instances, "network-instance", "ietf-network-instance")) {
        auto name = yang::value(instance, "name", "ietf-network-instance");
        if (!name) {
            continue;
        }
        auto enabled = yang::boolean(instance, "enabled", "ietf-network-instance");
        if (enabled && !*enabled) {
            continue;
        }
        const auto fib = yang::u32(instance, "fib", "stelleri").value_or(0);
        if (fib > static_cast<std::uint32_t>(std::numeric_limits<int>::max())) {
            continue;
        }
        result[*name] = fib;
    }
    return result;
}

} // namespace stelleri
