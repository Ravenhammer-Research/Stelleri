#pragma once

#include "core/YangUtils.hpp"

#include <cstdint>
#include <map>

namespace netrepo {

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
        result[*name] = yang::u32(instance, "fib", "netrepo").value_or(0);
    }
    return result;
}

} // namespace netrepo
