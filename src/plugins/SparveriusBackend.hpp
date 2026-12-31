#pragma once

#include "core/Error.hpp"
#include "core/YangUtils.hpp"
#include "kernel/Sparverius.hpp"

#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>

#include <filesystem>
#include <format>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace stelleri::sparverius_plugin {

/// Injectable sparverius IPC backend shared by the jail, VM and
/// ZFS plugins, so unit tests never need a socket or a
/// supervisor. The default talks to the daemon's
/// --sparverius-socket path; unset refuses plainly (see
/// kernel/Sparverius.hpp for the ownership split).
struct Backend {
    std::function<Result<kernel::SparveriusReply>(
        const kernel::SparveriusRequest&)>
        request;
    std::function<bool()> socketPresent;

    Backend() = default;
    Backend(std::optional<std::filesystem::path> socketPath)
    {
        request = [socketPath](const kernel::SparveriusRequest& req) {
            return kernel::sparveriusRequest(socketPath, req);
        };
        socketPresent = [socketPath] {
            return kernel::sparveriusSocketPresent(socketPath);
        };
    }
};

/// Flatten one config entry (a jail, a VM, a pool) into IPC spec
/// fields: leaf -> dotted path, leaf-list -> path.<index>,
/// list entry -> path.<index>.<leaf>, container -> recurse.
/// Config-false state subtrees are skipped. The full spec rides
/// in every ENSURE request, so sparverius never needs a second
/// query to know the desired state, and adding a YANG leaf adds
/// it to the spec without new plumbing (sparverius ignores
/// unknown keys within protocol version 2 until it implements
/// them, and must say so via ERR unsupported for a key it cannot
/// honor rather than dropping it silently -- see
/// docs/sparverius-ipc.md).
inline void flattenInto(const libyang::DataNode& node,
    const std::string& prefix,
    std::vector<std::pair<std::string, std::string>>& fields,
    std::map<std::string, std::size_t>& counters)
{
    for (auto child : node.immediateChildren()) {
        const std::string name(child.schema().name());
        // Operational state and the mounted vnet tree are not
        // supervisor spec: state is readback, vnet-root is
        // applied in-jail by the vnet plugin.
        if (name == "state" || name == "vnet-root") {
            continue;
        }
        const std::string path = prefix.empty() ? name : std::format("{}.{}", prefix, name);
        if (child.isTerm()) {
            // Leaf-list entries share the leaf name; index the
            // repeats so order survives (exec argv, devices).
            const auto& schema = child.schema();
            const bool leafList = schema.nodeType()
                == libyang::NodeType::Leaflist;
            if (leafList) {
                const std::size_t index = counters[path]++;
                fields.emplace_back(std::format("{}.{}", path, index),
                    child.asTerm().valueStr());
            } else {
                fields.emplace_back(path, child.asTerm().valueStr());
            }
            continue;
        }
        if (child.schema().nodeType() == libyang::NodeType::List) {
            const std::size_t index = counters[path]++;
            flattenInto(child, std::format("{}.{}", path, index), fields,
                counters);
            continue;
        }
        flattenInto(child, path, fields, counters);
    }
}

inline std::vector<std::pair<std::string, std::string>> flattenSpec(
    const libyang::DataNode& entry)
{
    std::vector<std::pair<std::string, std::string>> fields;
    std::map<std::string, std::size_t> counters;
    flattenInto(entry, "", fields, counters);
    return fields;
}

/// Entries of one config list keyed by their key leaf value.
inline std::map<std::string, libyang::DataNode> entriesByKey(
    const std::optional<libyang::DataNode>& tree, const std::string& rootPath,
    const char* listName, const char* module, const char* keyLeaf = "name")
{
    std::map<std::string, libyang::DataNode> result;
    auto root = yang::subtree(tree, rootPath);
    if (!root) {
        return result;
    }
    for (auto entry : yang::children(*root, listName, module)) {
        if (auto key = yang::value(entry, keyLeaf, module)) {
            result.emplace(*key, entry);
        }
    }
    return result;
}

/// Create/update state leaves below `entry` from reply fields.
/// Only leaves named in `leaves` are taken, and only when the
/// reply carries them; a leaf the schema rejects (bad enum from
/// a newer sparverius) is skipped with the error recorded in
/// state/error by the caller, never fabricated.
inline void fillState(libyang::DataNode& entry, const char* stateName,
    const kernel::SparveriusReply& reply,
    const std::vector<std::string>& leaves)
{
    for (const auto& leaf : leaves) {
        if (auto value = reply.field(leaf)) {
            entry.newPath(std::format("{}/{}", stateName, leaf), *value,
                libyang::CreationOptions::Update);
        }
    }
}

/// Unlink an existing state container so stale state from the
/// running tree copy cannot survive into operational data.
inline void unlinkState(const libyang::DataNode& entry, const char* stateName,
    const char* module)
{
    for (auto child : yang::children(entry, stateName, module)) {
        child.unlink();
    }
}

/// Dependency-cycle check over depends leaf-lists. `dependsOf`
/// maps entry name to its dependency names; unknown names are
/// the caller's error to report (require-instance is false for
/// pre-provisioning, but a same-candidate cycle is never
/// meaningful).
inline Result<> checkDependsAcyclic(
    const std::map<std::string, std::vector<std::string>>& dependsOf,
    const std::string& what)
{
    std::map<std::string, int> mark; // 1 = in stack, 2 = done
    std::function<Result<>(const std::string&)> visit
        = [&](const std::string& name) -> Result<> {
        if (mark[name] == 2) {
            return {};
        }
        if (mark[name] == 1) {
            return fail(std::format("{} '{}': depends cycle through '{}'", what, name, name));
        }
        mark[name] = 1;
        const auto it = dependsOf.find(name);
        if (it != dependsOf.end()) {
            for (const auto& dep : it->second) {
                if (dependsOf.contains(dep)) {
                    if (auto res = visit(dep); !res) {
                        return res;
                    }
                }
            }
        }
        mark[name] = 2;
        return {};
    };
    for (const auto& [name, _] : dependsOf) {
        if (auto res = visit(name); !res) {
            return res;
        }
    }
    return {};
}

} // namespace stelleri::sparverius_plugin
