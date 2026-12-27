#include "plugins/ZfsPlugin.hpp"

#include "core/YangUtils.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <map>
#include <set>
#include <utility>

namespace stelleri {
namespace {

constexpr const char* kModule = "stelleri-zfs";
constexpr const char* kRootPath = "/stelleri-zfs:zfs";

using Entries = std::map<std::string, libyang::DataNode>;

std::map<std::string, libyang::DataNode> subEntries(
    const libyang::DataNode& pool, const char* listName)
{
    std::map<std::string, libyang::DataNode> result;
    for (auto entry : yang::children(pool, listName, kModule)) {
        if (auto name = yang::value(entry, "name", kModule)) {
            result.emplace(*name, entry);
        }
    }
    return result;
}

bool destroyOnRemove(const libyang::DataNode& entry)
{
    return yang::boolean(entry, "destroy-on-remove", kModule)
        .value_or(false);
}

Result<> validatePool(const std::string& name,
    const libyang::DataNode& pool,
    const std::optional<libyang::DataNode>& previousPool)
{
    const bool create = yang::boolean(pool, "create", kModule).value_or(false);
    const auto vdevs = yang::children(pool, "vdev", kModule);
    if (create && vdevs.empty()) {
        return fail("zfs pool '" + name
            + "': create=true needs a vdev layout; stelleri will not "
              "guess which disks to overwrite");
    }
    for (auto vdev : vdevs) {
        const std::string type
            = yang::value(vdev, "type", kModule).value_or("");
        const auto devices = yang::values(vdev, "device", kModule);
        const std::size_t minimum = type == "mirror" || type == "raidz1"
            ? 2
            : type == "raidz2" ? 3 : type == "raidz3" ? 4 : 1;
        if (devices.size() < minimum) {
            return fail("zfs pool '" + name + "' vdev '"
                + yang::value(vdev, "name", kModule).value_or("") + "' ("
                + type + ") needs at least " + std::to_string(minimum)
                + " devices, has " + std::to_string(devices.size()));
        }
        std::set<std::string> seen;
        for (const auto& device : devices) {
            if (!seen.insert(device).second) {
                return fail("zfs pool '" + name + "': device '" + device
                    + "' is listed twice in one vdev");
            }
        }
    }
    if (previousPool) {
        // Topology of an existing pool is not an edit: compare
        // the vdev subtrees as flattened spec fields.
        const auto vdevSpec = [](const libyang::DataNode& entry) {
            std::vector<std::pair<std::string, std::string>> fields;
            for (const auto& field : sparverius_plugin::flattenSpec(entry)) {
                if (field.first.starts_with("vdev.")) {
                    fields.push_back(field);
                }
            }
            return fields;
        };
        if (vdevSpec(pool) != vdevSpec(*previousPool)
            && !vdevSpec(*previousPool).empty()) {
            return fail("zfs pool '" + name
                + "': changing the vdev layout of an existing pool is "
                  "not a configuration edit stelleri applies (pool "
                  "topology changes are explicit zpool add/attach "
                  "operations, not modeled); refusing rather than "
                  "silently ignoring the new layout");
        }
    }
    for (const auto& [datasetName, dataset] : subEntries(pool, "dataset")) {
        if (datasetName != name
            && !datasetName.starts_with(name + "/")) {
            return fail("zfs dataset '" + datasetName
                + "' is configured under pool '" + name
                + "' but its name does not start with that pool");
        }
        const std::string type
            = yang::value(dataset, "type", kModule).value_or("filesystem");
        if (type == "volume") {
            for (const char* leaf :
                {"mountpoint", "exec", "setuid", "recordsize-kib"}) {
                if (yang::value(dataset, leaf, kModule)) {
                    return fail("zfs dataset '" + datasetName
                        + "': " + leaf
                        + " does not apply to a volume");
                }
            }
        } else {
            for (const char* leaf : {"volsize-mib", "refreservation-mib"}) {
                if (yang::value(dataset, leaf, kModule)) {
                    return fail("zfs dataset '" + datasetName + "': " + leaf
                        + " applies only to a volume");
                }
            }
        }
        if (auto recordsize = yang::u32(dataset, "recordsize-kib", kModule)) {
            const std::uint32_t value = *recordsize;
            if (value == 0 || (value & (value - 1)) != 0) {
                return fail("zfs dataset '" + datasetName
                    + "': recordsize-kib " + std::to_string(value)
                    + " is not a power of two");
            }
        }
    }
    for (const auto& [snapshotName, snapshot] : subEntries(pool, "snapshot")) {
        [[maybe_unused]] const auto& snapshotEntry = snapshot;
        if (!snapshotName.starts_with(name + "/")
            && !snapshotName.starts_with(name + "@")) {
            return fail("zfs snapshot '" + snapshotName
                + "' is configured under pool '" + name
                + "' but its name does not start with that pool");
        }
    }
    return {};
}

} // namespace

ZfsPlugin::ZfsPlugin(Backend backend)
    : m_backend(std::move(backend))
{
}

std::vector<std::string> ZfsPlugin::roots() const
{
    return {kRootPath};
}

Result<> ZfsPlugin::apply(const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>& running)
{
    const Entries desired = sparverius_plugin::entriesByKey(candidate,
        kRootPath, "pool", kModule);
    const Entries previous = sparverius_plugin::entriesByKey(running,
        kRootPath, "pool", kModule);
    for (const auto& [name, pool] : desired) {
        std::optional<libyang::DataNode> before;
        if (auto it = previous.find(name); it != previous.end()) {
            before = it->second;
        }
        if (auto res = validatePool(name, pool, before); !res) {
            return res;
        }
    }
    if (desired.empty() && previous.empty()) {
        return {};
    }

    struct Operation {
        std::string verb;
        std::string what;
        std::vector<std::pair<std::string, std::string>> fields;
    };
    std::vector<Operation> operations;

    // Removed snapshots/datasets first (children before the pool
    // ensure that might recreate parents), with the destroy flag
    // from the entry being removed.
    for (const auto& [poolName, previousPool] : previous) {
        const auto desiredPool = desired.find(poolName);
        const auto desiredSnapshots = desiredPool == desired.end()
            ? std::map<std::string, libyang::DataNode>{}
            : subEntries(desiredPool->second, "snapshot");
        for (const auto& [snapshotName, snapshot]
            : subEntries(previousPool, "snapshot")) {
            if (!desiredSnapshots.contains(snapshotName)) {
                operations.push_back(Operation{"ZFS_SNAPSHOT_REMOVE",
                    snapshotName,
                    {{"name", snapshotName},
                        {"destroy",
                            destroyOnRemove(snapshot) ? "true" : "false"}}});
            }
        }
        const auto desiredDatasets = desiredPool == desired.end()
            ? std::map<std::string, libyang::DataNode>{}
            : subEntries(desiredPool->second, "dataset");
        for (const auto& [datasetName, dataset]
            : subEntries(previousPool, "dataset")) {
            if (!desiredDatasets.contains(datasetName)) {
                operations.push_back(Operation{"ZFS_DATASET_REMOVE",
                    datasetName,
                    {{"name", datasetName},
                        {"destroy",
                            destroyOnRemove(dataset) ? "true" : "false"}}});
            }
        }
    }
    for (const auto& [name, pool] : desired) {
        auto spec = sparverius_plugin::flattenSpec(pool);
        const auto before = previous.find(name);
        // One-shot rollback: only when the leaf value changed in
        // this commit. The explicit rollback.* fields tell
        // sparverius to act now; the spec leaf alone is inert.
        int rollbackIndex = 0;
        const auto previousDatasets = before == previous.end()
            ? std::map<std::string, libyang::DataNode>{}
            : subEntries(before->second, "dataset");
        for (const auto& [datasetName, dataset] : subEntries(pool, "dataset")) {
            const auto rollback
                = yang::value(dataset, "rollback-snapshot", kModule);
            if (!rollback) {
                continue;
            }
            std::optional<std::string> previousRollback;
            if (auto it = previousDatasets.find(datasetName);
                it != previousDatasets.end()) {
                previousRollback
                    = yang::value(it->second, "rollback-snapshot", kModule);
            }
            if (previousRollback != rollback) {
                const std::string prefix
                    = "rollback." + std::to_string(rollbackIndex++);
                spec.emplace_back(prefix + ".dataset", datasetName);
                spec.emplace_back(prefix + ".snapshot", *rollback);
            }
        }
        if (before != previous.end() && rollbackIndex == 0
            && sparverius_plugin::flattenSpec(before->second) == spec) {
            continue;
        }
        operations.push_back(
            Operation{"ZFS_POOL_ENSURE", name, std::move(spec)});
    }
    for (const auto& [name, pool] : previous) {
        if (!desired.contains(name)) {
            operations.push_back(Operation{"ZFS_POOL_REMOVE", name,
                {{"name", name},
                    {"destroy", destroyOnRemove(pool) ? "true" : "false"}}});
        }
    }
    if (operations.empty()) {
        return {};
    }
    if (!m_backend.socketPresent || !m_backend.socketPresent()) {
        return fail("ZFS lifecycle needs sparverius: its control socket "
                    "is absent, so stelleri cannot import, create or "
                    "destroy pools, datasets or snapshots (sparverius "
                    "owns pool import/mount sequencing; stelleri owns "
                    "the configuration and does not link libzfs). "
                    "Nothing was applied.");
    }
    for (const auto& operation : operations) {
        kernel::SparveriusRequest request;
        request.verb = operation.verb;
        request.fields = operation.fields;
        auto reply = m_backend.request(request);
        if (!reply) {
            return fail("zfs '" + operation.what + "': " + operation.verb
                + " failed: " + reply.error().message);
        }
    }
    return {};
}

Result<> ZfsPlugin::provideOperational(std::optional<libyang::DataNode>& root,
    libyang::Context& ctx)
{
    const Entries desired = sparverius_plugin::entriesByKey(root, kRootPath,
        "pool", kModule);
    if (desired.empty()) {
        return {};
    }
    try {
        auto zfs = yang::subtree(root, kRootPath);
        if (!zfs) {
            auto created = ctx.newPath(kRootPath);
            if (!root) {
                root = std::move(created);
            } else {
                root->mergeWithSiblings(std::move(created));
            }
            zfs = yang::subtree(root, kRootPath);
            if (!zfs) {
                return fail("cannot create stelleri-zfs operational tree");
            }
        }
        for (auto pool : yang::children(*zfs, "pool", kModule)) {
            const std::string name
                = yang::value(pool, "name", kModule).value_or("");
            sparverius_plugin::unlinkState(pool, "state", kModule);
            for (auto dataset : yang::children(pool, "dataset", kModule)) {
                sparverius_plugin::unlinkState(dataset, "state", kModule);
            }
            for (auto snapshot : yang::children(pool, "snapshot", kModule)) {
                sparverius_plugin::unlinkState(snapshot, "state", kModule);
            }
            if (!desired.contains(name)) {
                continue;
            }
            kernel::SparveriusRequest request;
            request.verb = "ZFS_POOL_STATUS";
            request.fields = {{"name", name}};
            auto reply = m_backend.request
                ? m_backend.request(request)
                : Result<kernel::SparveriusReply>(
                      fail("no sparverius backend"));
            if (!reply) {
                pool.newPath("state/supervisor", "unavailable",
                    libyang::CreationOptions::Update);
                pool.newPath("state/error", reply.error().message,
                    libyang::CreationOptions::Update);
                continue;
            }
            if (!reply->field("supervisor")) {
                pool.newPath("state/supervisor", "absent",
                    libyang::CreationOptions::Update);
            }
            sparverius_plugin::fillState(pool, "state", *reply,
                {"supervisor", "health", "size-bytes", "allocated-bytes",
                    "free-bytes", "fragmentation-percent", "scrub-state",
                    "scrub-percent", "snapshot-count", "error"});
            // Indexed sub-state: dataset.<i>.name plus leaves,
            // snapshot.<i>.name plus leaves.
            const auto fillIndexed = [&reply](libyang::DataNode& parent,
                                         const char* listName,
                                         const std::string& prefix,
                                         const std::vector<std::string>& leaves) {
                std::map<std::string, libyang::DataNode> byName;
                for (auto entry : yang::children(parent, listName, kModule)) {
                    if (auto entryName
                        = yang::value(entry, "name", kModule)) {
                        byName.emplace(*entryName, entry);
                    }
                }
                for (int i = 0;; ++i) {
                    const std::string base
                        = prefix + "." + std::to_string(i);
                    const auto entryName = reply->field(base + ".name");
                    if (!entryName) {
                        break;
                    }
                    auto it = byName.find(*entryName);
                    if (it == byName.end()) {
                        continue; // unconfigured: count only, not adopted
                    }
                    for (const auto& leaf : leaves) {
                        if (auto value = reply->field(base + "." + leaf)) {
                            it->second.newPath("state/" + leaf, *value,
                                libyang::CreationOptions::Update);
                        }
                    }
                }
            };
            fillIndexed(pool, "dataset", "dataset",
                {"present", "used-bytes", "available-bytes",
                    "referenced-bytes", "mounted", "error"});
            fillIndexed(pool, "snapshot", "snapshot",
                {"present", "creation", "used-bytes", "error"});
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot add stelleri-zfs state: ") + e.what());
    }
}

} // namespace stelleri
