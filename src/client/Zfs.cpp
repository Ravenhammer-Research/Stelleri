#include "client/Netconf.hpp"

#include "client/DomainEditInternal.hpp"
#include "core/YangUtils.hpp"

#include <libnetconf2-cpp/netconf-client.hpp>

#include <cstdlib>

namespace stelleri::client {
namespace {

const detail::Domain& zfsDomain()
{
    static const detail::Domain domain{
        "stelleri-zfs", "zfs", "pool",
        {"name", "enabled", "create", "destroy-on-remove", "altroot",
            "cachefile", "scrub", "vdev/name", "vdev/type",
            "dataset/name", "dataset/type", "dataset/destroy-on-remove",
            "dataset/mountpoint", "dataset/quota-mib",
            "dataset/reservation-mib", "dataset/compression",
            "dataset/atime", "dataset/readonly", "dataset/exec",
            "dataset/setuid", "dataset/snapdir",
            "dataset/recordsize-kib", "dataset/volsize-mib",
            "dataset/refreservation-mib", "dataset/rollback-snapshot",
            "snapshot/name", "snapshot/recursive", "snapshot/hold",
            "snapshot/destroy-on-remove"},
        {"vdev/device"}};
    return domain;
}

} // namespace

Result<std::vector<LeafEdit>> zfsLeafEdits(
    const std::vector<ZfsPoolEdit>& edits)
{
    return detail::domainLeafEdits(zfsDomain(), edits, "zfs pool");
}

std::vector<ZfsPool> parseZfsPools(const libyang::DataNode& data)
{
    std::vector<ZfsPool> result;
    const detail::Domain& domain = zfsDomain();
    auto container = detail::containerNode(data, domain);
    if (!container) {
        return result;
    }
    for (auto entry : yang::children(*container, domain.list, domain.module)) {
        ZfsPool pool;
        pool.name = detail::leaf(entry, "name", domain.module);
        pool.enabled
            = yang::boolean(entry, "enabled", domain.module).value_or(true);
        if (auto state = yang::child(entry, "state", domain.module)) {
            pool.supervisor = detail::leaf(*state, "supervisor", domain.module);
            pool.health = detail::leaf(*state, "health", domain.module);
            pool.sizeBytes = detail::u64Leaf(*state, "size-bytes", domain.module);
            pool.allocatedBytes
                = detail::u64Leaf(*state, "allocated-bytes", domain.module);
            pool.freeBytes = detail::u64Leaf(*state, "free-bytes", domain.module);
            pool.scrubState = detail::leaf(*state, "scrub-state", domain.module);
            pool.error = detail::leaf(*state, "error", domain.module);
        }
        for (auto datasetEntry
            : yang::children(entry, "dataset", domain.module)) {
            ZfsDataset dataset;
            dataset.name = detail::leaf(datasetEntry, "name", domain.module);
            dataset.type = detail::leaf(datasetEntry, "type", domain.module);
            dataset.mountpoint
                = detail::leaf(datasetEntry, "mountpoint", domain.module);
            if (auto state
                = yang::child(datasetEntry, "state", domain.module)) {
                dataset.present
                    = yang::boolean(*state, "present", domain.module)
                          .value_or(false);
                dataset.usedBytes
                    = detail::u64Leaf(*state, "used-bytes", domain.module);
                dataset.availableBytes
                    = detail::u64Leaf(*state, "available-bytes", domain.module);
                dataset.error = detail::leaf(*state, "error", domain.module);
            }
            pool.datasets.push_back(std::move(dataset));
        }
        for (auto snapshotEntry
            : yang::children(entry, "snapshot", domain.module)) {
            ZfsSnapshot snapshot;
            snapshot.name = detail::leaf(snapshotEntry, "name", domain.module);
            if (auto state
                = yang::child(snapshotEntry, "state", domain.module)) {
                snapshot.present
                    = yang::boolean(*state, "present", domain.module)
                          .value_or(false);
                snapshot.creation = detail::leaf(*state, "creation", domain.module);
                snapshot.usedBytes
                    = detail::u64Leaf(*state, "used-bytes", domain.module);
                snapshot.error = detail::leaf(*state, "error", domain.module);
            }
            pool.snapshots.push_back(std::move(snapshot));
        }
        pool.entries = detail::flattened(entry);
        if (!pool.name.empty()) {
            result.push_back(std::move(pool));
        }
    }
    return result;
}

Result<std::vector<ZfsPool>> NetconfSession::zfsPools()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational,
            std::nullopt);
        if (!data) {
            return std::vector<ZfsPool>{};
        }
        return parseZfsPools(*data);
    } catch (const std::exception& exception) {
        return fail(std::string("cannot read zfs pools: ") + exception.what());
    }
}

Result<> NetconfSession::applyZfsEdits(const std::vector<ZfsPoolEdit>& edits,
    bool commit)
{
    auto leafEdits = zfsLeafEdits(edits);
    if (!leafEdits) {
        return std::unexpected(leafEdits.error());
    }
    if (leafEdits->empty()) {
        return {};
    }
    return applyLeafEdits(*leafEdits, commit);
}

} // namespace stelleri::client
