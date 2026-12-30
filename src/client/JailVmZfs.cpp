#include "client/Netconf.hpp"

#include "core/YangUtils.hpp"

#include <libnetconf2-cpp/netconf-client.hpp>

#include <cstdlib>
#include <set>

namespace stelleri::client {
namespace {

struct Domain {
    const char* module;
    const char* container; // top-level container name
    const char* list; // entry list name
    std::set<std::string> leaves; // relative leaf paths (sublist
                                  // entries written list/leaf)
    std::set<std::string> leafLists;
};

const Domain& jailDomain()
{
    static const Domain domain{
        "stelleri-jail", "jails", "jail",
        {"name", "enabled", "path", "dataset", "hostname", "persist",
            "vnet", "allow-raw-sockets", "allow-sysvipc", "allow-chflags",
            "allow-mount", "allow-quotas", "allow-socket-af",
            "children-max", "enforce-statfs", "devfs-ruleset",
            "restart-policy", "mount/destination", "mount/source",
            "mount/fstype", "rctl/resource", "rctl/limit"},
        {"ip4-address", "ip6-address", "exec-start", "exec-stop",
            "depends", "mount/option"}};
    return domain;
}

const Domain& vmDomain()
{
    static const Domain domain{
        "stelleri-vm", "virtual-machines", "virtual-machine",
        {"name", "enabled", "cpus", "memory-mib", "firmware", "bootrom",
            "uuid", "restart-policy", "console", "framebuffer",
            "framebuffer-resolution", "disk/name", "disk/source",
            "disk/path", "disk/dataset", "disk/format", "disk/readonly",
            "disk/boot", "network/name", "network/model",
            "network/host-interface", "network/mac-address"},
        {"depends", "passthrough"}};
    return domain;
}

const Domain& zfsDomain()
{
    static const Domain domain{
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

std::string keyLiteral(const std::string& value)
{
    if (value.find('\'') == std::string::npos) {
        return "'" + value + "'";
    }
    return "\"" + value + "\"";
}

bool validEntryName(const std::string& name)
{
    return !name.empty() && name.size() <= 64
        && name.find_first_of("./ \t'\"") == std::string::npos;
}

/// Relative path with list keys stripped, for allowlist lookup:
/// mount[destination='/dev']/source -> mount/source. Also
/// validates the key syntax so a caller cannot smuggle a
/// different path past the allowlist.
std::optional<std::string> strippedPath(const std::string& path)
{
    std::string result;
    std::size_t start = 0;
    while (start < path.size()) {
        // Find the segment boundary outside bracketed predicates
        // (key values may contain '/', e.g. destination='/dev').
        std::size_t slash = std::string::npos;
        char quote = '\0';
        bool inBracket = false;
        for (std::size_t i = start; i < path.size(); ++i) {
            const char c = path[i];
            if (quote) {
                if (c == quote) {
                    quote = '\0';
                }
            } else if (c == '\'' || c == '"') {
                if (inBracket) {
                    quote = c;
                }
            } else if (c == '[') {
                inBracket = true;
            } else if (c == ']') {
                inBracket = false;
            } else if (c == '/' && !inBracket) {
                slash = i;
                break;
            }
        }
        const std::string segment = path.substr(start,
            slash == std::string::npos ? std::string::npos : slash - start);
        if (segment.empty() || segment == "." || segment == "..") {
            return std::nullopt;
        }
        const auto bracket = segment.find('[');
        const std::string name = segment.substr(0, bracket);
        if (name.empty()
            || name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789-")
                != std::string::npos) {
            return std::nullopt;
        }
        if (bracket != std::string::npos
            && (segment.back() != ']'
                || segment.find('=', bracket) == std::string::npos)) {
            return std::nullopt;
        }
        if (!result.empty()) {
            result += '/';
        }
        result += name;
        if (slash == std::string::npos) {
            break;
        }
        start = slash + 1;
    }
    if (result.empty()) {
        return std::nullopt;
    }
    return result;
}

Result<std::vector<LeafEdit>> domainLeafEdits(const Domain& domain,
    const std::vector<DomainFieldEdit>& edits, const char* what)
{
    std::vector<LeafEdit> leafEdits;
    for (const auto& edit : edits) {
        if (!validEntryName(edit.name)) {
            return fail(std::string(what)
                + " edit requires a name with no dot, slash or "
                  "whitespace, got '"
                + edit.name + "'");
        }
        const std::string base = "/" + std::string(domain.module) + ":"
            + domain.container + "/" + domain.list + "[name="
            + keyLiteral(edit.name) + "]";
        if (edit.remove) {
            leafEdits.push_back(LeafEdit{base, std::nullopt, "delete"});
            continue;
        }
        leafEdits.push_back(LeafEdit{base + "/name", edit.name, "merge"});
        for (const auto& [path, value] : edit.fields) {
            const auto stripped = strippedPath(path);
            if (!stripped || !domain.leaves.contains(*stripped)) {
                return fail(std::string(what) + " '" + edit.name
                    + "': unknown or invalid field '" + path + "'");
            }
            leafEdits.push_back(
                LeafEdit{base + "/" + path, value, "merge"});
        }
        for (const auto& [path, values] : edit.lists) {
            const auto stripped = strippedPath(path);
            if (!stripped || !domain.leafLists.contains(*stripped)) {
                return fail(std::string(what) + " '" + edit.name
                    + "': unknown or invalid leaf-list '" + path + "'");
            }
            for (const auto& value : values) {
                leafEdits.push_back(
                    LeafEdit{base + "/" + path, value, "merge"});
            }
        }
        for (const auto& path : edit.removeFields) {
            const auto stripped = strippedPath(path);
            // A whole sublist entry (mount[...], disk[...],
            // dataset[...]) may be removed by its key path.
            static const std::set<std::string> sublists = {
                "mount", "rctl", "disk", "network", "vdev", "dataset",
                "snapshot"};
            if (!stripped
                || (!domain.leaves.contains(*stripped)
                    && !domain.leafLists.contains(*stripped)
                    && !sublists.contains(*stripped))) {
                return fail(std::string(what) + " '" + edit.name
                    + "': unknown or invalid field to remove '" + path
                    + "'");
            }
            leafEdits.push_back(
                LeafEdit{base + "/" + path, std::nullopt, "delete"});
        }
    }
    return leafEdits;
}

std::optional<libyang::DataNode> containerNode(const libyang::DataNode& data,
    const Domain& domain)
{
    for (auto sibling : data.siblings()) {
        if (sibling.schema().name() == domain.container
            && sibling.schema().module().name() == domain.module) {
            return sibling;
        }
    }
    return std::nullopt;
}

std::string leaf(const libyang::DataNode& parent, const char* name,
    const char* module)
{
    return yang::value(parent, name, module).value_or("");
}

std::uint64_t u64Leaf(const libyang::DataNode& parent, const char* name,
    const char* module)
{
    const auto text = yang::value(parent, name, module);
    return text ? std::strtoull(text->c_str(), nullptr, 10) : 0;
}

std::vector<std::pair<std::string, std::string>> flattened(
    const libyang::DataNode& entry)
{
    std::vector<std::pair<std::string, std::string>> result;
    for (auto node : entry.childrenDfs()) {
        if (node.isTerm()) {
            result.emplace_back(node.path(), node.asTerm().valueStr());
        }
    }
    return result;
}

} // namespace

Result<std::vector<LeafEdit>> jailLeafEdits(
    const std::vector<JailEdit>& edits)
{
    return domainLeafEdits(jailDomain(), edits, "jail");
}

Result<std::vector<LeafEdit>> vmLeafEdits(const std::vector<VmEdit>& edits)
{
    return domainLeafEdits(vmDomain(), edits, "virtual machine");
}

Result<std::vector<LeafEdit>> zfsLeafEdits(
    const std::vector<ZfsPoolEdit>& edits)
{
    return domainLeafEdits(zfsDomain(), edits, "zfs pool");
}

std::vector<Jail> parseJails(const libyang::DataNode& data)
{
    std::vector<Jail> result;
    const Domain& domain = jailDomain();
    auto container = containerNode(data, domain);
    if (!container) {
        return result;
    }
    for (auto entry : yang::children(*container, domain.list, domain.module)) {
        Jail jail;
        jail.name = leaf(entry, "name", domain.module);
        jail.enabled
            = yang::boolean(entry, "enabled", domain.module).value_or(true);
        jail.path = leaf(entry, "path", domain.module);
        jail.dataset = leaf(entry, "dataset", domain.module);
        jail.hostname = leaf(entry, "hostname", domain.module);
        jail.vnet = leaf(entry, "vnet", domain.module);
        if (auto state = yang::child(entry, "state", domain.module)) {
            jail.supervisor = leaf(*state, "supervisor", domain.module);
            jail.present
                = yang::boolean(*state, "present", domain.module)
                      .value_or(false);
            if (auto jid = yang::value(*state, "jid", domain.module)) {
                jail.jid = static_cast<std::int32_t>(
                    std::strtol(jid->c_str(), nullptr, 10));
            }
            jail.error = leaf(*state, "error", domain.module);
        }
        jail.entries = flattened(entry);
        if (!jail.name.empty()) {
            result.push_back(std::move(jail));
        }
    }
    return result;
}

std::vector<VirtualMachine> parseVirtualMachines(
    const libyang::DataNode& data)
{
    std::vector<VirtualMachine> result;
    const Domain& domain = vmDomain();
    auto container = containerNode(data, domain);
    if (!container) {
        return result;
    }
    for (auto entry : yang::children(*container, domain.list, domain.module)) {
        VirtualMachine vm;
        vm.name = leaf(entry, "name", domain.module);
        vm.enabled
            = yang::boolean(entry, "enabled", domain.module).value_or(true);
        vm.cpus = yang::u32(entry, "cpus", domain.module).value_or(0);
        vm.memoryMib = u64Leaf(entry, "memory-mib", domain.module);
        if (auto state = yang::child(entry, "state", domain.module)) {
            vm.supervisor = leaf(*state, "supervisor", domain.module);
            vm.pid = yang::u32(*state, "pid", domain.module);
            vm.consoleDevice = leaf(*state, "console-device", domain.module);
            vm.error = leaf(*state, "error", domain.module);
        }
        vm.entries = flattened(entry);
        if (!vm.name.empty()) {
            result.push_back(std::move(vm));
        }
    }
    return result;
}

std::vector<ZfsPool> parseZfsPools(const libyang::DataNode& data)
{
    std::vector<ZfsPool> result;
    const Domain& domain = zfsDomain();
    auto container = containerNode(data, domain);
    if (!container) {
        return result;
    }
    for (auto entry : yang::children(*container, domain.list, domain.module)) {
        ZfsPool pool;
        pool.name = leaf(entry, "name", domain.module);
        pool.enabled
            = yang::boolean(entry, "enabled", domain.module).value_or(true);
        if (auto state = yang::child(entry, "state", domain.module)) {
            pool.supervisor = leaf(*state, "supervisor", domain.module);
            pool.health = leaf(*state, "health", domain.module);
            pool.sizeBytes = u64Leaf(*state, "size-bytes", domain.module);
            pool.allocatedBytes
                = u64Leaf(*state, "allocated-bytes", domain.module);
            pool.freeBytes = u64Leaf(*state, "free-bytes", domain.module);
            pool.scrubState = leaf(*state, "scrub-state", domain.module);
            pool.error = leaf(*state, "error", domain.module);
        }
        for (auto datasetEntry
            : yang::children(entry, "dataset", domain.module)) {
            ZfsDataset dataset;
            dataset.name = leaf(datasetEntry, "name", domain.module);
            dataset.type = leaf(datasetEntry, "type", domain.module);
            dataset.mountpoint
                = leaf(datasetEntry, "mountpoint", domain.module);
            if (auto state
                = yang::child(datasetEntry, "state", domain.module)) {
                dataset.present
                    = yang::boolean(*state, "present", domain.module)
                          .value_or(false);
                dataset.usedBytes
                    = u64Leaf(*state, "used-bytes", domain.module);
                dataset.availableBytes
                    = u64Leaf(*state, "available-bytes", domain.module);
                dataset.error = leaf(*state, "error", domain.module);
            }
            pool.datasets.push_back(std::move(dataset));
        }
        for (auto snapshotEntry
            : yang::children(entry, "snapshot", domain.module)) {
            ZfsSnapshot snapshot;
            snapshot.name = leaf(snapshotEntry, "name", domain.module);
            if (auto state
                = yang::child(snapshotEntry, "state", domain.module)) {
                snapshot.present
                    = yang::boolean(*state, "present", domain.module)
                          .value_or(false);
                snapshot.creation = leaf(*state, "creation", domain.module);
                snapshot.usedBytes
                    = u64Leaf(*state, "used-bytes", domain.module);
                snapshot.error = leaf(*state, "error", domain.module);
            }
            pool.snapshots.push_back(std::move(snapshot));
        }
        pool.entries = flattened(entry);
        if (!pool.name.empty()) {
            result.push_back(std::move(pool));
        }
    }
    return result;
}

Result<std::vector<Jail>> NetconfSession::jails()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational,
            std::nullopt);
        if (!data) {
            return std::vector<Jail>{};
        }
        return parseJails(*data);
    } catch (const std::exception& exception) {
        return fail(std::string("cannot read jails: ") + exception.what());
    }
}

Result<std::vector<VirtualMachine>> NetconfSession::virtualMachines()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational,
            std::nullopt);
        if (!data) {
            return std::vector<VirtualMachine>{};
        }
        return parseVirtualMachines(*data);
    } catch (const std::exception& exception) {
        return fail(std::string("cannot read virtual machines: ")
            + exception.what());
    }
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
        return fail(std::string("cannot read zfs pools: ")
            + exception.what());
    }
}

Result<> NetconfSession::applyJailEdits(const std::vector<JailEdit>& edits,
    bool commit)
{
    auto leafEdits = jailLeafEdits(edits);
    if (!leafEdits) {
        return std::unexpected(leafEdits.error());
    }
    if (leafEdits->empty()) {
        return {};
    }
    return applyLeafEdits(*leafEdits, commit);
}

Result<> NetconfSession::applyVmEdits(const std::vector<VmEdit>& edits,
    bool commit)
{
    auto leafEdits = vmLeafEdits(edits);
    if (!leafEdits) {
        return std::unexpected(leafEdits.error());
    }
    if (leafEdits->empty()) {
        return {};
    }
    return applyLeafEdits(*leafEdits, commit);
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
