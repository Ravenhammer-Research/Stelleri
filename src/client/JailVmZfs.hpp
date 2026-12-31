#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <format>
#include <string>
#include <utility>
#include <vector>

namespace stelleri::client {

/// A field-structured edit to one jail / VM / ZFS pool entry.
/// `fields` maps a leaf path relative to the entry (e.g.
/// "path", "mount[destination='/dev']/source",
/// "disk[name='root']/path", "dataset[name='tank/jails/web']/
/// mountpoint") to its value; `lists` maps a leaf-list path to
/// values to add (exec-start argv, ip4-address, vdev devices);
/// `removeFields` are relative leaf paths to delete. The
/// client library validates the relative paths against the
/// domain's leaf allowlist before building libyang edit nodes;
/// it never assembles XML and never talks to the kernel --
/// lifecycle is the server's commit through sparverius.
struct DomainFieldEdit {
    std::string name;
    std::map<std::string, std::string> fields;
    std::map<std::string, std::vector<std::string>> lists;
    std::vector<std::string> removeFields;
    bool remove{false};
};

using JailEdit = DomainFieldEdit;
using VmEdit = DomainFieldEdit;
using ZfsPoolEdit = DomainFieldEdit;

/// One configured jail plus supervisor/kernel state
/// (/stelleri-jail:jails/jail, operational).
struct Jail {
    std::string name;
    bool enabled{true};
    std::string path;
    std::string dataset;
    std::string hostname;
    std::string vnet; // new / inherit
    std::string supervisor; // running/stopped/absent/failed/unavailable
    std::optional<std::int32_t> jid;
    bool present{false};
    std::string error;
    std::vector<std::pair<std::string, std::string>> entries;
};

/// One configured bhyve guest plus supervisor state.
struct VirtualMachine {
    std::string name;
    bool enabled{true};
    std::uint32_t cpus{0};
    std::uint64_t memoryMib{0};
    std::string supervisor;
    std::optional<std::uint32_t> pid;
    std::string consoleDevice;
    std::string error;
    std::vector<std::pair<std::string, std::string>> entries;
};

struct ZfsDataset {
    std::string name;
    std::string type;
    std::string mountpoint;
    bool present{false};
    std::uint64_t usedBytes{0};
    std::uint64_t availableBytes{0};
    std::string error;
};

struct ZfsSnapshot {
    std::string name;
    bool present{false};
    std::string creation;
    std::uint64_t usedBytes{0};
    std::string error;
};

/// One configured ZFS pool plus supervisor state and its
/// configured datasets/snapshots.
struct ZfsPool {
    std::string name;
    bool enabled{true};
    std::string supervisor; // imported/exported/absent/failed/unavailable
    std::string health;
    std::uint64_t sizeBytes{0};
    std::uint64_t allocatedBytes{0};
    std::uint64_t freeBytes{0};
    std::string scrubState;
    std::string error;
    std::vector<ZfsDataset> datasets;
    std::vector<ZfsSnapshot> snapshots;
    std::vector<std::pair<std::string, std::string>> entries;
};

} // namespace stelleri::client
