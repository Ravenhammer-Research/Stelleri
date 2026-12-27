#include "plugins/VmPlugin.hpp"

#include "core/YangUtils.hpp"
#include "kernel/Jail.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <map>
#include <set>
#include <utility>

namespace stelleri {
namespace {

constexpr const char* kModule = "stelleri-vm";
constexpr const char* kRootPath = "/stelleri-vm:virtual-machines";

using Entries = std::map<std::string, libyang::DataNode>;

/// Configured ZFS datasets by full name -> type, from the same
/// candidate, so a zvol disk can be checked against the dataset
/// definition being committed with it.
std::map<std::string, std::string> configuredDatasets(
    const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, std::string> result;
    auto zfs = yang::subtree(tree, "/stelleri-zfs:zfs");
    if (!zfs) {
        return result;
    }
    for (auto pool : yang::children(*zfs, "pool", "stelleri-zfs")) {
        for (auto dataset : yang::children(pool, "dataset", "stelleri-zfs")) {
            if (auto name = yang::value(dataset, "name", "stelleri-zfs")) {
                result[*name] = yang::value(dataset, "type", "stelleri-zfs")
                                    .value_or("filesystem");
            }
        }
    }
    return result;
}

Result<> validate(const Entries& vms,
    const std::optional<libyang::DataNode>& candidate)
{
    const auto datasets = configuredDatasets(candidate);
    std::map<std::string, std::vector<std::string>> dependsOf;
    std::map<std::string, std::string> macOwner;
    for (const auto& [name, entry] : vms) {
        if (!kernel::validJailName(name)) {
            return fail("virtual machine '" + name
                + "': invalid VM name (no dot, slash or whitespace; "
                  "it is the /dev/vmm instance name)");
        }
        int bootDisks = 0;
        for (auto disk : yang::children(entry, "disk", kModule)) {
            const std::string diskName
                = yang::value(disk, "name", kModule).value_or("");
            const std::string source
                = yang::value(disk, "source", kModule).value_or("");
            const auto path = yang::value(disk, "path", kModule);
            const auto dataset = yang::value(disk, "dataset", kModule);
            const std::string format
                = yang::value(disk, "format", kModule).value_or("raw");
            if (yang::boolean(disk, "boot", kModule).value_or(false)) {
                ++bootDisks;
            }
            if (source == "zvol") {
                if (!dataset) {
                    return fail("virtual machine '" + name + "' disk '"
                        + diskName
                        + "': source zvol needs a dataset");
                }
                if (path) {
                    return fail("virtual machine '" + name + "' disk '"
                        + diskName
                        + "': source zvol takes dataset, not path");
                }
                if (format != "raw") {
                    return fail("virtual machine '" + name + "' disk '"
                        + diskName + "': a zvol is always raw, not "
                        + format);
                }
                const auto configured = datasets.find(*dataset);
                if (configured != datasets.end()
                    && configured->second != "volume") {
                    return fail("virtual machine '" + name + "' disk '"
                        + diskName + "': dataset '" + *dataset
                        + "' is configured as a " + configured->second
                        + ", not a volume");
                }
            } else {
                if (!path) {
                    return fail("virtual machine '" + name + "' disk '"
                        + diskName + "': source " + source
                        + " needs a path");
                }
                if (dataset) {
                    return fail("virtual machine '" + name + "' disk '"
                        + diskName + "': source " + source
                        + " takes path, not dataset");
                }
                if (source == "device" && format != "raw") {
                    return fail("virtual machine '" + name + "' disk '"
                        + diskName + "': a device is always raw, not "
                        + format);
                }
            }
        }
        if (bootDisks > 1) {
            return fail("virtual machine '" + name + "': "
                + std::to_string(bootDisks)
                + " disks are marked boot; at most one may be");
        }
        for (auto network : yang::children(entry, "network", kModule)) {
            if (auto mac = yang::value(network, "mac-address", kModule)) {
                auto [it, inserted] = macOwner.emplace(*mac, name);
                if (!inserted) {
                    return fail("mac-address " + *mac
                        + " is claimed by both virtual machine '"
                        + it->second + "' and '" + name + "'");
                }
            }
        }
        auto depends = yang::values(entry, "depends", kModule);
        for (const auto& dep : depends) {
            if (dep == name) {
                return fail("virtual machine '" + name
                    + "': depends on itself");
            }
            if (!vms.contains(dep)) {
                return fail("virtual machine '" + name
                    + "': depends on virtual machine '" + dep
                    + "', which is not configured");
            }
        }
        dependsOf[name] = std::move(depends);
    }
    return sparverius_plugin::checkDependsAcyclic(dependsOf,
        "virtual machine");
}

} // namespace

VmPlugin::VmPlugin(Backend backend)
    : m_backend(std::move(backend))
{
}

std::vector<std::string> VmPlugin::roots() const
{
    // The ZFS root too: a zvol disk's dataset type check must
    // re-run when only the dataset definition changes.
    return {kRootPath, "/stelleri-zfs:zfs"};
}

Result<> VmPlugin::apply(const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>& running)
{
    const Entries desired = sparverius_plugin::entriesByKey(candidate,
        kRootPath, "virtual-machine", kModule);
    const Entries previous = sparverius_plugin::entriesByKey(running,
        kRootPath, "virtual-machine", kModule);
    if (auto res = validate(desired, candidate); !res) {
        return res;
    }
    if (desired.empty() && previous.empty()) {
        return {};
    }
    struct Operation {
        std::string verb;
        std::string name;
        std::vector<std::pair<std::string, std::string>> fields;
    };
    std::vector<Operation> operations;
    for (const auto& [name, entry] : previous) {
        [[maybe_unused]] const auto& previousEntry = entry;
        if (!desired.contains(name)) {
            operations.push_back(
                Operation{"VM_REMOVE", name, {{"name", name}}});
        }
    }
    for (const auto& [name, entry] : desired) {
        auto spec = sparverius_plugin::flattenSpec(entry);
        const auto before = previous.find(name);
        if (before != previous.end()
            && sparverius_plugin::flattenSpec(before->second) == spec) {
            continue;
        }
        operations.push_back(Operation{"VM_ENSURE", name, std::move(spec)});
    }
    if (operations.empty()) {
        return {};
    }
    if (!m_backend.socketPresent || !m_backend.socketPresent()) {
        return fail("virtual machine lifecycle needs sparverius: its "
                    "control socket is absent, so stelleri cannot "
                    "start, update or stop guests (sparverius "
                    "supervises bhyve; stelleri owns the "
                    "configuration). Nothing was applied.");
    }
    for (const auto& operation : operations) {
        kernel::SparveriusRequest request;
        request.verb = operation.verb;
        request.fields = operation.fields;
        auto reply = m_backend.request(request);
        if (!reply) {
            return fail("virtual machine '" + operation.name + "': "
                + operation.verb + " failed: " + reply.error().message);
        }
    }
    return {};
}

Result<> VmPlugin::provideOperational(std::optional<libyang::DataNode>& root,
    libyang::Context& ctx)
{
    const Entries desired = sparverius_plugin::entriesByKey(root, kRootPath,
        "virtual-machine", kModule);
    if (desired.empty()) {
        return {};
    }
    try {
        auto vms = yang::subtree(root, kRootPath);
        if (!vms) {
            auto created = ctx.newPath(kRootPath);
            if (!root) {
                root = std::move(created);
            } else {
                root->mergeWithSiblings(std::move(created));
            }
            vms = yang::subtree(root, kRootPath);
            if (!vms) {
                return fail("cannot create stelleri-vm operational tree");
            }
        }
        for (auto entry : yang::children(*vms, "virtual-machine", kModule)) {
            const std::string name
                = yang::value(entry, "name", kModule).value_or("");
            sparverius_plugin::unlinkState(entry, "state", kModule);
            if (!desired.contains(name)) {
                continue;
            }
            kernel::SparveriusRequest request;
            request.verb = "VM_STATUS";
            request.fields = {{"name", name}};
            auto reply = m_backend.request
                ? m_backend.request(request)
                : Result<kernel::SparveriusReply>(
                      fail("no sparverius backend"));
            if (!reply) {
                entry.newPath("state/supervisor", "unavailable",
                    libyang::CreationOptions::Update);
                entry.newPath("state/error", reply.error().message,
                    libyang::CreationOptions::Update);
                continue;
            }
            if (!reply->field("supervisor")) {
                entry.newPath("state/supervisor", "absent",
                    libyang::CreationOptions::Update);
            }
            sparverius_plugin::fillState(entry, "state", *reply,
                {"supervisor", "pid", "console-device",
                    "framebuffer-endpoint", "uptime-seconds", "last-exit",
                    "error"});
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot add stelleri-vm state: ") + e.what());
    }
}

} // namespace stelleri
