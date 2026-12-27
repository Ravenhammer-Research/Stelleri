#include "plugins/JailPlugin.hpp"

#include "core/YangUtils.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <map>
#include <set>
#include <utility>

namespace stelleri {
namespace {

constexpr const char* kModule = "stelleri-jail";
constexpr const char* kRootPath = "/stelleri-jail:jails";

using Entries = std::map<std::string, libyang::DataNode>;

Result<> validate(const Entries& jails)
{
    std::map<std::string, std::vector<std::string>> dependsOf;
    for (const auto& [name, entry] : jails) {
        if (!kernel::validJailName(name)) {
            return fail("jail '" + name
                + "': invalid jail name (no dot, slash or whitespace)");
        }
        const bool enabled
            = yang::boolean(entry, "enabled", kModule).value_or(true);
        const auto path = yang::value(entry, "path", kModule);
        const auto dataset = yang::value(entry, "dataset", kModule);
        if (enabled && !path && !dataset) {
            return fail("jail '" + name
                + "': enabled jail needs a path or a ZFS dataset "
                  "for its root");
        }
        const std::string vnet
            = yang::value(entry, "vnet", kModule).value_or("inherit");
        if (vnet == "new"
            && (!yang::values(entry, "ip4-address", kModule).empty()
                || !yang::values(entry, "ip6-address", kModule).empty())) {
            return fail("jail '" + name
                + "': ip4-address/ip6-address are host-stack prison "
                  "parameters and do not apply to a vnet=new jail; "
                  "address its interfaces in the mounted vnet-root "
                  "ietf-interfaces tree instead");
        }
        auto depends = yang::values(entry, "depends", kModule);
        for (const auto& dep : depends) {
            if (dep == name) {
                return fail("jail '" + name + "': depends on itself");
            }
            if (!jails.contains(dep)) {
                return fail("jail '" + name + "': depends on jail '" + dep
                    + "', which is not configured; sparverius cannot "
                      "order a jail stelleri does not define");
            }
        }
        dependsOf[name] = std::move(depends);
    }
    return sparverius_plugin::checkDependsAcyclic(dependsOf, "jail");
}

} // namespace

JailPlugin::JailPlugin(Backend backend)
    : m_backend(std::move(backend))
{
}

std::vector<std::string> JailPlugin::roots() const
{
    return {kRootPath};
}

Result<> JailPlugin::apply(const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>& running)
{
    const Entries desired = sparverius_plugin::entriesByKey(candidate,
        kRootPath, "jail", kModule);
    const Entries previous = sparverius_plugin::entriesByKey(running,
        kRootPath, "jail", kModule);
    if (auto res = validate(desired); !res) {
        return res;
    }
    if (desired.empty() && previous.empty()) {
        return {};
    }

    // Work out the IPC operations first; if sparverius is absent
    // and any are needed, fail before changing anything rather
    // than storing a definition as if applied.
    struct Operation {
        std::string verb;
        std::string name;
        std::vector<std::pair<std::string, std::string>> fields;
    };
    std::vector<Operation> operations;
    for (const auto& [name, entry] : previous) {
        [[maybe_unused]] const auto& previousEntry = entry;
        if (!desired.contains(name)) {
            operations.push_back(Operation{"JAIL_REMOVE", name,
                {{"name", name}}});
        }
    }
    for (const auto& [name, entry] : desired) {
        auto spec = sparverius_plugin::flattenSpec(entry);
        const auto before = previous.find(name);
        if (before != previous.end()
            && sparverius_plugin::flattenSpec(before->second) == spec) {
            continue; // unchanged: sparverius already has this spec
        }
        operations.push_back(
            Operation{"JAIL_ENSURE", name, std::move(spec)});
    }
    if (operations.empty()) {
        return {};
    }
    if (!m_backend.sparverius.socketPresent
        || !m_backend.sparverius.socketPresent()) {
        return fail("jail lifecycle needs sparverius: its control "
                    "socket is absent, so stelleri cannot create, "
                    "update or remove jails (sparverius supervises "
                    "jails; stelleri owns the configuration). "
                    "Nothing was applied.");
    }
    for (const auto& operation : operations) {
        kernel::SparveriusRequest request;
        request.verb = operation.verb;
        request.fields = operation.fields;
        auto reply = m_backend.sparverius.request(request);
        if (!reply) {
            return fail("jail '" + operation.name + "': " + operation.verb
                + " failed: " + reply.error().message);
        }
    }
    return {};
}

Result<> JailPlugin::provideOperational(
    std::optional<libyang::DataNode>& root, libyang::Context& ctx)
{
    const Entries desired = sparverius_plugin::entriesByKey(root, kRootPath,
        "jail", kModule);
    if (desired.empty()) {
        return {};
    }
    try {
        auto jails = yang::subtree(root, kRootPath);
        if (!jails) {
            auto created = ctx.newPath(kRootPath);
            if (!root) {
                root = std::move(created);
            } else {
                root->mergeWithSiblings(std::move(created));
            }
            jails = yang::subtree(root, kRootPath);
            if (!jails) {
                return fail("cannot create stelleri-jail operational tree");
            }
        }
        for (auto entry : yang::children(*jails, "jail", kModule)) {
            const std::string name
                = yang::value(entry, "name", kModule).value_or("");
            sparverius_plugin::unlinkState(entry, "state", kModule);
            if (!desired.contains(name)) {
                continue;
            }
            // Kernel readback first (read-only; lifecycle writes
            // are sparverius's), then supervisor status.
            std::optional<kernel::JailInfo> info;
            if (auto found = m_backend.findJail(name); found) {
                info = *found;
            }
            entry.newPath("state/present", info ? "true" : "false",
                libyang::CreationOptions::Update);
            if (info) {
                entry.newPath("state/jid", std::to_string(info->jid),
                    libyang::CreationOptions::Update);
            }
            kernel::SparveriusRequest request;
            request.verb = "JAIL_STATUS";
            request.fields = {{"name", name}};
            auto reply = m_backend.sparverius.request
                ? m_backend.sparverius.request(request)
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
                entry.newPath("state/supervisor",
                    info ? "running" : "absent",
                    libyang::CreationOptions::Update);
            }
            sparverius_plugin::fillState(entry, "state", *reply,
                {"supervisor", "process-count", "error"});
        }
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot add stelleri-jail state: ")
            + e.what());
    }
}

} // namespace stelleri
