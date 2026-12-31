#include "client/Netconf.hpp"

#include "client/DomainEditInternal.hpp"
#include "core/YangUtils.hpp"

#include <libnetconf2-cpp/netconf-client.hpp>

#include <cstdlib>

namespace stelleri::client {
namespace {

const detail::Domain& jailDomain()
{
    static const detail::Domain domain{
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

} // namespace

Result<std::vector<LeafEdit>> jailLeafEdits(
    const std::vector<JailEdit>& edits)
{
    return detail::domainLeafEdits(jailDomain(), edits, "jail");
}

std::vector<Jail> parseJails(const libyang::DataNode& data)
{
    std::vector<Jail> result;
    const detail::Domain& domain = jailDomain();
    auto container = detail::containerNode(data, domain);
    if (!container) {
        return result;
    }
    for (auto entry : yang::children(*container, domain.list, domain.module)) {
        Jail jail;
        jail.name = detail::leaf(entry, "name", domain.module);
        jail.enabled
            = yang::boolean(entry, "enabled", domain.module).value_or(true);
        jail.path = detail::leaf(entry, "path", domain.module);
        jail.dataset = detail::leaf(entry, "dataset", domain.module);
        jail.hostname = detail::leaf(entry, "hostname", domain.module);
        jail.vnet = detail::leaf(entry, "vnet", domain.module);
        if (auto state = yang::child(entry, "state", domain.module)) {
            jail.supervisor = detail::leaf(*state, "supervisor", domain.module);
            jail.present
                = yang::boolean(*state, "present", domain.module)
                      .value_or(false);
            if (auto jid = yang::value(*state, "jid", domain.module)) {
                jail.jid = static_cast<std::int32_t>(
                    std::strtol(jid->c_str(), nullptr, 10));
            }
            jail.error = detail::leaf(*state, "error", domain.module);
        }
        jail.entries = detail::flattened(entry);
        if (!jail.name.empty()) {
            result.push_back(std::move(jail));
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

} // namespace stelleri::client
