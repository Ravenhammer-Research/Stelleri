#include "client/Netconf.hpp"

#include "core/YangUtils.hpp"

#include <libnetconf2-cpp/netconf-client.hpp>

#include <cstdlib>
#include <format>

namespace stelleri::client {
namespace {

constexpr const char* kModule = "stelleri-vnet";

std::string leaf(const libyang::DataNode& parent, const char* name)
{
    return yang::value(parent, name, kModule).value_or("");
}

std::optional<libyang::DataNode> vnetNode(const libyang::DataNode& data)
{
    for (auto sibling : data.siblings()) {
        if (sibling.schema().name() == "vnet"
            && sibling.schema().module().name() == kModule) {
            return sibling;
        }
    }
    return std::nullopt;
}

/// XPath string literal for a list key value.
std::string keyLiteral(const std::string& value)
{
    return std::format("'{}'", value);
}

std::string jailBase(const std::string& name)
{
    return std::format("/stelleri-vnet:vnet/jail[name={}]", keyLiteral(name));
}

std::string pairBase(const std::string& name)
{
    return std::format("/stelleri-vnet:vnet/epair-pair[name={}]", keyLiteral(name));
}

// Name checks mirroring the stelleri-vnet YANG patterns, so a bad
// edit fails here instead of at the server. Duplicated rather
// than shared with the kernel wrapper: the client library is
// NETCONF-only and must not link kernel code.
bool validJailName(const std::string& name)
{
    return !name.empty() && name.size() <= 64
        && name.find_first_of("./ \t\'\"") == std::string::npos;
}

bool validPairName(const std::string& name)
{
    if (!name.starts_with("epair") || name.size() <= 5
        || name.size() > 14) {
        return false;
    }
    return name.find_first_not_of("0123456789", 5) == std::string::npos;
}

} // namespace

std::vector<VnetJail> parseVnetJails(const libyang::DataNode& data)
{
    std::vector<VnetJail> result;
    auto vnet = vnetNode(data);
    if (!vnet) {
        return result;
    }
    for (auto entry : yang::children(*vnet, "jail", kModule)) {
        VnetJail jail;
        jail.name = leaf(entry, "name");
        jail.enabled = yang::boolean(entry, "enabled", kModule).value_or(true);
        jail.interfaces = yang::values(entry, "interfaces", kModule);
        if (auto state = yang::child(entry, "jail-state", kModule)) {
            jail.present = true;
            if (auto jid = yang::value(*state, "jid", kModule)) {
                jail.jid = static_cast<std::int32_t>(
                    std::strtol(jid->c_str(), nullptr, 10));
            }
            jail.vnet = yang::boolean(*state, "vnet", kModule).value_or(false);
            jail.persist
                = yang::boolean(*state, "persist", kModule).value_or(false);
            jail.path = leaf(*state, "path");
            jail.hostname = leaf(*state, "hostname");
            jail.interfacesPresent
                = yang::values(*state, "interfaces-present", kModule);
            jail.presentError = leaf(*state, "present-error");
            for (auto assigned
                 : yang::children(*state, "assigned-interface", kModule)) {
                jail.assigned.push_back(VnetAssignedInterface{
                    leaf(assigned, "name"), leaf(assigned, "location")});
            }
        }
        if (!jail.name.empty()) {
            result.push_back(std::move(jail));
        }
    }
    return result;
}

std::vector<EpairPair> parseEpairPairs(const libyang::DataNode& data)
{
    std::vector<EpairPair> result;
    auto vnet = vnetNode(data);
    if (!vnet) {
        return result;
    }
    for (auto entry : yang::children(*vnet, "epair-pair", kModule)) {
        EpairPair pair;
        pair.name = leaf(entry, "name");
        pair.aJail = leaf(entry, "a-jail");
        pair.bJail = leaf(entry, "b-jail");
        // Ends are derived from the pair name even when the
        // server reports no pair-state (pair not created yet).
        pair.aInterface = std::format("{}a", pair.name);
        pair.bInterface = std::format("{}b", pair.name);
        pair.aLocation = "absent";
        pair.bLocation = "absent";
        if (auto state = yang::child(entry, "pair-state", kModule)) {
            if (auto value = leaf(*state, "a-interface"); !value.empty()) {
                pair.aInterface = value;
            }
            if (auto value = leaf(*state, "b-interface"); !value.empty()) {
                pair.bInterface = value;
            }
            if (auto value = leaf(*state, "a-location"); !value.empty()) {
                pair.aLocation = value;
            }
            if (auto value = leaf(*state, "b-location"); !value.empty()) {
                pair.bLocation = value;
            }
        }
        if (!pair.name.empty()) {
            result.push_back(std::move(pair));
        }
    }
    return result;
}

Result<std::vector<VnetJail>> NetconfSession::vnetJails()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational,
            std::nullopt);
        if (!data) {
            return std::vector<VnetJail>{};
        }
        return parseVnetJails(*data);
    } catch (const std::exception& exception) {
        return fail(std::string("cannot read vnet jails: ") + exception.what());
    }
}

Result<std::vector<EpairPair>> NetconfSession::epairPairs()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational,
            std::nullopt);
        if (!data) {
            return std::vector<EpairPair>{};
        }
        return parseEpairPairs(*data);
    } catch (const std::exception& exception) {
        return fail(std::format("cannot read epair pairs: {}", exception.what()));
    }
}

Result<std::vector<LeafEdit>> vnetLeafEdits(
    const std::vector<VnetJailEdit>& jailEdits,
    const std::vector<EpairPairEdit>& pairEdits)
{
    std::vector<LeafEdit> leafEdits;
    const auto set = [&leafEdits](const std::string& path,
                         const std::string& value) {
        leafEdits.push_back(LeafEdit{path, value, "merge"});
    };
    for (const auto& edit : jailEdits) {
        if (!validJailName(edit.name)) {
            return fail(std::format(
                "vnet jail edit requires a jail name with no dot, slash or whitespace, got '{}'",
                edit.name));
        }
        for (const auto& interface : edit.interfaces) {
            if (interface.empty() || interface.size() >= 16) {
                return fail(std::format(
                    "interface name '{}' does not fit IFNAMSIZ", interface));
            }
        }
        const std::string base = jailBase(edit.name);
        if (edit.remove) {
            leafEdits.push_back(LeafEdit{base, std::nullopt, "delete"});
            continue;
        }
        // Ensure the binding entry exists even when the edit only
        // adds an interface: creating a binding never creates a
        // jail, it only names one sparverius already created.
        set(std::format("{}/name", base), edit.name);
        if (edit.enabled) {
            set(std::format("{}/enabled", base), *edit.enabled ? "true" : "false");
        }
        for (const auto& interface : edit.interfaces) {
            set(std::format("{}/interfaces", base), interface);
        }
        for (const auto& interface : edit.removeInterfaces) {
            leafEdits.push_back(
                LeafEdit{std::format("{}/interfaces", base), interface, "delete"});
        }
    }
    for (const auto& edit : pairEdits) {
        if (!validPairName(edit.name)) {
            return fail(std::format(
                "epair pair edit requires a pair name (epair<N>), got '{}'", edit.name));
        }
        for (const auto& jail : {edit.aJail, edit.bJail}) {
            if (jail && !validJailName(*jail)) {
                return fail(std::format("invalid jail name '{}'", *jail));
            }
        }
        const std::string base = pairBase(edit.name);
        if (edit.remove) {
            leafEdits.push_back(LeafEdit{base, std::nullopt, "delete"});
            continue;
        }
        set(std::format("{}/name", base), edit.name);
        if (edit.aJail) {
            // The a-jail leafref targets the jail binding list;
            // ensure that binding entry exists in the candidate
            // too, so creating a pair and its binding in one
            // batch works in either order.
            set(std::format("{}/name", jailBase(*edit.aJail)), *edit.aJail);
            set(std::format("{}/a-jail", base), *edit.aJail);
        }
        if (edit.bJail) {
            set(std::format("{}/name", jailBase(*edit.bJail)), *edit.bJail);
            set(std::format("{}/b-jail", base), *edit.bJail);
        }
        for (const auto& field : edit.removeFields) {
            if (field != "a-jail" && field != "b-jail") {
                return fail(std::format("unknown epair pair field to remove: {}", field));
            }
            // No value: the placeholder is the running value,
            // supplied by applyLeafEdits / applyEditBatch.
            leafEdits.push_back(
                LeafEdit{std::format("{}/{}", base, field), std::nullopt, "delete"});
        }
    }
    return leafEdits;
}

Result<> NetconfSession::applyVnetEdits(
    const std::vector<VnetJailEdit>& jailEdits,
    const std::vector<EpairPairEdit>& pairEdits, bool commit)
{
    auto leafEdits = vnetLeafEdits(jailEdits, pairEdits);
    if (!leafEdits) {
        return std::unexpected(leafEdits.error());
    }
    if (leafEdits->empty()) {
        return {};
    }
    return applyLeafEdits(*leafEdits, commit);
}

} // namespace stelleri::client
