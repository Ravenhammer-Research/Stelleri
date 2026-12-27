#include "client/Netconf.hpp"

#include "core/YangUtils.hpp"

#include <libnetconf2-cpp/netconf-client.hpp>

#include <cstdlib>

namespace stelleri::client {
namespace {

constexpr const char* kModule = "stelleri-netgraph";
constexpr const char* kRoot = "/stelleri-netgraph:netgraph";

std::string leaf(const libyang::DataNode& parent, const char* name)
{
    return yang::value(parent, name, kModule).value_or("");
}

std::uint32_t unsignedLeaf(const libyang::DataNode& parent, const char* name)
{
    auto text = yang::value(parent, name, kModule);
    return text ? static_cast<std::uint32_t>(
                      std::strtoul(text->c_str(), nullptr, 10))
                : 0;
}

std::optional<std::uint32_t> optionalUnsignedLeaf(
    const libyang::DataNode& parent, const char* name)
{
    if (!yang::value(parent, name, kModule))
        return std::nullopt;
    return unsignedLeaf(parent, name);
}

std::optional<libyang::DataNode> netgraphNode(
    const std::optional<libyang::DataNode>& data)
{
    if (!data)
        return std::nullopt;
    for (auto sibling : data->siblings()) {
        if (sibling.schema().name() == "netgraph"
            && sibling.schema().module().name() == kModule)
            return sibling;
    }
    return std::nullopt;
}

/// XPath string literal for a list key value. Node and hook names
/// cannot contain quotes (the YANG pattern forbids the path
/// separators and whitespace; a quote would still be legal there,
/// so quote defensively like the wireless code does).
std::string keyLiteral(const std::string& value)
{
    if (value.find('\'') == std::string::npos)
        return "'" + value + "'";
    return "\"" + value + "\"";
}

bool validToken(const std::string& value)
{
    if (value.empty() || value.size() > 31)
        return false;
    for (const char c : value) {
        if (c == '.' || c == ':' || c == ' ' || c == '\t')
            return false;
    }
    return true;
}

std::string boolText(bool value)
{
    return value ? "true" : "false";
}

} // namespace

Result<std::vector<LeafEdit>> netgraphLeafEdits(
    const std::vector<NetgraphEdit>& edits)
{
    std::vector<LeafEdit> leafEdits;
    const auto set = [&leafEdits](std::string path, std::string value) {
        leafEdits.push_back({ std::move(path), std::move(value), "merge" });
    };
    const auto setBool = [&set](const std::string& path,
                             const std::optional<bool>& value) {
        if (value)
            set(path, boolText(*value));
    };
    const auto setText = [&set](const std::string& path,
                             const std::optional<std::string>& value) {
        if (value)
            set(path, *value);
    };
    const auto setNumber = [&set](const std::string& path,
                               const std::optional<std::uint32_t>& value) {
        if (value)
            set(path, std::to_string(*value));
    };

    for (const auto& edit : edits) {
        if (!edit.peerNode.empty()) {
            // Connection edit: create or delete the edge entry.
            if (!validToken(edit.name) || !validToken(edit.hook)
                || !validToken(edit.peerNode) || !validToken(edit.peerHook))
                return fail("netgraph connection " + edit.name + ":"
                    + edit.hook + " <-> " + edit.peerNode + ":"
                    + edit.peerHook + " has an invalid node or hook name");
            const std::string path = std::string(kRoot) + "/connection[node="
                + keyLiteral(edit.name) + "][hook=" + keyLiteral(edit.hook)
                + "][peer-node=" + keyLiteral(edit.peerNode)
                + "][peer-hook=" + keyLiteral(edit.peerHook) + "]";
            leafEdits.push_back(
                { path, std::nullopt, edit.remove ? "delete" : "merge" });
            continue;
        }
        if (!validToken(edit.name))
            return fail("invalid netgraph node name '" + edit.name + "'");
        if (edit.type && !validToken(*edit.type))
            return fail("invalid netgraph node type '" + *edit.type + "'");
        const std::string base = std::string(kRoot) + "/node[name="
            + keyLiteral(edit.name) + "]";
        if (edit.remove) {
            leafEdits.push_back({ base, std::nullopt, "delete" });
            continue;
        }
        setText(base + "/type", edit.type);
        setBool(base + "/managed", edit.managed);
        setBool(base + "/manage-hooks", edit.manageHooks);
        setText(base + "/description", edit.description);
        setText(base + "/interface", edit.interface);

        setBool(base + "/ether/promiscuous", edit.etherPromiscuous);
        setBool(base + "/ether/auto-source", edit.etherAutoSource);
        setText(base + "/ether/ethernet-address", edit.etherAddress);
        for (const auto& mac : edit.etherMulticast)
            set(base + "/ether/multicast-address", mac);
        setBool(base + "/iface/point-to-point", edit.ifacePointToPoint);
        setNumber(base + "/bridge/debug-level", edit.bridgeDebugLevel);
        setNumber(base + "/bridge/loop-timeout", edit.bridgeLoopTimeout);
        setNumber(base + "/bridge/max-staleness", edit.bridgeMaxStaleness);
        setNumber(base + "/bridge/min-stable-age", edit.bridgeMinStableAge);
        setBool(base + "/bridge/persistent", edit.bridgePersistent);
        setBool(base + "/vlan/encap-from-filter", edit.vlanEncapFromFilter);
        setBool(base + "/vlan/encap-from-nomatch", edit.vlanEncapFromNomatch);
        for (const auto& filter : edit.vlanFilters) {
            const std::string path = base + "/vlan/filter[vid='"
                + std::to_string(filter.vid) + "'][hook="
                + keyLiteral(filter.hook) + "]";
            if (filter.remove) {
                leafEdits.push_back({ path, std::nullopt, "delete" });
                continue;
            }
            if (filter.pcp)
                set(path + "/pcp", std::to_string(*filter.pcp));
            if (filter.cfi)
                set(path + "/cfi", std::to_string(*filter.cfi));
            if (!filter.pcp && !filter.cfi)
                leafEdits.push_back({ path, std::nullopt, "merge" });
        }
        setText(base + "/pppoe/mode", edit.pppoeMode);
        setText(base + "/pppoe/ethernet-address", edit.pppoeAddress);
        for (const auto& session : edit.pppoeSessions) {
            const std::string path = base + "/pppoe/session[hook="
                + keyLiteral(session.hook) + "]";
            if (session.remove) {
                leafEdits.push_back({ path, std::nullopt, "delete" });
                continue;
            }
            set(path + "/role", session.role);
            setText(path + "/service-name", session.serviceName);
        }
        setBool(base + "/socket/linger", edit.socketLinger);
        setNumber(base + "/ksocket/family", edit.ksocketFamily);
        setNumber(base + "/ksocket/socket-type", edit.ksocketType);
        setNumber(base + "/ksocket/protocol", edit.ksocketProtocol);
        setText(base + "/ksocket/bind-address", edit.ksocketBindAddress);
        setNumber(base + "/ksocket/bind-port", edit.ksocketBindPort);
        setText(base + "/ksocket/connect-address", edit.ksocketConnectAddress);
        setNumber(base + "/ksocket/connect-port", edit.ksocketConnectPort);
        setNumber(base + "/ksocket/listen-backlog", edit.ksocketListenBacklog);
        for (const auto& program : edit.bpfPrograms) {
            const std::string path = base + "/bpf/program[hook="
                + keyLiteral(program.hook) + "]";
            if (program.remove) {
                leafEdits.push_back({ path, std::nullopt, "delete" });
                continue;
            }
            setText(path + "/match-hook", program.matchHook);
            setText(path + "/not-match-hook", program.notMatchHook);
            for (const auto& instruction : program.instructions) {
                const std::string insn = path + "/instruction[index='"
                    + std::to_string(instruction.index) + "']";
                set(insn + "/code", std::to_string(instruction.code));
                if (instruction.jt)
                    set(insn + "/jt", std::to_string(*instruction.jt));
                if (instruction.jf)
                    set(insn + "/jf", std::to_string(*instruction.jf));
                if (instruction.k)
                    set(insn + "/k", std::to_string(*instruction.k));
            }
            if (!program.matchHook && !program.notMatchHook
                && program.instructions.empty())
                leafEdits.push_back({ path, std::nullopt, "merge" });
        }
        setText(base + "/one2many/transmit-algorithm",
            edit.one2manyTransmitAlgorithm);
        setText(base + "/one2many/failure-algorithm",
            edit.one2manyFailureAlgorithm);
        for (const auto link : edit.one2manyEnabledLinks)
            set(base + "/one2many/enabled-link", std::to_string(link));

        for (const auto& leafEdit : edit.leafEdits) {
            const std::string& path = leafEdit.path;
            const bool valid = !path.empty() && path.front() != '/'
                && path.find("..") == std::string::npos
                && path.find("//") == std::string::npos
                && path.find(':') == std::string::npos
                && path.find_first_of(" \t\n\"") == std::string::npos;
            if (!valid)
                return fail("invalid netgraph leaf path '" + path
                    + "' for node '" + edit.name + "'");
            leafEdits.push_back(
                { base + "/" + path, leafEdit.value, "merge" });
        }
        for (std::size_t i = 0; i < edit.removeFields.size(); ++i) {
            std::optional<std::string> value;
            if (i < edit.removeValues.size()
                && !edit.removeValues[i].empty())
                value = edit.removeValues[i];
            leafEdits.push_back(
                { base + "/" + edit.removeFields[i], value, "delete" });
        }
    }
    return leafEdits;
}

Result<NetgraphState> NetconfSession::netgraphState()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational,
            std::nullopt);
        NetgraphState result;
        auto container = netgraphNode(data);
        if (!container)
            return result;
        result.available = yang::boolean(*container, "available", kModule)
                               .value_or(false);
        result.error = leaf(*container, "error");
        for (auto entry : yang::children(*container, "node", kModule)) {
            NetgraphConfiguredNode node;
            node.name = leaf(entry, "name");
            node.type = leaf(entry, "type");
            node.managed = yang::boolean(entry, "managed", kModule)
                               .value_or(true);
            node.manageHooks = yang::boolean(entry, "manage-hooks", kModule);
            node.description = leaf(entry, "description");
            node.interface = leaf(entry, "interface");
            node.present = yang::boolean(entry, "present", kModule)
                               .value_or(false);
            node.id = optionalUnsignedLeaf(entry, "id");
            node.hookCount = optionalUnsignedLeaf(entry, "hook-count");
            if (auto ppp = yang::child(entry, "ppp", kModule)) {
                if (auto sessionNode = yang::child(*ppp, "session",
                        kModule)) {
                    if (auto state = yang::child(*sessionNode, "state",
                            kModule)) {
                        node.pppDaemonReachable = yang::boolean(*state,
                            "daemon-reachable", kModule);
                        node.pppSessionPhase = leaf(*state, "phase");
                        node.pppSessionError = leaf(*state, "error");
                        if (node.pppSessionError.empty())
                            node.pppSessionError = leaf(*state,
                                "last-error");
                        node.pppBypassNode = leaf(*state, "bypass-node");
                        node.pppLocalAddress = leaf(*state,
                            "local-address");
                        node.pppPeerAddress = leaf(*state,
                            "peer-address");
                        node.pppPrimaryDns = leaf(*state, "primary-dns");
                        node.pppSecondaryDns = leaf(*state,
                            "secondary-dns");
                        node.pppCompression = leaf(*state, "compression");
                        node.pppMultilinkBundle = leaf(*state,
                            "multilink-bundle");
                        node.pppLinksUp = optionalUnsignedLeaf(*state,
                            "links-up");
                    }
                }
            }
            result.configured.push_back(std::move(node));
        }
        for (auto entry : yang::children(*container, "connection", kModule)) {
            result.connections.push_back({ leaf(entry, "node"),
                leaf(entry, "hook"), leaf(entry, "peer-node"),
                leaf(entry, "peer-hook") });
        }
        if (auto state = yang::child(*container, "state", kModule)) {
            for (auto entry : yang::children(*state, "node", kModule)) {
                NetgraphNodeState node;
                node.id = unsignedLeaf(entry, "id");
                node.name = leaf(entry, "name");
                node.type = leaf(entry, "type");
                node.hookCount = unsignedLeaf(entry, "hook-count");
                for (auto hook : yang::children(entry, "hook", kModule)) {
                    node.hooks.push_back({ leaf(hook, "name"),
                        leaf(hook, "peer-node"), leaf(hook, "peer-hook"),
                        unsignedLeaf(hook, "peer-id"),
                        leaf(hook, "peer-type") });
                }
                result.nodes.push_back(std::move(node));
            }
            for (auto entry : yang::children(*state, "type", kModule)) {
                result.types.push_back(
                    { leaf(entry, "name"), unsignedLeaf(entry, "hook-count") });
            }
        }
        return result;
    } catch (const std::exception& e) {
        return fail(std::string("netgraph state: ") + e.what());
    }
}

Result<> NetconfSession::applyNetgraphEdits(
    const std::vector<NetgraphEdit>& edits, bool commit)
{
    auto leafEdits = netgraphLeafEdits(edits);
    if (!leafEdits)
        return std::unexpected(leafEdits.error());
    if (leafEdits->empty())
        return {};
    return applyLeafEdits(*leafEdits, commit);
}

} // namespace stelleri::client
