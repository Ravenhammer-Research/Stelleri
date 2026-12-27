#include "client/Netconf.hpp"

#include "core/YangUtils.hpp"

#include <libnetconf2-cpp/netconf-client.hpp>

#include <cstdlib>

namespace stelleri::client {
namespace {

constexpr const char* kModule = "stelleri-wireless";

std::string leaf(const libyang::DataNode& parent, const char* name)
{
    return yang::value(parent, name, kModule).value_or("");
}

std::optional<std::int32_t> signedLeaf(const libyang::DataNode& parent,
    const char* name)
{
    auto text = yang::value(parent, name, kModule);
    if (!text) {
        return std::nullopt;
    }
    return static_cast<std::int32_t>(std::strtol(text->c_str(), nullptr, 10));
}

std::uint32_t unsignedLeaf(const libyang::DataNode& parent, const char* name)
{
    auto text = yang::value(parent, name, kModule);
    return text ? static_cast<std::uint32_t>(
                      std::strtoul(text->c_str(), nullptr, 10))
                : 0;
}

std::optional<libyang::DataNode> interfacesNode(
    const std::optional<libyang::DataNode>& data)
{
    if (!data) {
        return std::nullopt;
    }
    for (auto sibling : data->siblings()) {
        if (sibling.schema().name() == "interfaces"
            && sibling.schema().module().name() == "ietf-interfaces") {
            return sibling;
        }
    }
    return std::nullopt;
}

/// XPath string literal for a list key value.
std::string keyLiteral(const std::string& value)
{
    if (value.find('\'') == std::string::npos) {
        return "'" + value + "'";
    }
    return "\"" + value + "\"";
}

} // namespace

Result<std::vector<WirelessState>> NetconfSession::wirelessStates()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational,
            std::nullopt);
        std::vector<WirelessState> result;
        auto interfaces = interfacesNode(data);
        if (!interfaces) {
            return result;
        }
        for (auto iface
             : yang::children(*interfaces, "interface", "ietf-interfaces")) {
            auto wireless = yang::child(iface, "wireless", kModule);
            if (!wireless) {
                continue;
            }
            auto stateNode = yang::child(*wireless, "state", kModule);
            if (!stateNode) {
                continue;
            }
            WirelessState state;
            state.interface
                = yang::value(iface, "name", "ietf-interfaces").value_or("");
            state.available = true;
            state.wpaSupplicantAvailable
                = yang::boolean(*stateNode, "wpa-supplicant-available",
                      kModule)
                    .value_or(false);
            state.clientState
                = yang::identitySuffix(leaf(*stateNode, "client-state"));
            state.wpaState = leaf(*stateNode, "wpa-state");
            state.ssid = leaf(*stateNode, "ssid");
            state.bssid = leaf(*stateNode, "bssid");
            state.frequency = unsignedLeaf(*stateNode, "frequency");
            state.channel = unsignedLeaf(*stateNode, "channel");
            state.operatingFrequency = yang::identitySuffix(
                leaf(*stateNode, "operating-frequency"));
            state.signalDb = signedLeaf(*stateNode, "signal-db");
            state.noiseDb = signedLeaf(*stateNode, "noise-db");
            if (auto txRate = yang::value(*stateNode, "tx-rate-mbps",
                    kModule)) {
                state.txRateMbps = std::strtod(txRate->c_str(), nullptr);
            }
            state.keyManagement = leaf(*stateNode, "key-management");
            state.pairwiseCipher = leaf(*stateNode, "pairwise-cipher");
            state.groupCipher = leaf(*stateNode, "group-cipher");
            state.parentDevice = leaf(*stateNode, "parent-device");
            for (auto node
                 : yang::children(*stateNode, "scan-result", kModule)) {
                WirelessScanResult scan;
                scan.interface = state.interface;
                scan.bssid = leaf(node, "bssid");
                scan.ssid = leaf(node, "ssid");
                scan.frequency = unsignedLeaf(node, "frequency");
                scan.channel = unsignedLeaf(node, "channel");
                scan.operatingFrequency = yang::identitySuffix(
                    leaf(node, "operating-frequency"));
                scan.signalDb = signedLeaf(node, "signal-db");
                scan.noiseDb = signedLeaf(node, "noise-db");
                scan.security = leaf(node, "security");
                scan.keyManagement
                    = yang::values(node, "key-management", kModule);
                scan.privacy
                    = yang::boolean(node, "privacy", kModule).value_or(false);
                if (!scan.bssid.empty()) {
                    state.scanResults.push_back(std::move(scan));
                }
            }
            if (!state.interface.empty()) {
                result.push_back(std::move(state));
            }
        }
        return result;
    } catch (const std::exception& exception) {
        return fail(std::string("cannot read wireless state: ")
            + exception.what());
    }
}

Result<std::vector<WirelessNetwork>> NetconfSession::wirelessNetworks()
{
    try {
        auto data = session_->get();
        std::vector<WirelessNetwork> result;
        auto interfaces = interfacesNode(data);
        if (!interfaces) {
            return result;
        }
        for (auto iface
             : yang::children(*interfaces, "interface", "ietf-interfaces")) {
            auto wireless = yang::child(iface, "wireless", kModule);
            if (!wireless) {
                continue;
            }
            const std::string name
                = yang::value(iface, "name", "ietf-interfaces").value_or("");
            for (auto node : yang::children(*wireless, "network", kModule)) {
                WirelessNetwork network;
                network.interface = name;
                network.ssid = leaf(node, "ssid");
                network.security = leaf(node, "security");
                network.enabled
                    = yang::boolean(node, "enabled", kModule).value_or(true);
                network.priority = signedLeaf(node, "priority").value_or(0);
                network.hidden
                    = yang::boolean(node, "hidden", kModule).value_or(false);
                network.bssid = leaf(node, "bssid");
                for (const auto& frequency
                     : yang::values(node, "frequency", kModule)) {
                    network.frequencies.push_back(
                        static_cast<std::uint32_t>(
                            std::strtoul(frequency.c_str(), nullptr, 10)));
                }
                if (auto eap = yang::child(node, "eap", kModule)) {
                    network.eapMethod = leaf(*eap, "method");
                    network.identity = leaf(*eap, "identity");
                }
                if (!network.ssid.empty()) {
                    result.push_back(std::move(network));
                }
            }
        }
        return result;
    } catch (const std::exception& exception) {
        return fail(std::string("cannot read wireless networks: ")
            + exception.what());
    }
}

Result<> NetconfSession::applyWirelessEdits(
    const std::vector<WirelessEdit>& edits, bool commit)
{
    std::vector<LeafEdit> leafEdits;
    const auto set = [&leafEdits](const std::string& path,
                         const std::string& value) {
        leafEdits.push_back(LeafEdit{path, value, "merge"});
    };
    for (const auto& edit : edits) {
        if (edit.interface.empty()) {
            return fail("wireless edit requires an interface name");
        }
        const std::string base = "/ietf-interfaces:interfaces/interface[name="
            + keyLiteral(edit.interface) + "]";
        const std::string wireless = base + "/stelleri-wireless:wireless";
        if (edit.remove && edit.ssid.empty()) {
            leafEdits.push_back(LeafEdit{wireless, std::nullopt, "delete"});
            continue;
        }
        // The augment only exists on ieee80211 entries.
        set(base + "/type", "iana-if-type:ieee80211");
        if (edit.country) {
            set(wireless + "/country", *edit.country);
        }
        if (edit.roaming) {
            set(wireless + "/roaming", *edit.roaming);
        }
        if (edit.powerSave) {
            set(wireless + "/power-save", *edit.powerSave ? "true" : "false");
        }
        if (edit.backgroundScan) {
            set(wireless + "/background-scan",
                *edit.backgroundScan ? "true" : "false");
        }
        if (edit.ssid.empty()) {
            continue;
        }
        const std::string network = wireless + "/network[ssid="
            + keyLiteral(edit.ssid) + "]";
        if (edit.remove) {
            leafEdits.push_back(LeafEdit{network, std::nullopt, "delete"});
            continue;
        }
        if (!edit.security) {
            return fail("wireless network edit for '" + edit.ssid
                + "' requires a security mode");
        }
        set(network + "/ssid", edit.ssid);
        set(network + "/security", *edit.security);
        if (edit.enabled) {
            set(network + "/enabled", *edit.enabled ? "true" : "false");
        }
        if (edit.priority) {
            set(network + "/priority", std::to_string(*edit.priority));
        }
        if (edit.hidden) {
            set(network + "/hidden", *edit.hidden ? "true" : "false");
        }
        if (edit.bssid) {
            set(network + "/bssid", *edit.bssid);
        }
        for (const auto frequency : edit.frequencies) {
            set(network + "/frequency", std::to_string(frequency));
        }
        if (edit.passphrase) {
            set(network + "/passphrase", *edit.passphrase);
        }
        if (edit.managementFrameProtection) {
            set(network + "/management-frame-protection",
                *edit.managementFrameProtection);
        }
        const std::string eap = network + "/eap";
        if (edit.eapMethod) {
            set(eap + "/method", *edit.eapMethod);
        }
        if (edit.identity) {
            set(eap + "/identity", *edit.identity);
        }
        if (edit.anonymousIdentity) {
            set(eap + "/anonymous-identity", *edit.anonymousIdentity);
        }
        if (edit.password) {
            set(eap + "/password", *edit.password);
        }
        if (edit.phase2) {
            set(eap + "/phase2", *edit.phase2);
        }
        if (edit.caCertificate) {
            set(eap + "/ca-certificate", *edit.caCertificate);
        }
        if (edit.clientCertificate) {
            set(eap + "/client-certificate", *edit.clientCertificate);
        }
        if (edit.privateKey) {
            set(eap + "/private-key", *edit.privateKey);
        }
        if (edit.privateKeyPassphrase) {
            set(eap + "/private-key-passphrase",
                *edit.privateKeyPassphrase);
        }
        if (edit.domainSuffixMatch) {
            set(eap + "/domain-suffix-match", *edit.domainSuffixMatch);
        }
    }
    if (leafEdits.empty()) {
        return {};
    }
    return applyLeafEdits(leafEdits, commit);
}

} // namespace stelleri::client
