#include "client/Netconf.hpp"

#include "core/YangUtils.hpp"

#include <libnetconf2-cpp/netconf-client.hpp>

#include <cstdio>
#include <set>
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
            state.operatingMode = leaf(*stateNode, "operating-mode");
            state.country = leaf(*stateNode, "country");
            if (auto sku = yang::value(*stateNode, "regdomain-sku",
                    kModule)) {
                state.regdomainSku = static_cast<std::uint32_t>(
                    std::strtoul(sku->c_str(), nullptr, 10));
            }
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
                if (auto beacon = yang::value(node,
                        "beacon-interval-ms", kModule)) {
                    scan.beaconIntervalMs = static_cast<std::uint32_t>(
                        std::strtoul(beacon->c_str(), nullptr, 10));
                }
                if (!scan.bssid.empty()) {
                    state.scanResults.push_back(std::move(scan));
                }
            }
            if (auto longTail = yang::child(*wireless, "long-tail",
                    kModule)) {
                if (auto ltState = yang::child(*longTail, "state",
                        kModule)) {
                    for (auto node : ltState->immediateChildren()) {
                        const std::string name = node.schema().name();
                        if (node.isTerm()) {
                            // Leaf-list entries comma-join.
                            const std::string value
                                = node.asTerm().valueStr();
                            auto [it, inserted]
                                = state.longTail.emplace(name, value);
                            if (!inserted) {
                                it->second += "," + value;
                            }
                            continue;
                        }
                        // Container/list entry: flatten its
                        // term leaves under name[key]/leaf (key
                        // is the first term leaf, when present).
                        std::string prefix = name;
                        for (auto childNode :
                             node.immediateChildren()) {
                            if (childNode.isTerm()) {
                                prefix = name + "["
                                    + childNode.schema().name() + "='"
                                    + childNode.asTerm().valueStr()
                                    + "']";
                                break;
                            }
                        }
                        if (name == "desired-channel") {
                            prefix = name;
                        }
                        for (auto childNode :
                             node.immediateChildren()) {
                            if (childNode.isTerm()) {
                                state.longTail[prefix + "/"
                                    + childNode.schema().name()]
                                    = childNode.asTerm().valueStr();
                            }
                        }
                    }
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
                network.fastTransition
                    = yang::boolean(node, "fast-transition", kModule)
                          .value_or(false);
                network.fils
                    = yang::boolean(node, "fils", kModule).value_or(false);
                network.mode = leaf(*wireless, "mode");
                network.parentDevice = leaf(*wireless, "parent-device");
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


/// Long-tail leaf allowlist for typed edits: first path segment
/// must be one of these (scalar leaves, desired-channel,
/// tx-params/roam-params/wme-ac/wep-key/app-ie lists, and the
/// chan-list/mac-acl-entry leaf-lists). Deeper segments are
/// shape-checked only; libyang validates the actual leaf.
bool validLongTailPath(const std::string& path)
{
    static const std::set<std::string> kFirst = {
        "ampdu-tx", "ampdu-rx", "amsdu-tx", "amsdu-rx", "vht",
        "vht40", "vht80", "vht160", "vht80p80", "vht-stbc-tx",
        "vht-stbc-rx", "ht-compat", "short-gi", "rifs",
        "greenfield", "stbc", "ldpc", "uapsd", "pure-g", "pure-n",
        "ap-bridge", "hide-ssid", "inactivity", "tsn", "dwds",
        "burst", "fast-frames", "dynamic-turbo", "dfs", "dotd",
        "doth", "wps", "quiet", "mesh-peering", "mesh-forward",
        "mesh-gate", "wme", "ampdu-density", "ampdu-limit",
        "amsdu-limit", "ht-conf", "smps", "ht-prot-mode",
        "prot-mode", "auth-mode", "station-name",
        "desired-channel", "chan-list", "beacon-interval",
        "dtim-period", "bmiss-threshold", "bgscan-idle",
        "bgscan-interval", "scan-valid", "frag-threshold",
        "rts-threshold", "powersave-sleep", "quiet-period",
        "quiet-count", "quiet-offset", "quiet-duration",
        "mesh-ttl", "hwmp-max-hops", "hwmp-ttl", "tdma-slot",
        "tdma-slot-count", "tdma-slot-length",
        "tdma-beacon-interval", "wep-tx-key", "tx-power",
        "wep-mode", "mesh-id", "mesh-metric", "mesh-path",
        "hwmp-root-mode", "mac-acl-policy", "mac-acl-entry",
        "tx-params", "roam-params", "wme-ac", "wep-key", "app-ie",
    };
    if (path.empty() || path.front() == '/' || path.back() == '/'
        || path.find("..") != std::string::npos
        || path.find("//") != std::string::npos
        || path.find(':') != std::string::npos) {
        return false;
    }
    for (const char ch : path) {
        const bool ok = (ch >= 'a' && ch <= 'z')
            || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
            || ch == '-' || ch == '_' || ch == '/' || ch == '['
            || ch == ']' || ch == '=' || ch == '\'' || ch == '.';
        if (!ok) {
            return false;
        }
    }
    const auto end = path.find_first_of("/[");
    return kFirst.contains(path.substr(0, end));
}

Result<std::vector<LeafEdit>> wirelessLeafEdits(
    const std::vector<WirelessEdit>& edits)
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
        if (edit.mode) {
            set(wireless + "/mode", *edit.mode);
        }
        if (edit.parentDevice) {
            set(wireless + "/parent-device", *edit.parentDevice);
            // The parent-device leafref targets the radio list;
            // ensure the radio entry exists in configuration too
            // (require-instance is false, but an explicit entry is
            // where radio config leaves would go and keeps the
            // reference resolvable in the candidate).
            set("/stelleri-wireless:wireless/radio[name="
                    + keyLiteral(*edit.parentDevice) + "]/name",
                *edit.parentDevice);
        }
        if (edit.macAddress) {
            set(wireless + "/mac-address", *edit.macAddress);
        }
        if (edit.uniqueBssid) {
            set(wireless + "/unique-bssid",
                *edit.uniqueBssid ? "true" : "false");
        }
        if (edit.vapBssid) {
            set(wireless + "/vap-bssid", *edit.vapBssid);
        }
        if (edit.beacons) {
            set(wireless + "/beacons", *edit.beacons ? "true" : "false");
        }
        if (edit.country) {
            set(wireless + "/country", *edit.country);
        }
        if (edit.scanIntervalSeconds) {
            set(wireless + "/scan-interval",
                std::to_string(*edit.scanIntervalSeconds));
        }
        if (edit.bgscanThresholdDb) {
            set(wireless + "/roam-thresholds/signal-threshold-db",
                std::to_string(*edit.bgscanThresholdDb));
        }
        if (edit.bgscanShortIntervalSeconds) {
            set(wireless + "/roam-thresholds/short-interval",
                std::to_string(*edit.bgscanShortIntervalSeconds));
        }
        if (edit.bgscanLongIntervalSeconds) {
            set(wireless + "/roam-thresholds/long-interval",
                std::to_string(*edit.bgscanLongIntervalSeconds));
        }
        if (edit.relativeRssi) {
            set(wireless + "/roam-thresholds/relative-rssi",
                std::to_string(*edit.relativeRssi));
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
        const std::string longTail = wireless + "/long-tail";
        for (const auto& [path, value] : edit.longTail) {
            if (!validLongTailPath(path)) {
                return fail("invalid wireless long-tail leaf path '"
                    + path + "'");
            }
            set(longTail + "/" + path, value);
        }
        for (const auto& [name, values] : edit.longTailLists) {
            if (name != "chan-list" && name != "mac-acl-entry") {
                return fail("wireless long-tail leaf-list '" + name
                    + "' is not chan-list or mac-acl-entry");
            }
            for (const auto& value : values) {
                set(longTail + "/" + name, value);
            }
        }
        for (const auto& path : edit.removeLongTailFields) {
            if (!validLongTailPath(path)) {
                return fail("invalid wireless long-tail leaf path '"
                    + path + "'");
            }
            leafEdits.push_back(
                LeafEdit{longTail + "/" + path, std::nullopt, "delete"});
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
        if (edit.passphraseKeystoreRef) {
            set(network + "/passphrase-keystore-ref",
                *edit.passphraseKeystoreRef);
        }
        if (edit.fastTransition) {
            set(network + "/fast-transition",
                *edit.fastTransition ? "true" : "false");
        }
        if (edit.proactiveKeyCaching) {
            set(network + "/proactive-key-caching",
                *edit.proactiveKeyCaching ? "true" : "false");
        }
        if (edit.fils) {
            set(network + "/fils", *edit.fils ? "true" : "false");
        }
        if (edit.wpsDisabled) {
            set(network + "/wps-disabled",
                *edit.wpsDisabled ? "true" : "false");
        }
        if (edit.dppConnector) {
            set(network + "/dpp-connector", *edit.dppConnector);
        }
        if (edit.dppCsign) {
            set(network + "/dpp-csign", *edit.dppCsign);
        }
        if (edit.dppNetAccessKey) {
            set(network + "/dpp-netaccesskey", *edit.dppNetAccessKey);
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
        if (edit.passwordKeystoreRef) {
            set(eap + "/password-keystore-ref", *edit.passwordKeystoreRef);
        }
        if (edit.pin) {
            set(eap + "/pin", *edit.pin);
        }
        if (edit.phase1) {
            set(eap + "/phase1", *edit.phase1);
        }
        if (edit.pacFile) {
            set(eap + "/pac-file", *edit.pacFile);
        }
        if (edit.keyId) {
            set(eap + "/key-id", *edit.keyId);
        }
    }
    return leafEdits;
}

Result<> NetconfSession::applyWirelessEdits(
    const std::vector<WirelessEdit>& edits, bool commit)
{
    auto leafEdits = wirelessLeafEdits(edits);
    if (!leafEdits) {
        return std::unexpected(leafEdits.error());
    }
    if (leafEdits->empty()) {
        return {};
    }
    return applyLeafEdits(*leafEdits, commit);
}


Result<std::vector<WirelessRadio>> NetconfSession::wirelessRadios()
{
    try {
        auto data = session_->getData(libnetconf::NmdaDatastore::Operational,
            std::nullopt);
        std::vector<WirelessRadio> result;
        if (!data) {
            return result;
        }
        std::optional<libyang::DataNode> container;
        for (auto sibling : data->siblings()) {
            if (sibling.schema().name() == "wireless"
                && sibling.schema().module().name() == kModule) {
                container = sibling;
                break;
            }
        }
        if (!container) {
            return result;
        }
        const auto decimalLeaf = [](const libyang::DataNode& parent,
                                     const char* name)
            -> std::optional<double> {
            auto text = yang::value(parent, name, kModule);
            if (!text) {
                return std::nullopt;
            }
            return std::strtod(text->c_str(), nullptr);
        };
        for (auto node : yang::children(*container, "radio", kModule)) {
            WirelessRadio radio;
            radio.name = leaf(node, "name");
            radio.configuredCountry = leaf(node, "country");
            radio.configuredRegdomain = leaf(node, "regdomain");
            radio.configuredTxPowerMaxDb
                = decimalLeaf(node, "tx-power-max");
            if (auto stateNode = yang::child(node, "state", kModule)) {
                radio.driver = leaf(*stateNode, "driver");
                radio.present
                    = yang::boolean(*stateNode, "present", kModule)
                          .value_or(false);
                radio.vaps = yang::values(*stateNode, "vap", kModule);
                radio.supportedModes
                    = yang::values(*stateNode, "supported-mode", kModule);
                for (const auto& band
                     : yang::values(*stateNode, "band", kModule)) {
                    radio.bands.push_back(yang::identitySuffix(band));
                }
                radio.capabilities
                    = yang::values(*stateNode, "capability", kModule);
                radio.cryptoCapabilities = yang::values(*stateNode,
                    "crypto-capability", kModule);
                const auto caps = [&stateNode](const char* name)
                    -> std::optional<std::uint32_t> {
                    auto text = yang::value(*stateNode, name, kModule);
                    if (!text) {
                        return std::nullopt;
                    }
                    return static_cast<std::uint32_t>(
                        std::strtoul(text->c_str(), nullptr, 10));
                };
                radio.driverCaps = caps("driver-caps");
                radio.cryptoCaps = caps("crypto-caps");
                radio.htCaps = caps("ht-caps");
                radio.vhtCaps = caps("vht-caps");
                radio.country = leaf(*stateNode, "country");
                radio.regdomainSku = caps("regdomain-sku");
                radio.txPowerDb = decimalLeaf(*stateNode, "tx-power");
                radio.txPowerMaxDb
                    = decimalLeaf(*stateNode, "tx-power-max");
                radio.channelsTruncated
                    = yang::boolean(*stateNode, "channels-truncated",
                          kModule)
                          .value_or(false);
                for (auto channelNode
                     : yang::children(*stateNode, "channel", kModule)) {
                    WirelessRadioChannel channel;
                    channel.frequency
                        = unsignedLeaf(channelNode, "frequency");
                    channel.channel
                        = unsignedLeaf(channelNode, "channel");
                    channel.flags = unsignedLeaf(channelNode, "flags");
                    channel.operatingFrequency = yang::identitySuffix(
                        leaf(channelNode, "operating-frequency"));
                    channel.widthMhz
                        = unsignedLeaf(channelNode, "width");
                    channel.maxTxPowerDb
                        = decimalLeaf(channelNode, "max-tx-power");
                    radio.channels.push_back(std::move(channel));
                }
            }
            if (!radio.name.empty()) {
                result.push_back(std::move(radio));
            }
        }
        return result;
    } catch (const std::exception& exception) {
        return fail(std::string("cannot read wireless radios: ")
            + exception.what());
    }
}

Result<std::vector<LeafEdit>> wirelessRadioLeafEdits(
    const std::vector<WirelessRadioEdit>& edits)
{
    std::vector<LeafEdit> leafEdits;
    for (const auto& edit : edits) {
        if (edit.name.empty()) {
            return fail("wireless radio edit requires a radio name");
        }
        const std::string base = "/stelleri-wireless:wireless/radio[name="
            + keyLiteral(edit.name) + "]";
        if (edit.remove) {
            leafEdits.push_back(LeafEdit{base, std::nullopt, "delete"});
            continue;
        }
        leafEdits.push_back(LeafEdit{base + "/name", edit.name, "merge"});
        if (edit.country) {
            leafEdits.push_back(
                LeafEdit{base + "/country", *edit.country, "merge"});
        }
        if (edit.regdomain) {
            leafEdits.push_back(
                LeafEdit{base + "/regdomain", *edit.regdomain, "merge"});
        }
        if (edit.txPowerMaxDb) {
            char buffer[32] = {};
            std::snprintf(buffer, sizeof(buffer), "%.1f",
                *edit.txPowerMaxDb);
            leafEdits.push_back(
                LeafEdit{base + "/tx-power-max", buffer, "merge"});
        }
        for (const auto& field : edit.removeFields) {
            if (field != "country" && field != "regdomain"
                && field != "tx-power-max") {
                return fail("cannot delete wireless radio field '"
                    + field + "' (want country/regdomain/tx-power-max)");
            }
            leafEdits.push_back(
                LeafEdit{base + "/" + field, std::nullopt, "delete"});
        }
    }
    return leafEdits;
}

Result<> NetconfSession::applyWirelessRadioEdits(
    const std::vector<WirelessRadioEdit>& edits, bool commit)
{
    auto leafEdits = wirelessRadioLeafEdits(edits);
    if (!leafEdits) {
        return std::unexpected(leafEdits.error());
    }
    if (leafEdits->empty()) {
        return {};
    }
    return applyLeafEdits(*leafEdits, commit);
}


// stelleri-wireless RPCs (wireless-scan / wps-push-button / wps-pin /
// dpp-bootstrap-qr-code): input trees are libyang data nodes built
// by sendNetconfRpc, output read back as data nodes. No XML text.
Result<std::vector<WirelessScanResult>> NetconfSession::wirelessScan(
    const std::string& interface)
{
    if (interface.empty()) {
        return fail("wireless-scan requires an interface");
    }
    auto output = sendNetconfRpc(kModule, "wireless-scan",
        {{"interface", interface}});
    if (!output) {
        return std::unexpected(output.error());
    }
    std::vector<WirelessScanResult> result;
    if (!*output) {
        return result;
    }
    for (auto node : yang::children(**output, "scan-result", kModule)) {
        WirelessScanResult scan;
        scan.interface = interface;
        scan.bssid = leaf(node, "bssid");
        scan.ssid = leaf(node, "ssid");
        scan.frequency = unsignedLeaf(node, "frequency");
        scan.signalDb = signedLeaf(node, "signal-db");
        scan.security = leaf(node, "security");
        if (!scan.bssid.empty()) {
            result.push_back(std::move(scan));
        }
    }
    return result;
}

Result<> NetconfSession::wpsPushButton(const std::string& interface,
    const std::optional<std::string>& bssid)
{
    if (interface.empty()) {
        return fail("wps-push-button requires an interface");
    }
    std::vector<std::pair<std::string, std::optional<std::string>>> leaves = {
        {"interface", interface}};
    if (bssid) {
        leaves.emplace_back("bssid", *bssid);
    }
    return sendNetconfRpcOk(kModule, "wps-push-button", leaves);
}

Result<std::string> NetconfSession::wpsPin(const std::string& interface,
    const std::optional<std::string>& bssid,
    const std::optional<std::string>& pin)
{
    if (interface.empty()) {
        return fail("wps-pin requires an interface");
    }
    if (pin && (pin->empty()
            || pin->find_first_not_of("0123456789") != std::string::npos)) {
        return fail("wps-pin pin must be digits only (schema pattern [0-9]+)");
    }
    std::vector<std::pair<std::string, std::optional<std::string>>> leaves = {
        {"interface", interface}};
    if (bssid) {
        leaves.emplace_back("bssid", *bssid);
    }
    if (pin) {
        leaves.emplace_back("pin", *pin);
    }
    auto output = sendNetconfRpc(kModule, "wps-pin", leaves);
    if (!output) {
        return std::unexpected(output.error());
    }
    if (!*output) {
        return std::string{};
    }
    return yang::value(**output, "pin", kModule).value_or("");
}

Result<> NetconfSession::dppBootstrapQrCode(const std::string& interface,
    const std::string& uri)
{
    if (interface.empty()) {
        return fail("dpp-bootstrap-qr-code requires an interface");
    }
    if (uri.empty()) {
        return fail("dpp-bootstrap-qr-code requires a DPP: bootstrap URI");
    }
    return sendNetconfRpcOk(kModule, "dpp-bootstrap-qr-code",
        {{"interface", interface}, {"uri", uri}});
}

} // namespace stelleri::client
