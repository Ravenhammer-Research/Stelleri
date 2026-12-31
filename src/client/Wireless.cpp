#include "client/Netconf.hpp"

#include "core/YangUtils.hpp"

#include <libnetconf2-cpp/netconf-client.hpp>

#include <cstdio>
#include <cstdlib>
#include <format>
#include <set>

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
    return std::format("'{}'", value);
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
                                it->second = std::format("{},{}", it->second, value);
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
                                prefix = std::format("{}[{}='{}']",
                                    name, childNode.schema().name(), childNode.asTerm().valueStr());
                                break;
                            }
                        }
                        if (name == "desired-channel") {
                            prefix = name;
                        }
                        for (auto childNode :
                             node.immediateChildren()) {
                            if (childNode.isTerm()) {
                                state.longTail[std::format("{}/{}", prefix, childNode.schema().name())]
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
        return fail(std::string("cannot read wireless state: ") + exception.what());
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
        return fail(std::string("cannot read wireless networks: ") + exception.what());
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
        const std::string base = std::format(
            "/ietf-interfaces:interfaces/interface[name={}]", keyLiteral(edit.interface));
        const std::string wireless = std::format("{}/stelleri-wireless:wireless", base);
        if (edit.remove && edit.ssid.empty()) {
            leafEdits.push_back(LeafEdit{wireless, std::nullopt, "delete"});
            continue;
        }
        // The augment only exists on ieee80211 entries.
        set(std::format("{}/type", base), "iana-if-type:ieee80211");
        if (edit.mode) {
            set(std::format("{}/mode", wireless), *edit.mode);
        }
        if (edit.parentDevice) {
            set(std::format("{}/parent-device", wireless), *edit.parentDevice);
            // The parent-device leafref targets the radio list;
            // ensure the radio entry exists in configuration too
            // (require-instance is false, but an explicit entry is
            // where radio config leaves would go and keeps the
            // reference resolvable in the candidate).
            set(std::format("/stelleri-wireless:wireless/radio[name={}]/name",
                    keyLiteral(*edit.parentDevice)),
                *edit.parentDevice);
        }
        if (edit.macAddress) {
            set(std::format("{}/mac-address", wireless), *edit.macAddress);
        }
        if (edit.uniqueBssid) {
            set(std::format("{}/unique-bssid", wireless),
                *edit.uniqueBssid ? "true" : "false");
        }
        if (edit.vapBssid) {
            set(std::format("{}/vap-bssid", wireless), *edit.vapBssid);
        }
        if (edit.beacons) {
            set(std::format("{}/beacons", wireless), *edit.beacons ? "true" : "false");
        }
        if (edit.country) {
            set(std::format("{}/country", wireless), *edit.country);
        }
        if (edit.scanIntervalSeconds) {
            set(std::format("{}/scan-interval", wireless),
                std::to_string(*edit.scanIntervalSeconds));
        }
        if (edit.bgscanThresholdDb) {
            set(std::format("{}/roam-thresholds/signal-threshold-db", wireless),
                std::to_string(*edit.bgscanThresholdDb));
        }
        if (edit.bgscanShortIntervalSeconds) {
            set(std::format("{}/roam-thresholds/short-interval", wireless),
                std::to_string(*edit.bgscanShortIntervalSeconds));
        }
        if (edit.bgscanLongIntervalSeconds) {
            set(std::format("{}/roam-thresholds/long-interval", wireless),
                std::to_string(*edit.bgscanLongIntervalSeconds));
        }
        if (edit.relativeRssi) {
            set(std::format("{}/roam-thresholds/relative-rssi", wireless),
                std::to_string(*edit.relativeRssi));
        }
        if (edit.roaming) {
            set(std::format("{}/roaming", wireless), *edit.roaming);
        }
        if (edit.powerSave) {
            set(std::format("{}/power-save", wireless), *edit.powerSave ? "true" : "false");
        }
        if (edit.backgroundScan) {
            set(std::format("{}/background-scan", wireless),
                *edit.backgroundScan ? "true" : "false");
        }
        const std::string longTail = std::format("{}/long-tail", wireless);
        for (const auto& [path, value] : edit.longTail) {
            if (!validLongTailPath(path)) {
                return fail(std::format("invalid wireless long-tail leaf path '{}'", path));
            }
            set(std::format("{}/{}", longTail, path), value);
        }
        for (const auto& [name, values] : edit.longTailLists) {
            if (name != "chan-list" && name != "mac-acl-entry") {
                return fail(std::format(
                    "wireless long-tail leaf-list '{}' is not chan-list or mac-acl-entry", name));
            }
            for (const auto& value : values) {
                set(std::format("{}/{}", longTail, name), value);
            }
        }
        for (const auto& path : edit.removeLongTailFields) {
            if (!validLongTailPath(path)) {
                return fail(std::format("invalid wireless long-tail leaf path '{}'", path));
            }
            leafEdits.push_back(
                LeafEdit{std::format("{}/{}", longTail, path), std::nullopt, "delete"});
        }
        if (edit.ssid.empty()) {
            continue;
        }
        const std::string network = std::format("{}/network[ssid={}]", wireless, keyLiteral(edit.ssid));
        if (edit.remove) {
            leafEdits.push_back(LeafEdit{network, std::nullopt, "delete"});
            continue;
        }
        if (!edit.security) {
            return fail(std::format(
                "wireless network edit for '{}' requires a security mode", edit.ssid));
        }
        set(std::format("{}/ssid", network), edit.ssid);
        set(std::format("{}/security", network), *edit.security);
        if (edit.enabled) {
            set(std::format("{}/enabled", network), *edit.enabled ? "true" : "false");
        }
        if (edit.priority) {
            set(std::format("{}/priority", network), std::to_string(*edit.priority));
        }
        if (edit.hidden) {
            set(std::format("{}/hidden", network), *edit.hidden ? "true" : "false");
        }
        if (edit.bssid) {
            set(std::format("{}/bssid", network), *edit.bssid);
        }
        for (const auto frequency : edit.frequencies) {
            set(std::format("{}/frequency", network), std::to_string(frequency));
        }
        if (edit.passphrase) {
            set(std::format("{}/passphrase", network), *edit.passphrase);
        }
        if (edit.passphraseKeystoreRef) {
            set(std::format("{}/passphrase-keystore-ref", network),
                *edit.passphraseKeystoreRef);
        }
        if (edit.fastTransition) {
            set(std::format("{}/fast-transition", network),
                *edit.fastTransition ? "true" : "false");
        }
        if (edit.proactiveKeyCaching) {
            set(std::format("{}/proactive-key-caching", network),
                *edit.proactiveKeyCaching ? "true" : "false");
        }
        if (edit.fils) {
            set(std::format("{}/fils", network), *edit.fils ? "true" : "false");
        }
        if (edit.wpsDisabled) {
            set(std::format("{}/wps-disabled", network),
                *edit.wpsDisabled ? "true" : "false");
        }
        if (edit.dppConnector) {
            set(std::format("{}/dpp-connector", network), *edit.dppConnector);
        }
        if (edit.dppCsign) {
            set(std::format("{}/dpp-csign", network), *edit.dppCsign);
        }
        if (edit.dppNetAccessKey) {
            set(std::format("{}/dpp-netaccesskey", network), *edit.dppNetAccessKey);
        }
        if (edit.managementFrameProtection) {
            set(std::format("{}/management-frame-protection", network),
                *edit.managementFrameProtection);
        }
        const std::string eap = std::format("{}/eap", network);
        if (edit.eapMethod) {
            set(std::format("{}/method", eap), *edit.eapMethod);
        }
        if (edit.identity) {
            set(std::format("{}/identity", eap), *edit.identity);
        }
        if (edit.anonymousIdentity) {
            set(std::format("{}/anonymous-identity", eap), *edit.anonymousIdentity);
        }
        if (edit.password) {
            set(std::format("{}/password", eap), *edit.password);
        }
        if (edit.phase2) {
            set(std::format("{}/phase2", eap), *edit.phase2);
        }
        if (edit.caCertificate) {
            set(std::format("{}/ca-certificate", eap), *edit.caCertificate);
        }
        if (edit.clientCertificate) {
            set(std::format("{}/client-certificate", eap), *edit.clientCertificate);
        }
        if (edit.privateKey) {
            set(std::format("{}/private-key", eap), *edit.privateKey);
        }
        if (edit.privateKeyPassphrase) {
            set(std::format("{}/private-key-passphrase", eap),
                *edit.privateKeyPassphrase);
        }
        if (edit.domainSuffixMatch) {
            set(std::format("{}/domain-suffix-match", eap), *edit.domainSuffixMatch);
        }
        if (edit.passwordKeystoreRef) {
            set(std::format("{}/password-keystore-ref", eap), *edit.passwordKeystoreRef);
        }
        if (edit.pin) {
            set(std::format("{}/pin", eap), *edit.pin);
        }
        if (edit.phase1) {
            set(std::format("{}/phase1", eap), *edit.phase1);
        }
        if (edit.pacFile) {
            set(std::format("{}/pac-file", eap), *edit.pacFile);
        }
        if (edit.keyId) {
            set(std::format("{}/key-id", eap), *edit.keyId);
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
        return fail(std::string("cannot read wireless radios: ") + exception.what());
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
        const std::string base = std::format(
            "/stelleri-wireless:wireless/radio[name={}]", keyLiteral(edit.name));
        if (edit.remove) {
            leafEdits.push_back(LeafEdit{base, std::nullopt, "delete"});
            continue;
        }
        leafEdits.push_back(LeafEdit{std::format("{}/name", base), edit.name, "merge"});
        if (edit.country) {
            leafEdits.push_back(
                LeafEdit{std::format("{}/country", base), *edit.country, "merge"});
        }
        if (edit.regdomain) {
            leafEdits.push_back(
                LeafEdit{std::format("{}/regdomain", base), *edit.regdomain, "merge"});
        }
        if (edit.txPowerMaxDb) {
            char buffer[32] = {};
            std::snprintf(buffer, sizeof(buffer), "%.1f",
                *edit.txPowerMaxDb);
            leafEdits.push_back(
                LeafEdit{std::format("{}/tx-power-max", base), buffer, "merge"});
        }
        for (const auto& field : edit.removeFields) {
            if (field != "country" && field != "regdomain"
                && field != "tx-power-max") {
                return fail(std::format(
                    "cannot delete wireless radio field '{}' (want country/regdomain/tx-power-max)", field));
            }
            leafEdits.push_back(
                LeafEdit{std::format("{}/{}", base, field), std::nullopt, "delete"});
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
