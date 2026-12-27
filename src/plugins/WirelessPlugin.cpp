#include "plugins/WirelessPlugin.hpp"

#include "core/YangUtils.hpp"
#include "kernel/Interface.hpp"
#include "plugins/LocalYang.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <set>

namespace stelleri {
namespace {

constexpr const char* kModule = "stelleri-wireless";
constexpr const char* kInterfacesRoot = "/ietf-interfaces:interfaces";
constexpr const char* kWirelessRoot = "/stelleri-wireless:wireless";

std::optional<std::string> leaf(const libyang::DataNode& parent,
    const char* name)
{
    return yang::value(parent, name, kModule);
}

std::optional<std::string> base64Decode(const std::string& text)
{
    static constexpr char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    int value = 0;
    int bits = -8;
    for (const char ch : text) {
        if (ch == '=') {
            break;
        }
        const char* pos = std::strchr(table, ch);
        if (pos == nullptr) {
            if (ch == '\n' || ch == ' ' || ch == '\t') {
                continue;
            }
            return std::nullopt;
        }
        value = (value << 6) | static_cast<int>(pos - table);
        bits += 6;
        if (bits >= 0) {
            out.push_back(static_cast<char>((value >> bits) & 0xff));
            bits -= 8;
        }
    }
    return out;
}

/// ietf-keystore cleartext symmetric keys by name, from the same
/// candidate/running tree. Only octet-string-key-format values
/// resolve: the passphrase/password is the raw key bytes. Hidden
/// and encrypted keys are not resolved: stelleri has no
/// key-encryption-key handling, and pretending otherwise would be
/// a silent secret failure -- an unresolved reference reaches the
/// encoder, which fails naming it.
std::map<std::string, std::string> keystoreSecrets(
    const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, std::string> secrets;
    auto keystore = yang::subtree(tree, "/ietf-keystore:keystore");
    if (!keystore) {
        return secrets;
    }
    auto symmetric = yang::child(*keystore, "symmetric-keys", "ietf-keystore");
    if (!symmetric) {
        return secrets;
    }
    for (auto key : yang::children(*symmetric, "symmetric-key",
             "ietf-keystore")) {
        auto name = yang::value(key, "name", "ietf-keystore");
        // key-format/cleartext-symmetric-key come from the
        // ietf-crypto-types symmetric-key-grouping expanded into
        // ietf-keystore, so they carry the keystore module, not
        // ietf-crypto-types; match by name within the list entry.
        auto cleartext = yang::value(key, "cleartext-symmetric-key");
        auto format = yang::value(key, "key-format");
        if (!name || !cleartext || !format
            || yang::identitySuffix(*format)
                != "octet-string-key-format") {
            continue;
        }
        if (auto decoded = base64Decode(*cleartext)) {
            secrets[*name] = *decoded;
        }
    }
    return secrets;
}

kernel::WirelessConfig configFrom(const libyang::DataNode& wireless,
    const std::map<std::string, std::string>& secrets)
{
    kernel::WirelessConfig config;
    config.mode = leaf(wireless, "mode").value_or("");
    if (config.mode == "station") {
        config.mode.clear(); // canonical: empty means station
    }
    config.parentDevice = leaf(wireless, "parent-device");
    config.macAddress = leaf(wireless, "mac-address");
    config.uniqueBssid
        = yang::boolean(wireless, "unique-bssid", kModule).value_or(false);
    config.vapBssid = leaf(wireless, "vap-bssid");
    config.beacons = yang::boolean(wireless, "beacons", kModule);
    config.country = leaf(wireless, "country");
    config.scanIntervalSeconds = yang::u32(wireless, "scan-interval", kModule);
    if (auto thresholds = yang::child(wireless, "roam-thresholds", kModule)) {
        if (auto value = leaf(*thresholds, "signal-threshold-db")) {
            config.bgscanThresholdDb = static_cast<std::int32_t>(
                std::strtol(value->c_str(), nullptr, 10));
        }
        config.bgscanShortIntervalSeconds
            = yang::u32(*thresholds, "short-interval", kModule);
        config.bgscanLongIntervalSeconds
            = yang::u32(*thresholds, "long-interval", kModule);
        if (auto value = leaf(*thresholds, "relative-rssi")) {
            config.relativeRssi = static_cast<std::int32_t>(
                std::strtol(value->c_str(), nullptr, 10));
        }
    }
    config.roaming = leaf(wireless, "roaming").value_or("");
    config.powerSave = yang::boolean(wireless, "power-save", kModule);
    config.backgroundScan
        = yang::boolean(wireless, "background-scan", kModule);
    for (auto node : yang::children(wireless, "network", kModule)) {
        kernel::WirelessNetwork network;
        network.ssid = leaf(node, "ssid").value_or("");
        network.security = leaf(node, "security").value_or("");
        network.enabled
            = yang::boolean(node, "enabled", kModule).value_or(true);
        if (auto priority = leaf(node, "priority")) {
            network.priority = static_cast<std::int32_t>(
                std::strtol(priority->c_str(), nullptr, 10));
        }
        network.hidden
            = yang::boolean(node, "hidden", kModule).value_or(false);
        network.bssid = leaf(node, "bssid");
        for (const auto& frequency
             : yang::values(node, "frequency", kModule)) {
            network.frequencies.push_back(static_cast<std::uint32_t>(
                std::strtoul(frequency.c_str(), nullptr, 10)));
        }
        network.passphrase = leaf(node, "passphrase");
        network.passphraseKeystoreRef
            = leaf(node, "passphrase-keystore-ref");
        if (network.passphraseKeystoreRef && !network.passphrase) {
            if (auto it = secrets.find(*network.passphraseKeystoreRef);
                it != secrets.end()) {
                network.passphrase = it->second;
            }
        }
        network.fastTransition
            = yang::boolean(node, "fast-transition", kModule).value_or(false);
        network.proactiveKeyCaching
            = yang::boolean(node, "proactive-key-caching", kModule);
        network.fils = yang::boolean(node, "fils", kModule).value_or(false);
        network.wpsDisabled
            = yang::boolean(node, "wps-disabled", kModule).value_or(false);
        network.dppConnector = leaf(node, "dpp-connector");
        network.dppCsign = leaf(node, "dpp-csign");
        network.dppNetAccessKey = leaf(node, "dpp-netaccesskey");
        network.managementFrameProtection
            = leaf(node, "management-frame-protection").value_or("");
        if (auto eap = yang::child(node, "eap", kModule)) {
            network.eapMethod = leaf(*eap, "method").value_or("");
            network.identity = leaf(*eap, "identity");
            network.anonymousIdentity = leaf(*eap, "anonymous-identity");
            network.password = leaf(*eap, "password");
            network.phase2 = leaf(*eap, "phase2");
            network.caCertificate = leaf(*eap, "ca-certificate");
            network.clientCertificate = leaf(*eap, "client-certificate");
            network.privateKey = leaf(*eap, "private-key");
            network.privateKeyPassphrase
                = leaf(*eap, "private-key-passphrase");
            network.domainSuffixMatch = leaf(*eap, "domain-suffix-match");
            network.passwordKeystoreRef
                = leaf(*eap, "password-keystore-ref");
            if (network.passwordKeystoreRef && !network.password) {
                if (auto it = secrets.find(*network.passwordKeystoreRef);
                    it != secrets.end()) {
                    network.password = it->second;
                }
            }
            network.pin = leaf(*eap, "pin");
            network.phase1 = leaf(*eap, "phase1");
            network.pacFile = leaf(*eap, "pac-file");
            network.keyId = leaf(*eap, "key-id");
        }
        config.networks.push_back(std::move(network));
    }
    return config;
}

bool configsEqual(const kernel::WirelessConfig& a,
    const kernel::WirelessConfig& b)
{
    return a == b;
}

} // namespace

std::map<std::string, kernel::WirelessRadioConfig>
WirelessPlugin::desiredRadioConfigs(
    const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, kernel::WirelessRadioConfig> configs;
    auto wireless = yang::subtree(tree, kWirelessRoot);
    if (!wireless) {
        return configs;
    }
    for (auto radio : yang::children(*wireless, "radio", kModule)) {
        auto name = leaf(radio, "name");
        if (!name) {
            continue;
        }
        kernel::WirelessRadioConfig config;
        config.country = leaf(radio, "country");
        config.regdomain = leaf(radio, "regdomain");
        if (auto txPower = leaf(radio, "tx-power-max")) {
            config.txPowerMaxDb = std::strtod(txPower->c_str(), nullptr);
        }
        configs[*name] = config;
    }
    return configs;
}

std::vector<std::string> WirelessPlugin::roots() const
{
    // The augment lives below the interfaces list; any interface
    // change re-runs apply(), which skips interfaces whose wireless
    // configuration did not change (re-ENABLEing a wpa_supplicant
    // network can bounce the association). The parent-radio list
    // is its own root. The keystore is a root too: rotating a
    // symmetric key that a passphrase/password reference points at
    // changes no wireless leaf, but the resolved secret changes
    // and must reach wpa_supplicant.
    return {kInterfacesRoot, "/ietf-network-instance:network-instances",
        kWirelessRoot, "/ietf-keystore:keystore"};
}

std::map<std::string, kernel::WirelessConfig>
WirelessPlugin::desiredConfigs(const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, kernel::WirelessConfig> configs;
    const auto secrets = keystoreSecrets(tree);
    const auto collect = [&configs, &secrets](
                             const libyang::DataNode& container) {
        for (auto iface
             : yang::children(container, "interface", "ietf-interfaces")) {
            auto name = yang::value(iface, "name", "ietf-interfaces");
            auto wireless = yang::child(iface, "wireless", kModule);
            if (!name || !wireless) {
                continue;
            }
            // A wlan VAP is one kernel interface however many
            // schema-mount roots name it; identical mounted and
            // top-level configs collapse, conflicting ones are
            // left for apply() to surface via the encoder by
            // keeping the first and letting the second overwrite
            // only if equal -- here: last wins is wrong, so keep
            // first and mark conflict by clearing networks is
            // also wrong. Keep first; InterfacesPlugin owns
            // mounted-interface identity conflicts.
            configs.emplace(*name, configFrom(*wireless, secrets));
        }
    };
    if (auto interfaces = yang::subtree(tree, kInterfacesRoot)) {
        collect(*interfaces);
    }
    // Schema-mounted wireless: interfaces below a network
    // instance's vrf/vsi/vv root (same traversal InterfacesPlugin
    // and FirewallPlugin use). The VAP itself is global; the FIB
    // binding of its addresses is InterfacesPlugin's business.
    if (auto instances = yang::subtree(tree,
            "/ietf-network-instance:network-instances")) {
        for (auto instance : yang::children(*instances, "network-instance",
                 "ietf-network-instance")) {
            if (!localyang::instanceEnabled(instance)) {
                continue;
            }
            for (const auto& mountedRoot : localyang::mountedRoots(instance)) {
                if (auto mounted = yang::child(mountedRoot.node, "interfaces",
                        "ietf-interfaces")) {
                    collect(*mounted);
                }
            }
        }
    }
    return configs;
}

Result<> WirelessPlugin::apply(
    const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>& running)
{
    const auto desired = desiredConfigs(candidate);
    const auto previous = desiredConfigs(running);
    const auto desiredRadios = desiredRadioConfigs(candidate);
    const auto previousRadios = desiredRadioConfigs(running);

    // Validate changed radio config before touching any VAP, so a
    // bad radio leaf fails before a same-commit VAP is cloned.
    for (const auto& [name, config] : desiredRadios) {
        const kernel::WirelessRadioConfig empty;
        const auto& had = previousRadios.contains(name)
            ? previousRadios.at(name)
            : empty;
        if (config == had) {
            continue;
        }
        if (auto res = kernel::validateWirelessRadioConfig(name, config);
            !res) {
            return res;
        }
    }

    std::set<std::string> names;
    for (const auto& [name, config] : desired) {
        [[maybe_unused]] const auto& value = config;
        names.insert(name);
    }
    for (const auto& [name, config] : previous) {
        [[maybe_unused]] const auto& value = config;
        names.insert(name);
    }
    std::set<std::string> changedVapParents;
    for (const auto& name : names) {
        const kernel::WirelessConfig empty;
        const auto& want = desired.contains(name) ? desired.at(name) : empty;
        const auto& had = previous.contains(name) ? previous.at(name) : empty;
        if (configsEqual(want, had)) {
            continue;
        }
        if (want.parentDevice) {
            changedVapParents.insert(*want.parentDevice);
        }
        if (had.parentDevice) {
            changedVapParents.insert(*had.parentDevice);
        }
        // Removing the whole wireless container (or the interface
        // entry) removes stelleri's networks from wpa_supplicant;
        // applyWireless with an empty desired set does exactly that
        // and touches nothing foreign.
        if (auto res = kernel::applyWireless(name, want, had); !res) {
            return res;
        }
    }

    // Radios after VAPs: tx-power-max is carried per-VAP, so a VAP
    // cloned in this same commit must exist before the cap is
    // applied to it.
    std::set<std::string> radioNames;
    for (const auto& [name, config] : desiredRadios) {
        [[maybe_unused]] const auto& value = config;
        radioNames.insert(name);
    }
    for (const auto& [name, config] : previousRadios) {
        [[maybe_unused]] const auto& value = config;
        radioNames.insert(name);
    }
    std::set<std::string> appliedRadios;
    for (const auto& name : radioNames) {
        const kernel::WirelessRadioConfig empty;
        const auto& want = desiredRadios.contains(name)
            ? desiredRadios.at(name)
            : empty;
        const auto& had = previousRadios.contains(name)
            ? previousRadios.at(name)
            : empty;
        if (want == had) {
            continue;
        }
        if (auto res = kernel::applyWirelessRadio(name, want, had); !res) {
            return res;
        }
        appliedRadios.insert(name);
    }
    // A VAP cloned (or re-cloned) in this commit starts at the
    // kernel default tx-power cap; re-apply an unchanged radio cap
    // to the radio's VAPs so the new VAP carries it too.
    for (const auto& [name, config] : desiredRadios) {
        if (!config.txPowerMaxDb || appliedRadios.contains(name)
            || !changedVapParents.contains(name)) {
            continue;
        }
        if (auto res = kernel::applyWirelessRadioTxPower(name,
                *config.txPowerMaxDb);
            !res) {
            return res;
        }
    }
    return {};
}

Result<> WirelessPlugin::provideOperational(
    std::optional<libyang::DataNode>& root, libyang::Context& ctx)
{
    if (!root) {
        return {};
    }
    // Every kernel wireless interface gets state, configured or not
    // (like unmanaged interfaces in InterfacesPlugin). Interfaces
    // that are not net80211 VAPs are skipped by the probe.
    auto kernelInterfaces = kernel::Interface::list();
    if (!kernelInterfaces) {
        // No interface list: VAP state is skipped below, parent
        // radios (sysctl + VAP ioctls) are still reported.
        kernelInterfaces = std::vector<kernel::InterfaceState>{};
    }
    try {
        const auto fillState = [](libyang::DataNode node,
                                   const kernel::WirelessState& state) {
            const auto add = [&node](const std::string& path,
                                 const std::string& value) {
                node.newPath(std::string(kModule) + ":wireless/state/"
                        + path,
                    value, libyang::CreationOptions::Update);
            };
            add("wpa-supplicant-available",
                state.wpaSupplicantAvailable ? "true" : "false");
            if (!state.clientState.empty()) {
                add("client-state",
                    "openconfig-wifi-types:" + state.clientState);
            }
            if (!state.wpaState.empty()) {
                add("wpa-state", state.wpaState);
            }
            if (state.ssid) {
                add("ssid", *state.ssid);
            }
            if (state.bssid) {
                add("bssid", *state.bssid);
            }
            if (state.frequency != 0) {
                add("frequency", std::to_string(state.frequency));
            }
            if (!state.operatingFrequency.empty()) {
                add("operating-frequency",
                    "openconfig-wifi-types:" + state.operatingFrequency);
            }
            if (state.channel != 0) {
                add("channel", std::to_string(state.channel));
            }
            if (state.signalDb) {
                add("signal-db", std::to_string(*state.signalDb));
            }
            if (state.noiseDb) {
                add("noise-db", std::to_string(*state.noiseDb));
            }
            if (state.txRateMbps) {
                char buffer[32] = {};
                std::snprintf(buffer, sizeof(buffer), "%.1f",
                    *state.txRateMbps);
                add("tx-rate-mbps", buffer);
            }
            if (!state.keyManagement.empty()) {
                add("key-management", state.keyManagement);
            }
            if (!state.pairwiseCipher.empty()) {
                add("pairwise-cipher", state.pairwiseCipher);
            }
            if (!state.groupCipher.empty()) {
                add("group-cipher", state.groupCipher);
            }
            if (!state.parentDevice.empty()) {
                add("parent-device", state.parentDevice);
            }
            if (!state.operatingMode.empty()) {
                add("operating-mode", state.operatingMode);
            }
            if (state.country) {
                add("country", *state.country);
            }
            if (state.regdomainSku) {
                add("regdomain-sku", std::to_string(*state.regdomainSku));
            }
            for (const auto& result : state.scanResults) {
                const std::string scanBase
                    = "scan-result[bssid='" + result.bssid + "']";
                add(scanBase + "/bssid", result.bssid);
                if (result.ssid) {
                    add(scanBase + "/ssid", *result.ssid);
                }
                if (result.frequency != 0) {
                    add(scanBase + "/frequency",
                        std::to_string(result.frequency));
                }
                if (!result.operatingFrequency.empty()) {
                    add(scanBase + "/operating-frequency",
                        "openconfig-wifi-types:"
                            + result.operatingFrequency);
                }
                if (result.channel != 0) {
                    add(scanBase + "/channel",
                        std::to_string(result.channel));
                }
                if (result.signalDb) {
                    add(scanBase + "/signal-db",
                        std::to_string(*result.signalDb));
                }
                if (result.noiseDb) {
                    add(scanBase + "/noise-db",
                        std::to_string(*result.noiseDb));
                }
                if (!result.security.empty()) {
                    add(scanBase + "/security", result.security);
                }
                for (const auto& akm : result.keyManagement) {
                    node.newPath(std::string(kModule)
                            + ":wireless/state/" + scanBase
                            + "/key-management",
                        akm);
                }
                add(scanBase + "/privacy",
                    result.privacy ? "true" : "false");
                if (result.beaconIntervalMs) {
                    add(scanBase + "/beacon-interval-ms",
                        std::to_string(*result.beaconIntervalMs));
                }
            }
        };
        for (const auto& iface : *kernelInterfaces) {
            if (!kernel::isWirelessInterface(iface.name)) {
                continue;
            }
            auto state = kernel::readWirelessState(iface.name);
            if (!state) {
                continue; // best-effort operational data
            }
            const std::string base = std::string(kInterfacesRoot)
                + "/interface[name='" + iface.name + "']";
            // Ensure the entry exists with the ieee80211 type the
            // augment's `when` requires. InterfacesPlugin normally
            // created it already (it runs first); Update keeps its
            // values.
            if (auto existing = yang::subtree(root, base)) {
                if (auto type = yang::value(*existing, "type",
                        "ietf-interfaces");
                    type && yang::identitySuffix(*type) != "ieee80211") {
                    continue; // configured as something else; not ours
                }
            }
            auto entry = root->newPath(base + "/type",
                "iana-if-type:ieee80211", libyang::CreationOptions::Update);
            if (!entry) {
                continue;
            }
            auto node = *entry;
            while (node.parent() && node.schema().name() != "interface") {
                node = *node.parent();
            }
            fillState(node, *state);
        }
        // Schema-mounted entries get the same state fill when the
        // mounted interface entry already exists in the tree
        // (InterfacesPlugin creates mounted entries; creating
        // mount roots here would invent network instances).
        if (auto instances = yang::subtree(root,
                "/ietf-network-instance:network-instances")) {
            for (auto instance : yang::children(*instances,
                     "network-instance", "ietf-network-instance")) {
                for (const auto& mountedRoot
                     : localyang::mountedRoots(instance)) {
                    auto mounted = yang::child(mountedRoot.node,
                        "interfaces", "ietf-interfaces");
                    if (!mounted) {
                        continue;
                    }
                    for (auto iface : yang::children(*mounted, "interface",
                             "ietf-interfaces")) {
                        auto name = yang::value(iface, "name",
                            "ietf-interfaces");
                        if (!name
                            || !kernel::isWirelessInterface(*name)) {
                            continue;
                        }
                        if (auto state = kernel::readWirelessState(*name)) {
                            fillState(iface, *state);
                        }
                    }
                }
            }
        }

        // Parent radios: every device net.wlan.devices names (plus
        // parents live VAPs report), configured or not, and every
        // configured radio even when the hardware is absent
        // (present=false). Config leaves already in the tree are
        // kept; only the state container is rebuilt.
        {
            auto radios = kernel::listWirelessRadios();
            std::vector<kernel::WirelessRadioState> detected
                = radios ? *radios
                         : std::vector<kernel::WirelessRadioState>{};
            auto container = yang::subtree(root, kWirelessRoot);
            if (!container && !detected.empty()) {
                auto created = ctx.newPath(kWirelessRoot);
                root->mergeWithSiblings(std::move(created));
                container = yang::subtree(root, kWirelessRoot);
            }
            if (container) {
                std::map<std::string, libyang::DataNode> entries;
                for (auto entry
                     : yang::children(*container, "radio", kModule)) {
                    if (auto name = leaf(entry, "name")) {
                        entries.emplace(*name, entry);
                    }
                }
                const auto decimal = [](double value) {
                    char buffer[32] = {};
                    std::snprintf(buffer, sizeof(buffer), "%.1f", value);
                    return std::string(buffer);
                };
                const auto fillRadio
                    = [&decimal](libyang::DataNode entry,
                          const kernel::WirelessRadioState& state) {
                          if (auto old
                              = yang::child(entry, "state", kModule)) {
                              old->unlink();
                          }
                          const auto add = [&entry](
                                               const std::string& path,
                                               const std::string& value) {
                              entry.newPath("state/" + path, value,
                                  libyang::CreationOptions::Update);
                          };
                          const auto addList = [&entry](
                                                   const std::string& path,
                                                   const std::string& value) {
                              entry.newPath("state/" + path, value);
                          };
                          add("present",
                              state.present ? "true" : "false");
                          if (!state.driver.empty()) {
                              add("driver", state.driver);
                          }
                          for (const auto& vap : state.vaps) {
                              addList("vap", vap);
                          }
                          for (const auto& mode : state.supportedModes) {
                              addList("supported-mode", mode);
                          }
                          for (const auto& band : state.bands) {
                              addList("band",
                                  "openconfig-wifi-types:" + band);
                          }
                          for (const auto& cap : state.capabilities) {
                              addList("capability", cap);
                          }
                          for (const auto& cap
                               : state.cryptoCapabilities) {
                              addList("crypto-capability", cap);
                          }
                          if (state.driverCaps) {
                              add("driver-caps",
                                  std::to_string(*state.driverCaps));
                          }
                          if (state.cryptoCaps) {
                              add("crypto-caps",
                                  std::to_string(*state.cryptoCaps));
                          }
                          if (state.htCaps) {
                              add("ht-caps",
                                  std::to_string(*state.htCaps));
                          }
                          if (state.vhtCaps) {
                              add("vht-caps",
                                  std::to_string(*state.vhtCaps));
                          }
                          if (state.country) {
                              add("country", *state.country);
                          }
                          if (state.regdomainSku) {
                              add("regdomain-sku",
                                  std::to_string(*state.regdomainSku));
                          }
                          if (state.txPowerDb) {
                              add("tx-power", decimal(*state.txPowerDb));
                          }
                          if (state.txPowerMaxDb) {
                              add("tx-power-max",
                                  decimal(*state.txPowerMaxDb));
                          }
                          if (state.channelsTruncated) {
                              add("channels-truncated", "true");
                          }
                          for (const auto& channel : state.channels) {
                              const std::string base = "channel[frequency='"
                                  + std::to_string(channel.frequency)
                                  + "'][flags='"
                                  + std::to_string(channel.flags) + "']";
                              add(base + "/frequency",
                                  std::to_string(channel.frequency));
                              add(base + "/flags",
                                  std::to_string(channel.flags));
                              if (channel.channel != 0) {
                                  add(base + "/channel",
                                      std::to_string(channel.channel));
                              }
                              if (!channel.operatingFrequency.empty()) {
                                  add(base + "/operating-frequency",
                                      "openconfig-wifi-types:"
                                          + channel.operatingFrequency);
                              }
                              if (channel.widthMhz != 0) {
                                  add(base + "/width",
                                      std::to_string(channel.widthMhz));
                              }
                              if (channel.maxTxPowerDb) {
                                  add(base + "/max-tx-power",
                                      decimal(*channel.maxTxPowerDb));
                              }
                          }
                      };
                std::set<std::string> detectedNames;
                for (const auto& state : detected) {
                    detectedNames.insert(state.name);
                    auto found = entries.find(state.name);
                    if (found == entries.end()) {
                        // Device names come from the kernel sysctl
                        // and contain no quote.
                        container->newPath(
                            "radio[name='" + state.name + "']/name",
                            state.name,
                            libyang::CreationOptions::Update);
                        auto created = yang::subtree(root,
                            std::string(kWirelessRoot) + "/radio[name='"
                                + state.name + "']");
                        if (!created) {
                            continue;
                        }
                        found = entries.emplace(state.name, *created)
                                    .first;
                    }
                    fillRadio(found->second, state);
                }
                for (const auto& [name, entry] : entries) {
                    if (detectedNames.contains(name)) {
                        continue;
                    }
                    kernel::WirelessRadioState absent;
                    absent.name = name;
                    absent.driver = kernel::wirelessDriverName(name);
                    absent.present = false;
                    fillRadio(entry, absent);
                }
            }
        }
        [[maybe_unused]] auto& context = ctx;
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot add wireless state: ") + e.what());
    }
}

} // namespace stelleri
