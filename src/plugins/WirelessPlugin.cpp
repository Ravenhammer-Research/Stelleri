#include "plugins/WirelessPlugin.hpp"

#include "core/YangUtils.hpp"
#include "kernel/Interface.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <cstdio>
#include <cstdlib>
#include <set>

namespace stelleri {
namespace {

constexpr const char* kModule = "stelleri-wireless";
constexpr const char* kInterfacesRoot = "/ietf-interfaces:interfaces";

std::optional<std::string> leaf(const libyang::DataNode& parent,
    const char* name)
{
    return yang::value(parent, name, kModule);
}

kernel::WirelessConfig configFrom(const libyang::DataNode& wireless)
{
    kernel::WirelessConfig config;
    config.country = leaf(wireless, "country");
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
        }
        config.networks.push_back(std::move(network));
    }
    return config;
}

bool configsEqual(const kernel::WirelessConfig& a,
    const kernel::WirelessConfig& b)
{
    return a.country == b.country && a.roaming == b.roaming
        && a.powerSave == b.powerSave
        && a.backgroundScan == b.backgroundScan
        && a.networks == b.networks;
}

} // namespace

std::vector<std::string> WirelessPlugin::roots() const
{
    // The augment lives below the interfaces list; any interface
    // change re-runs apply(), which skips interfaces whose wireless
    // configuration did not change (re-ENABLEing a wpa_supplicant
    // network can bounce the association).
    return {kInterfacesRoot};
}

std::map<std::string, kernel::WirelessConfig>
WirelessPlugin::desiredConfigs(const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, kernel::WirelessConfig> configs;
    auto interfaces = yang::subtree(tree, kInterfacesRoot);
    if (!interfaces) {
        return configs;
    }
    for (auto iface
         : yang::children(*interfaces, "interface", "ietf-interfaces")) {
        auto name = yang::value(iface, "name", "ietf-interfaces");
        auto wireless = yang::child(iface, "wireless", kModule);
        if (!name || !wireless) {
            continue;
        }
        configs[*name] = configFrom(*wireless);
    }
    return configs;
}

Result<> WirelessPlugin::apply(
    const std::optional<libyang::DataNode>& candidate,
    const std::optional<libyang::DataNode>& running)
{
    const auto desired = desiredConfigs(candidate);
    const auto previous = desiredConfigs(running);

    std::set<std::string> names;
    for (const auto& [name, config] : desired) {
        [[maybe_unused]] const auto& value = config;
        names.insert(name);
    }
    for (const auto& [name, config] : previous) {
        [[maybe_unused]] const auto& value = config;
        names.insert(name);
    }
    for (const auto& name : names) {
        const kernel::WirelessConfig empty;
        const auto& want = desired.contains(name) ? desired.at(name) : empty;
        const auto& had = previous.contains(name) ? previous.at(name) : empty;
        if (configsEqual(want, had)) {
            continue;
        }
        // Removing the whole wireless container (or the interface
        // entry) removes stelleri's networks from wpa_supplicant;
        // applyWireless with an empty desired set does exactly that
        // and touches nothing foreign.
        if (auto res = kernel::applyWireless(name, want, had); !res) {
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
        return {};
    }
    try {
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
            const auto add = [&node](const std::string& path,
                                 const std::string& value) {
                node.newPath(std::string(kModule) + ":wireless/state/"
                        + path,
                    value, libyang::CreationOptions::Update);
            };
            add("wpa-supplicant-available",
                state->wpaSupplicantAvailable ? "true" : "false");
            if (!state->clientState.empty()) {
                add("client-state",
                    "openconfig-wifi-types:" + state->clientState);
            }
            if (!state->wpaState.empty()) {
                add("wpa-state", state->wpaState);
            }
            if (state->ssid) {
                add("ssid", *state->ssid);
            }
            if (state->bssid) {
                add("bssid", *state->bssid);
            }
            if (state->frequency != 0) {
                add("frequency", std::to_string(state->frequency));
            }
            if (!state->operatingFrequency.empty()) {
                add("operating-frequency",
                    "openconfig-wifi-types:" + state->operatingFrequency);
            }
            if (state->channel != 0) {
                add("channel", std::to_string(state->channel));
            }
            if (state->signalDb) {
                add("signal-db", std::to_string(*state->signalDb));
            }
            if (state->noiseDb) {
                add("noise-db", std::to_string(*state->noiseDb));
            }
            if (state->txRateMbps) {
                char buffer[32] = {};
                std::snprintf(buffer, sizeof(buffer), "%.1f",
                    *state->txRateMbps);
                add("tx-rate-mbps", buffer);
            }
            if (!state->keyManagement.empty()) {
                add("key-management", state->keyManagement);
            }
            if (!state->pairwiseCipher.empty()) {
                add("pairwise-cipher", state->pairwiseCipher);
            }
            if (!state->groupCipher.empty()) {
                add("group-cipher", state->groupCipher);
            }
            if (!state->parentDevice.empty()) {
                add("parent-device", state->parentDevice);
            }
            for (const auto& result : state->scanResults) {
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
        }
        [[maybe_unused]] auto& context = ctx;
        return {};
    } catch (const std::exception& e) {
        return fail(std::string("cannot add wireless state: ") + e.what());
    }
}

} // namespace stelleri
