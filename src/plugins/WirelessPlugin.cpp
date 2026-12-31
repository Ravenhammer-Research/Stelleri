#include "plugins/WirelessPlugin.hpp"

#include "core/YangUtils.hpp"
#include "kernel/Interface.hpp"
#include "plugins/LocalYang.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/Enum.hpp>

#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <format>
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

std::string base64Encode(const std::string& bytes)
{
    static constexpr char table[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (std::size_t i = 0; i < bytes.size(); i += 3) {
        const std::size_t remaining = bytes.size() - i;
        const auto b0 = static_cast<unsigned char>(bytes[i]);
        const auto b1 = remaining > 1
            ? static_cast<unsigned char>(bytes[i + 1]) : 0;
        const auto b2 = remaining > 2
            ? static_cast<unsigned char>(bytes[i + 2]) : 0;
        out.push_back(table[b0 >> 2]);
        out.push_back(table[((b0 & 0x03) << 4) | (b1 >> 4)]);
        out.push_back(remaining > 1
            ? table[((b1 & 0x0f) << 2) | (b2 >> 6)] : '=');
        out.push_back(remaining > 2 ? table[b2 & 0x3f] : '=');
    }
    return out;
}

/// True when `der` is a DER SEQUENCE whose first element is also
/// a SEQUENCE (an X.509 certificate), not a CMS ContentInfo
/// (SEQUENCE of OID + [0]) -- cert-data may hold either, and only
/// the certificate form can be PEM-materialized here.
bool derIsCertificate(const std::string& der)
{
    if (der.size() < 4
        || static_cast<unsigned char>(der[0]) != 0x30) {
        return false;
    }
    std::size_t offset = 1;
    const auto lengthByte = static_cast<unsigned char>(der[offset++]);
    if ((lengthByte & 0x80) != 0) {
        offset += lengthByte & 0x7f;
    }
    return offset < der.size()
        && static_cast<unsigned char>(der[offset]) == 0x30;
}

struct AsymmetricMaterial {
    std::optional<std::string> privateKeyPem;
    std::map<std::string, std::string> certificatePems;
};

struct KeystoreMaterial {
    std::map<std::string, std::string> secrets;
    std::map<std::string, AsymmetricMaterial> asymmetric;
    std::map<std::string, std::string> caBags; // truststore PEM bundles
};

/// ietf-keystore cleartext symmetric keys by name, from the same
/// candidate/running tree. Only octet-string-key-format values
/// resolve: the passphrase/password is the raw key bytes. Hidden
/// and encrypted keys are not resolved: stelleri has no
/// key-encryption-key handling, and pretending otherwise would be
/// a silent secret failure -- an unresolved reference reaches the
/// encoder, which fails naming it.
KeystoreMaterial keystoreMaterial(
    const std::optional<libyang::DataNode>& tree)
{
    KeystoreMaterial material;
    auto& secrets = material.secrets;
    auto keystore = yang::subtree(tree, "/ietf-keystore:keystore");
    if (keystore) {
    auto symmetric = yang::child(*keystore, "symmetric-keys", "ietf-keystore");
    if (symmetric) {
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
    }
    // Asymmetric keys: cleartext private key (DER, format-labelled
    // PEM) plus its certificates. Hidden/encrypted private keys
    // do not resolve, exactly like symmetric ones: the reference
    // reaches the encoder and fails naming it.
    if (auto asymmetric = yang::child(*keystore, "asymmetric-keys",
            "ietf-keystore")) {
        for (auto key : yang::children(*asymmetric, "asymmetric-key",
                 "ietf-keystore")) {
            auto name = yang::value(key, "name", "ietf-keystore");
            if (!name) {
                continue;
            }
            AsymmetricMaterial entry;
            auto format = yang::value(key, "private-key-format");
            auto cleartext = yang::value(key, "cleartext-private-key");
            if (format && cleartext) {
                const std::string suffix = yang::identitySuffix(*format);
                const char* label = nullptr;
                if (suffix == "one-asymmetric-key-format") {
                    label = "PRIVATE KEY";
                } else if (suffix == "rsa-private-key-format") {
                    label = "RSA PRIVATE KEY";
                } else if (suffix == "ec-private-key-format") {
                    label = "EC PRIVATE KEY";
                }
                if (label != nullptr) {
                    if (auto der = base64Decode(*cleartext);
                        der && !der->empty()
                        && static_cast<unsigned char>((*der)[0])
                            == 0x30) {
                        entry.privateKeyPem
                            = kernel::pemEncode(label, *der);
                    }
                }
            }
            if (auto certificates = yang::child(key, "certificates")) {
                for (auto cert : yang::children(*certificates,
                         "certificate")) {
                    auto certName = yang::value(cert, "name");
                    auto certData = yang::value(cert, "cert-data");
                    if (!certName || !certData) {
                        continue;
                    }
                    if (auto der = base64Decode(*certData);
                        der && derIsCertificate(*der)) {
                        entry.certificatePems[*certName]
                            = kernel::pemEncode("CERTIFICATE", *der);
                    }
                }
            }
            material.asymmetric[*name] = std::move(entry);
        }
    }
    }
    // ietf-truststore CA bags: every certificate in the bag,
    // concatenated PEM. A bag with an undecodable/CMS entry does
    // not resolve at all rather than silently dropping a CA.
    if (auto truststore = yang::subtree(tree,
            "/ietf-truststore:truststore")) {
        if (auto bags = yang::child(*truststore, "certificate-bags",
                "ietf-truststore")) {
            for (auto bag : yang::children(*bags, "certificate-bag",
                     "ietf-truststore")) {
                auto name = yang::value(bag, "name", "ietf-truststore");
                if (!name) {
                    continue;
                }
                std::string bundle;
                bool complete = true;
                for (auto cert : yang::children(bag, "certificate",
                         "ietf-truststore")) {
                    auto certData = yang::value(cert, "cert-data");
                    auto der = certData ? base64Decode(*certData)
                                        : std::nullopt;
                    if (!der || !derIsCertificate(*der)) {
                        complete = false;
                        break;
                    }
                    bundle += kernel::pemEncode("CERTIFICATE", *der);
                }
                if (complete && !bundle.empty()) {
                    material.caBags[*name] = std::move(bundle);
                }
            }
        }
    }
    return material;
}


/// Translate the stelleri-wireless long-tail container to the
/// kernel struct. Pure translation like configFrom; validation
/// is kernel::validateWlanLongTail (apply() and applyWireless
/// both run it before touching the VAP).
kernel::WlanLongTailConfig longTailFrom(const libyang::DataNode& node)
{
    kernel::WlanLongTailConfig config;
    config.ampduTx = yang::boolean(node, "ampdu-tx", kModule);
    config.ampduRx = yang::boolean(node, "ampdu-rx", kModule);
    config.amsduTx = yang::boolean(node, "amsdu-tx", kModule);
    config.amsduRx = yang::boolean(node, "amsdu-rx", kModule);
    config.vht = yang::boolean(node, "vht", kModule);
    config.vht40 = yang::boolean(node, "vht40", kModule);
    config.vht80 = yang::boolean(node, "vht80", kModule);
    config.vht160 = yang::boolean(node, "vht160", kModule);
    config.vht80p80 = yang::boolean(node, "vht80p80", kModule);
    config.vhtStbcTx = yang::boolean(node, "vht-stbc-tx", kModule);
    config.vhtStbcRx = yang::boolean(node, "vht-stbc-rx", kModule);
    config.htCompat = yang::boolean(node, "ht-compat", kModule);
    config.shortGi = yang::boolean(node, "short-gi", kModule);
    config.rifs = yang::boolean(node, "rifs", kModule);
    config.greenfield = yang::boolean(node, "greenfield", kModule);
    config.stbc = yang::boolean(node, "stbc", kModule);
    config.ldpc = yang::boolean(node, "ldpc", kModule);
    config.uapsd = yang::boolean(node, "uapsd", kModule);
    config.pureG = yang::boolean(node, "pure-g", kModule);
    config.pureN = yang::boolean(node, "pure-n", kModule);
    config.apBridge = yang::boolean(node, "ap-bridge", kModule);
    config.hideSsid = yang::boolean(node, "hide-ssid", kModule);
    config.inactivity = yang::boolean(node, "inactivity", kModule);
    config.tsn = yang::boolean(node, "tsn", kModule);
    config.dwds = yang::boolean(node, "dwds", kModule);
    config.burst = yang::boolean(node, "burst", kModule);
    config.fastFrames = yang::boolean(node, "fast-frames", kModule);
    config.dynamicTurbo = yang::boolean(node, "dynamic-turbo", kModule);
    config.dfs = yang::boolean(node, "dfs", kModule);
    config.dotd = yang::boolean(node, "dotd", kModule);
    config.doth = yang::boolean(node, "doth", kModule);
    config.wps = yang::boolean(node, "wps", kModule);
    config.quiet = yang::boolean(node, "quiet", kModule);
    config.meshPeering = yang::boolean(node, "mesh-peering", kModule);
    config.meshForward = yang::boolean(node, "mesh-forward", kModule);
    config.meshGate = yang::boolean(node, "mesh-gate", kModule);
    config.wme = yang::boolean(node, "wme", kModule);
    config.ampduLimitBytes = yang::u32(node, "ampdu-limit", kModule);
    config.amsduLimitBytes = yang::u32(node, "amsdu-limit", kModule);
    config.beaconIntervalTu = yang::u32(node, "beacon-interval", kModule);
    config.dtimPeriod = yang::u32(node, "dtim-period", kModule);
    config.bmissThreshold = yang::u32(node, "bmiss-threshold", kModule);
    config.bgscanIdleMs = yang::u32(node, "bgscan-idle", kModule);
    config.bgscanIntervalSec = yang::u32(node, "bgscan-interval", kModule);
    config.scanValidSec = yang::u32(node, "scan-valid", kModule);
    config.fragThresholdBytes = yang::u32(node, "frag-threshold", kModule);
    config.rtsThresholdBytes = yang::u32(node, "rts-threshold", kModule);
    config.powersaveSleepTu = yang::u32(node, "powersave-sleep", kModule);
    config.quietPeriod = yang::u32(node, "quiet-period", kModule);
    config.quietCount = yang::u32(node, "quiet-count", kModule);
    config.quietOffsetTu = yang::u32(node, "quiet-offset", kModule);
    config.quietDurationTu = yang::u32(node, "quiet-duration", kModule);
    config.meshTtl = yang::u32(node, "mesh-ttl", kModule);
    config.hwmpMaxHops = yang::u32(node, "hwmp-max-hops", kModule);
    config.hwmpTtl = yang::u32(node, "hwmp-ttl", kModule);
    config.tdmaSlot = yang::u32(node, "tdma-slot", kModule);
    config.tdmaSlotCount = yang::u32(node, "tdma-slot-count", kModule);
    config.tdmaSlotLengthUs = yang::u32(node, "tdma-slot-length", kModule);
    config.tdmaBeaconInterval = yang::u32(node, "tdma-beacon-interval", kModule);
    config.wepTxKey = yang::u32(node, "wep-tx-key", kModule);
    config.htConf = leaf(node, "ht-conf");
    config.smps = leaf(node, "smps");
    config.htProtMode = leaf(node, "ht-prot-mode");
    config.protMode = leaf(node, "prot-mode");
    config.stationName = leaf(node, "station-name");
    config.wepMode = leaf(node, "wep-mode");
    config.meshId = leaf(node, "mesh-id");
    config.meshMetric = leaf(node, "mesh-metric");
    config.meshPath = leaf(node, "mesh-path");
    config.hwmpRootMode = leaf(node, "hwmp-root-mode");
    config.macAclPolicy = leaf(node, "mac-acl-policy");
    if (auto auth = leaf(node, "auth-mode")) {
        // YANG enum cannot start with a digit.
        config.authMode = *auth == "ieee8021x" ? "8021x" : *auth;
    }
    const auto decimal = [&node](const char* name)
        -> std::optional<double> {
        if (auto text = leaf(node, name)) {
            return std::strtod(text->c_str(), nullptr);
        }
        return std::nullopt;
    };
    config.ampduDensityUs = decimal("ampdu-density");
    config.txPowerDbm = decimal("tx-power");
    if (auto channel = yang::child(node, "desired-channel", kModule)) {
        kernel::WlanLongTailConfig::DesiredChannel desired;
        desired.frequencyMhz
            = yang::u32(*channel, "frequency", kModule).value_or(0);
        desired.channel
            = yang::u32(*channel, "channel", kModule).value_or(0);
        desired.widthMhz
            = yang::u32(*channel, "width", kModule).value_or(0);
        desired.mode = leaf(*channel, "mode").value_or("");
        if (desired.frequencyMhz != 0 || desired.channel != 0
            || desired.widthMhz != 0 || !desired.mode.empty()) {
            config.desiredChannel = desired;
        }
    }
    if (yang::child(node, "chan-list", kModule)) {
        std::vector<std::uint32_t> channels;
        for (const auto& text : yang::values(node, "chan-list", kModule)) {
            channels.push_back(static_cast<std::uint32_t>(
                std::strtoul(text.c_str(), nullptr, 10)));
        }
        config.chanList = std::move(channels);
    }
    if (yang::child(node, "mac-acl-entry", kModule)) {
        config.macAclEntries
            = yang::values(node, "mac-acl-entry", kModule);
    }
    const auto phyMode = [](std::string mode) {
        // ieee11a (YANG) -> 11a (kernel IEEE80211_MODE_* name).
        if (mode.starts_with("ieee11")) {
            mode.erase(0, 4);
        }
        return mode;
    };
    const auto entryDecimal = [](const libyang::DataNode& entry,
                                  const char* name)
        -> std::optional<double> {
        if (auto text = leaf(entry, name)) {
            return std::strtod(text->c_str(), nullptr);
        }
        return std::nullopt;
    };
    for (auto entry : yang::children(node, "tx-params", kModule)) {
        kernel::WlanLongTailConfig::TxParams params;
        params.mode = phyMode(leaf(entry, "mode").value_or(""));
        params.unicastRateMbps = entryDecimal(entry, "unicast-rate");
        params.unicastMcs = yang::u32(entry, "unicast-mcs", kModule);
        params.multicastRateMbps
            = entryDecimal(entry, "multicast-rate");
        params.managementRateMbps
            = entryDecimal(entry, "management-rate");
        params.maxRetry = yang::u32(entry, "max-retry", kModule);
        config.txParams.push_back(std::move(params));
    }
    for (auto entry : yang::children(node, "roam-params", kModule)) {
        kernel::WlanLongTailConfig::RoamParams params;
        params.mode = phyMode(leaf(entry, "mode").value_or(""));
        params.rssiDbm = entryDecimal(entry, "rssi");
        params.rateMbps = entryDecimal(entry, "rate");
        params.rateMcs = yang::u32(entry, "rate-mcs", kModule);
        config.roamParams.push_back(std::move(params));
    }
    for (auto entry : yang::children(node, "wme-ac", kModule)) {
        kernel::WlanLongTailConfig::WmeAc ac;
        ac.ac = leaf(entry, "ac").value_or("");
        ac.ackPolicy = yang::boolean(entry, "ack-policy", kModule);
        ac.acm = yang::boolean(entry, "acm", kModule);
        ac.aifs = yang::u32(entry, "aifs", kModule);
        ac.cwMinLog2 = yang::u32(entry, "cwmin", kModule);
        ac.cwMaxLog2 = yang::u32(entry, "cwmax", kModule);
        ac.txopLimitMs = yang::u32(entry, "txop-limit", kModule);
        ac.bssAifs = yang::u32(entry, "bss-aifs", kModule);
        ac.bssCwMinLog2 = yang::u32(entry, "bss-cwmin", kModule);
        ac.bssCwMaxLog2 = yang::u32(entry, "bss-cwmax", kModule);
        ac.bssTxopLimitMs = yang::u32(entry, "bss-txop-limit", kModule);
        config.wmeAcs.push_back(std::move(ac));
    }
    for (auto entry : yang::children(node, "wep-key", kModule)) {
        kernel::WlanLongTailConfig::WepKey key;
        key.index = yang::u32(entry, "index", kModule).value_or(0);
        // Binary leaf: libyang reports canonical base64. Absent
        // or undecodable is the empty key, which clears the
        // slot -- never a guessed key.
        if (auto text = leaf(entry, "key")) {
            key.key = base64Decode(*text).value_or("");
        }
        config.wepKeys.push_back(std::move(key));
    }
    for (auto entry : yang::children(node, "app-ie", kModule)) {
        kernel::WlanLongTailConfig::AppIe ie;
        ie.frameType
            = yang::u32(entry, "frame-type", kModule).value_or(0);
        if (auto text = leaf(entry, "data")) {
            ie.data = base64Decode(*text).value_or("");
        }
        config.appIes.push_back(std::move(ie));
    }
    return config;
}

kernel::WirelessConfig configFrom(const libyang::DataNode& wireless,
    const KeystoreMaterial& material)
{
    const auto& secrets = material.secrets;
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
        if (auto octets = leaf(node, "ssid-octets")) {
            // Binary leaf: libyang reports the canonical base64.
            // A decode failure becomes empty octets, which the
            // encoder rejects, never a guessed SSID.
            network.ssidOctets = base64Decode(*octets).value_or("");
        }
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
            network.asymmetricKeyRef = leaf(*eap, "asymmetric-key");
            network.certificateRef = leaf(*eap, "certificate");
            if (network.asymmetricKeyRef) {
                if (auto it = material.asymmetric.find(
                        *network.asymmetricKeyRef);
                    it != material.asymmetric.end()) {
                    network.privateKeyPem = it->second.privateKeyPem;
                    if (network.certificateRef) {
                        if (auto cert = it->second.certificatePems.find(
                                *network.certificateRef);
                            cert != it->second.certificatePems.end()) {
                            network.clientCertificatePem = cert->second;
                        }
                    } else if (it->second.certificatePems.size() == 1) {
                        network.clientCertificatePem
                            = it->second.certificatePems.begin()->second;
                    }
                }
            }
            network.privateKeyPassphraseKeystoreRef
                = leaf(*eap, "private-key-passphrase-keystore-ref");
            if (network.privateKeyPassphraseKeystoreRef
                && !network.privateKeyPassphrase) {
                if (auto it = secrets.find(
                        *network.privateKeyPassphraseKeystoreRef);
                    it != secrets.end()) {
                    network.privateKeyPassphrase = it->second;
                }
            }
            network.caTruststoreRef
                = leaf(*eap, "ca-certificate-truststore-ref");
            if (network.caTruststoreRef && !network.caCertificate) {
                if (auto it = material.caBags.find(
                        *network.caTruststoreRef);
                    it != material.caBags.end()) {
                    network.caCertificatePem = it->second;
                }
            }
        }
        config.networks.push_back(std::move(network));
    }
    if (auto hostap = yang::child(wireless, "hostap", kModule)) {
        kernel::WirelessHostapConfig ap;
        ap.channel = yang::u32(*hostap, "channel", kModule);
        ap.hwMode = leaf(*hostap, "hw-mode").value_or("");
        ap.ieee80211n = yang::boolean(*hostap, "ieee80211n", kModule);
        ap.ieee80211ac = yang::boolean(*hostap, "ieee80211ac", kModule);
        ap.ieee80211ax = yang::boolean(*hostap, "ieee80211ax", kModule);
        ap.maxNumSta = yang::u32(*hostap, "max-num-sta", kModule);
        ap.apIsolate = yang::boolean(*hostap, "ap-isolate", kModule);
        ap.ignoreBroadcastSsid
            = yang::boolean(*hostap, "ignore-broadcast-ssid", kModule);
        ap.bridge = leaf(*hostap, "bridge");
        ap.wpaGroupRekeySeconds
            = yang::u32(*hostap, "wpa-group-rekey", kModule);
        ap.radiusAuthServer = leaf(*hostap, "radius-auth-server");
        ap.radiusAuthPort
            = yang::u32(*hostap, "radius-auth-port", kModule);
        ap.radiusAuthSecret = leaf(*hostap, "radius-auth-secret");
        ap.radiusAuthSecretKeystoreRef
            = leaf(*hostap, "radius-auth-secret-keystore-ref");
        if (ap.radiusAuthSecretKeystoreRef && !ap.radiusAuthSecret) {
            if (auto it = secrets.find(
                    *ap.radiusAuthSecretKeystoreRef);
                it != secrets.end()) {
                ap.radiusAuthSecret = it->second;
            }
        }
        ap.htCapab = yang::values(*hostap, "ht-capab", kModule);
        ap.vhtCapab = yang::values(*hostap, "vht-capab", kModule);
        ap.eapServer = yang::boolean(*hostap, "eap-server", kModule);
        ap.eapUserFile = leaf(*hostap, "eap-user-file");
        ap.eapCaCertificate = leaf(*hostap, "eap-ca-certificate");
        ap.eapServerCertificate = leaf(*hostap, "server-certificate");
        ap.eapPrivateKey = leaf(*hostap, "private-key");
        ap.eapPrivateKeyPassphrase
            = leaf(*hostap, "private-key-passphrase");
        ap.eapServerId = leaf(*hostap, "server-id");
        ap.eapAsymmetricKeyRef = leaf(*hostap, "asymmetric-key");
        ap.eapCertificateRef = leaf(*hostap, "certificate");
        if (ap.eapAsymmetricKeyRef) {
            if (auto it = material.asymmetric.find(
                    *ap.eapAsymmetricKeyRef);
                it != material.asymmetric.end()) {
                ap.eapPrivateKeyPem = it->second.privateKeyPem;
                if (ap.eapCertificateRef) {
                    if (auto cert = it->second.certificatePems.find(
                            *ap.eapCertificateRef);
                        cert != it->second.certificatePems.end()) {
                        ap.eapServerCertificatePem = cert->second;
                    }
                } else if (it->second.certificatePems.size() == 1) {
                    ap.eapServerCertificatePem
                        = it->second.certificatePems.begin()->second;
                }
            }
        }
        ap.eapCaTruststoreRef
            = leaf(*hostap, "ca-certificate-truststore-ref");
        if (ap.eapCaTruststoreRef && !ap.eapCaCertificate) {
            if (auto it = material.caBags.find(*ap.eapCaTruststoreRef);
                it != material.caBags.end()) {
                ap.eapCaPem = it->second;
            }
        }
        ap.eapPrivateKeyPassphraseKeystoreRef
            = leaf(*hostap, "private-key-passphrase-keystore-ref");
        if (ap.eapPrivateKeyPassphraseKeystoreRef
            && !ap.eapPrivateKeyPassphrase) {
            if (auto it = secrets.find(
                    *ap.eapPrivateKeyPassphraseKeystoreRef);
                it != secrets.end()) {
                ap.eapPrivateKeyPassphrase = it->second;
            }
        }
        ap.mobilityDomain = leaf(*hostap, "mobility-domain");
        ap.nasIdentifier = leaf(*hostap, "nas-identifier");
        ap.r0KeyLifetimeMinutes
            = yang::u32(*hostap, "r0-key-lifetime", kModule);
        ap.r1KeyHolder = leaf(*hostap, "r1-key-holder");
        ap.reassociationDeadlineMs
            = yang::u32(*hostap, "reassociation-deadline", kModule);
        ap.ftOverDs = yang::boolean(*hostap, "ft-over-ds", kModule);
        ap.ftPskGenerateLocal
            = yang::boolean(*hostap, "ft-psk-generate-local", kModule);
        ap.pmkR1Push = yang::boolean(*hostap, "pmk-r1-push", kModule);
        for (auto holder : yang::children(*hostap, "r0kh", kModule)) {
            kernel::WirelessFtKeyHolder entry;
            entry.mac = leaf(holder, "mac").value_or("");
            entry.id = leaf(holder, "nas-id").value_or("");
            entry.key = leaf(holder, "key").value_or("");
            ap.r0kh.push_back(std::move(entry));
        }
        for (auto holder : yang::children(*hostap, "r1kh", kModule)) {
            kernel::WirelessFtKeyHolder entry;
            entry.mac = leaf(holder, "mac").value_or("");
            entry.id = leaf(holder, "r1kh-id").value_or("");
            entry.key = leaf(holder, "key").value_or("");
            ap.r1kh.push_back(std::move(entry));
        }
        ap.filsRealm = leaf(*hostap, "fils-realm");
        ap.filsCacheId = leaf(*hostap, "fils-cache-id");
        ap.filsDhGroup = yang::u32(*hostap, "fils-dh-group", kModule);
        ap.dppConfiguratorConnectivity
            = leaf(*hostap, "dpp-configurator-connectivity");
        ap.dppMudUrl = leaf(*hostap, "dpp-mud-url");
        config.hostap = std::move(ap);
    }
    if (auto longTail = yang::child(wireless, "long-tail", kModule)) {
        config.longTail = longTailFrom(*longTail);
    }
    return config;
}


/// Fill wireless/long-tail/state from readWlanLongTail
/// (best-effort per ioctl: unsupported leaves stay absent).
/// Values the YANG ranges cannot carry are skipped, never
/// clamped or fabricated. WEP keys/app-IEs are not read back.
void fillLongTailState(libyang::DataNode node,
    const std::string& interface)
{
    auto read = kernel::readWlanLongTail(interface);
    if (!read) {
        return;
    }
    const auto& values = read->values;
    const std::string base = std::format("{}:wireless/long-tail/state/", kModule);
    const auto add = [&node, &base](const std::string& path,
                                     const std::string& value) {
        node.newPath(std::format("{}{}", base, path), value,
            libyang::CreationOptions::Update);
    };
    const auto addList = [&node, &base](const std::string& path,
                                         const std::string& value) {
        node.newPath(base + path, value);
    };
    const auto addBool = [&add](const char* name,
                                 const std::optional<bool>& value) {
        if (value) {
            add(name, *value ? "true" : "false");
        }
    };
    const auto addU32 = [&add](const char* name,
                                const std::optional<std::uint32_t>& value,
                                std::uint32_t low, std::uint32_t high) {
        if (value && *value >= low && *value <= high) {
            add(name, std::to_string(*value));
        }
    };
    const auto addString = [&add](const char* name,
                                   const std::optional<std::string>& value) {
        // Length guards mirror the YANG string lengths
        // (station-name/mesh-id 32, mesh-metric/mesh-path 11).
        const std::size_t limit
            = (std::string(name) == "mesh-metric"
                  || std::string(name) == "mesh-path")
            ? 11
            : 32;
        if (value && !value->empty() && value->size() <= limit) {
            add(name, *value);
        }
    };
    const auto decimal = [](double value, int digits) {
        char buffer[32] = {};
        std::snprintf(buffer, sizeof(buffer), "%.*f", digits, value);
        return std::string(buffer);
    };
    addBool("ampdu-tx", values.ampduTx);
    addBool("ampdu-rx", values.ampduRx);
    addBool("amsdu-tx", values.amsduTx);
    addBool("amsdu-rx", values.amsduRx);
    addBool("vht", values.vht);
    addBool("vht40", values.vht40);
    addBool("vht80", values.vht80);
    addBool("vht160", values.vht160);
    addBool("vht80p80", values.vht80p80);
    addBool("vht-stbc-tx", values.vhtStbcTx);
    addBool("vht-stbc-rx", values.vhtStbcRx);
    addBool("ht-compat", values.htCompat);
    addBool("short-gi", values.shortGi);
    addBool("rifs", values.rifs);
    addBool("greenfield", values.greenfield);
    addBool("stbc", values.stbc);
    addBool("ldpc", values.ldpc);
    addBool("uapsd", values.uapsd);
    addBool("pure-g", values.pureG);
    addBool("pure-n", values.pureN);
    addBool("ap-bridge", values.apBridge);
    addBool("hide-ssid", values.hideSsid);
    addBool("inactivity", values.inactivity);
    addBool("tsn", values.tsn);
    addBool("dwds", values.dwds);
    addBool("burst", values.burst);
    addBool("fast-frames", values.fastFrames);
    addBool("dynamic-turbo", values.dynamicTurbo);
    addBool("dfs", values.dfs);
    addBool("dotd", values.dotd);
    addBool("doth", values.doth);
    addBool("wps", values.wps);
    addBool("quiet", values.quiet);
    addBool("mesh-peering", values.meshPeering);
    addBool("mesh-forward", values.meshForward);
    addBool("mesh-gate", values.meshGate);
    addBool("wme", values.wme);
    addU32("ampdu-limit", values.ampduLimitBytes, 0u, 4294967295u);
    addU32("amsdu-limit", values.amsduLimitBytes, 0u, 4294967295u);
    addU32("beacon-interval", values.beaconIntervalTu, 1u, 65535u);
    addU32("dtim-period", values.dtimPeriod, 1u, 15u);
    addU32("bmiss-threshold", values.bmissThreshold, 1u, 255u);
    addU32("bgscan-idle", values.bgscanIdleMs, 100u, 65535u);
    addU32("bgscan-interval", values.bgscanIntervalSec, 15u, 65535u);
    addU32("scan-valid", values.scanValidSec, 10u, 65535u);
    addU32("frag-threshold", values.fragThresholdBytes, 256u, 2346u);
    addU32("rts-threshold", values.rtsThresholdBytes, 1u, 2346u);
    addU32("powersave-sleep", values.powersaveSleepTu, 0u, 65535u);
    addU32("quiet-period", values.quietPeriod, 0u, 255u);
    addU32("quiet-count", values.quietCount, 1u, 255u);
    addU32("quiet-offset", values.quietOffsetTu, 0u, 65535u);
    addU32("quiet-duration", values.quietDurationTu, 0u, 65535u);
    addU32("mesh-ttl", values.meshTtl, 0u, 255u);
    addU32("hwmp-max-hops", values.hwmpMaxHops, 0u, 255u);
    addU32("hwmp-ttl", values.hwmpTtl, 0u, 255u);
    addU32("tdma-slot", values.tdmaSlot, 0u, 7u);
    addU32("tdma-slot-count", values.tdmaSlotCount, 1u, 8u);
    addU32("tdma-slot-length", values.tdmaSlotLengthUs, 150u, 65000u);
    addU32("tdma-beacon-interval", values.tdmaBeaconInterval, 1u, 65535u);
    addU32("wep-tx-key", values.wepTxKey, 0u, 16u);
    addString("ht-conf", values.htConf);
    addString("smps", values.smps);
    addString("ht-prot-mode", values.htProtMode);
    addString("prot-mode", values.protMode);
    addString("station-name", values.stationName);
    addString("wep-mode", values.wepMode);
    addString("mesh-id", values.meshId);
    addString("mesh-metric", values.meshMetric);
    addString("mesh-path", values.meshPath);
    addString("hwmp-root-mode", values.hwmpRootMode);
    addString("mac-acl-policy", values.macAclPolicy);
    if (values.authMode) {
        add("auth-mode",
            *values.authMode == "8021x" ? "ieee8021x" : *values.authMode);
    }
    if (values.ampduDensityUs) {
        add("ampdu-density", decimal(*values.ampduDensityUs, 2));
    }
    if (values.txPowerDbm) {
        add("tx-power", decimal(*values.txPowerDbm, 1));
    }
    // In state, desired-channel is the current channel.
    const auto current = read->currentChannel
        ? read->currentChannel
        : values.desiredChannel;
    if (current) {
        if (current->frequencyMhz != 0) {
            add("desired-channel/frequency",
                std::to_string(current->frequencyMhz));
        }
        if (current->channel >= 1 && current->channel <= 255) {
            add("desired-channel/channel",
                std::to_string(current->channel));
        }
        if (current->widthMhz != 0) {
            add("desired-channel/width",
                std::to_string(current->widthMhz));
        }
        if (!current->mode.empty()) {
            add("desired-channel/mode", current->mode);
        }
    }
    if (values.chanList) {
        for (const auto channel : *values.chanList) {
            if (channel >= 1 && channel <= 255) {
                addList("chan-list", std::to_string(channel));
            }
        }
    }
    if (values.macAclEntries) {
        for (const auto& entry : *values.macAclEntries) {
            addList("mac-acl-entry", entry);
        }
    }
    const auto yangPhyMode = [](const std::string& mode)
        -> std::optional<std::string> {
        // Kernel names the YANG enum carries (fh/auto are not
        // in it; those rows are skipped, not renamed).
        static const std::set<std::string> kModes = {"11a", "11b",
            "11g", "11na", "11ng", "turboA", "turboG", "sturbo",
            "half", "quarter", "11acg", "11ac"};
        if (!kModes.contains(mode)) {
            return std::nullopt;
        }
        return std::isdigit(static_cast<unsigned char>(mode.front()))
            ? std::format("ieee{}", mode)
            : mode;
    };
    for (const auto& params : values.txParams) {
        auto mode = yangPhyMode(params.mode);
        if (!mode) {
            continue;
        }
        const std::string entry = std::format("tx-params[mode='{}']", *mode);
        add(std::format("{}/mode", entry), *mode);
        if (params.unicastRateMbps) {
            add(std::format("{}/unicast-rate", entry),
                decimal(*params.unicastRateMbps, 1));
        }
        if (params.unicastMcs && *params.unicastMcs <= 127) {
            add(std::format("{}/unicast-mcs", entry),
                std::to_string(*params.unicastMcs));
        }
        if (params.multicastRateMbps) {
            add(std::format("{}/multicast-rate", entry),
                decimal(*params.multicastRateMbps, 1));
        }
        if (params.managementRateMbps) {
            add(std::format("{}/management-rate", entry),
                decimal(*params.managementRateMbps, 1));
        }
        if (params.maxRetry && *params.maxRetry <= 255) {
            add(std::format("{}/max-retry", entry), std::to_string(*params.maxRetry));
        }
    }
    for (const auto& params : values.roamParams) {
        auto mode = yangPhyMode(params.mode);
        if (!mode) {
            continue;
        }
        const std::string entry = std::format("roam-params[mode='{}']", *mode);
        add(std::format("{}/mode", entry), *mode);
        if (params.rssiDbm) {
            add(std::format("{}/rssi", entry), decimal(*params.rssiDbm, 1));
        }
        if (params.rateMbps) {
            add(std::format("{}/rate", entry), decimal(*params.rateMbps, 1));
        }
        if (params.rateMcs && *params.rateMcs <= 127) {
            add(std::format("{}/rate-mcs", entry), std::to_string(*params.rateMcs));
        }
    }
    for (const auto& ac : values.wmeAcs) {
        const std::string entry = std::format("wme-ac[ac='{}']", ac.ac);
        add(std::format("{}/ac", entry), ac.ac);
        const auto acBool = [&add, &entry](const char* name,
                                            const std::optional<bool>& v) {
            if (v) {
                add(std::format("{}/", entry) + name, *v ? "true" : "false");
            }
        };
        const auto acU32 = [&add, &entry](
                               const char* name,
                               const std::optional<std::uint32_t>& v,
                               std::uint32_t high) {
            if (v && *v <= high) {
                add(std::format("{}/", entry) + name, std::to_string(*v));
            }
        };
        acBool("ack-policy", ac.ackPolicy);
        acBool("acm", ac.acm);
        acU32("aifs", ac.aifs, 255);
        acU32("cwmin", ac.cwMinLog2, 15);
        acU32("cwmax", ac.cwMaxLog2, 15);
        acU32("txop-limit", ac.txopLimitMs, 4294967295u);
        acU32("bss-aifs", ac.bssAifs, 255);
        acU32("bss-cwmin", ac.bssCwMinLog2, 15);
        acU32("bss-cwmax", ac.bssCwMaxLog2, 15);
        acU32("bss-txop-limit", ac.bssTxopLimitMs, 4294967295u);
    }
    if (read->numWepKeys) {
        add("num-wep-keys", std::to_string(*read->numWepKeys));
    }
    for (const auto& route : read->meshRoutes) {
        const std::string entry
            = std::format("mesh-route[destination='{}']", route.destination);
        add(std::format("{}/destination", entry), route.destination);
        add(std::format("{}/next-hop", entry), route.nextHop);
        add(std::format("{}/hops", entry), std::to_string(route.hops));
        add(std::format("{}/metric", entry), std::to_string(route.metric));
        add(std::format("{}/lifetime", entry), std::to_string(route.lifetimeSec));
        add(std::format("{}/valid", entry), route.valid ? "true" : "false");
        add(std::format("{}/gate", entry), route.gate ? "true" : "false");
        add(std::format("{}/proxy", entry), route.proxy ? "true" : "false");
    }
}

bool configsEqual(const kernel::WirelessConfig& a,
    const kernel::WirelessConfig& b)
{
    return a == b;
}

} // namespace


namespace {

/// Every (name, config) pair in the tree, global and
/// schema-mounted, duplicates included so apply() can reject
/// conflicting definitions of one physical VAP/radio instead of
/// silently keeping the first.
std::vector<std::pair<std::string, kernel::WirelessConfig>>
allDesiredConfigs(const std::optional<libyang::DataNode>& tree)
{
    std::vector<std::pair<std::string, kernel::WirelessConfig>> all;
    const auto material = keystoreMaterial(tree);
    const auto collect = [&all, &material](
                             const libyang::DataNode& container) {
        for (auto iface
             : yang::children(container, "interface", "ietf-interfaces")) {
            auto name = yang::value(iface, "name", "ietf-interfaces");
            auto wireless = yang::child(iface, "wireless", kModule);
            if (name && wireless) {
                all.emplace_back(*name,
                    configFrom(*wireless, material));
            }
        }
    };
    if (auto interfaces = yang::subtree(tree, kInterfacesRoot)) {
        collect(*interfaces);
    }
    if (auto instances = yang::subtree(tree,
            "/ietf-network-instance:network-instances")) {
        for (auto instance : yang::children(*instances,
                 "network-instance", "ietf-network-instance")) {
            if (!localyang::instanceEnabled(instance)) {
                continue;
            }
            for (const auto& mountedRoot
                 : localyang::mountedRoots(instance)) {
                if (auto mounted = yang::child(mountedRoot.node,
                        "interfaces", "ietf-interfaces")) {
                    collect(*mounted);
                }
            }
        }
    }
    return all;
}

kernel::WirelessRadioConfig radioConfigFrom(
    const libyang::DataNode& radio)
{
    kernel::WirelessRadioConfig config;
    config.country = leaf(radio, "country");
    config.regdomain = leaf(radio, "regdomain");
    config.location = leaf(radio, "location");
    config.ecm = yang::boolean(radio, "ecm", kModule);
    if (auto txPower = leaf(radio, "tx-power-max")) {
        config.txPowerMaxDb = std::strtod(txPower->c_str(), nullptr);
    }
    return config;
}

std::vector<std::pair<std::string, kernel::WirelessRadioConfig>>
allDesiredRadioConfigs(const std::optional<libyang::DataNode>& tree)
{
    std::vector<std::pair<std::string, kernel::WirelessRadioConfig>>
        all;
    const auto collect = [&all](const libyang::DataNode& wireless) {
        for (auto radio : yang::children(wireless, "radio", kModule)) {
            if (auto name = leaf(radio, "name")) {
                all.emplace_back(*name, radioConfigFrom(radio));
            }
        }
    };
    if (auto wireless = yang::subtree(tree, kWirelessRoot)) {
        collect(*wireless);
    }
    // Per-instance radio list: the same /wireless/radio list
    // schema-mounted below each enabled network instance. A
    // physical radio is global hardware however many instances
    // name it; identical configs collapse, conflicting ones are
    // an apply error (see apply()).
    if (auto instances = yang::subtree(tree,
            "/ietf-network-instance:network-instances")) {
        for (auto instance : yang::children(*instances,
                 "network-instance", "ietf-network-instance")) {
            if (!localyang::instanceEnabled(instance)) {
                continue;
            }
            for (const auto& mountedRoot
                 : localyang::mountedRoots(instance)) {
                if (auto wireless = yang::child(mountedRoot.node,
                        "wireless", kModule)) {
                    collect(*wireless);
                }
            }
        }
    }
    return all;
}

template <typename Config>
std::optional<std::string> conflictError(
    const std::vector<std::pair<std::string, Config>>& all,
    const char* kind)
{
    std::map<std::string, Config> seen;
    for (const auto& [name, config] : all) {
        auto [it, inserted] = seen.emplace(name, config);
        if (!inserted && !(it->second == config)) {
            return std::format(
                "conflicting wireless {} '{}' defined more than once (global and/or schema-mounted network instances) with different configuration; a physical {} has one configuration",
                kind, name, kind);
        }
    }
    return std::nullopt;
}

} // namespace

std::map<std::string, kernel::WirelessRadioConfig>
WirelessPlugin::desiredRadioConfigs(
    const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, kernel::WirelessRadioConfig> configs;
    for (auto& [name, config] : allDesiredRadioConfigs(tree)) {
        configs.emplace(name, std::move(config));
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
    // symmetric/asymmetric key or truststore CA bag that a
    // reference points at changes no wireless leaf, but the
    // resolved secret/certificate changes and must reach
    // wpa_supplicant/hostapd.
    return {kInterfacesRoot, "/ietf-network-instance:network-instances",
        kWirelessRoot, "/ietf-keystore:keystore",
        "/ietf-truststore:truststore"};
}

std::map<std::string, kernel::WirelessConfig>
WirelessPlugin::desiredConfigs(const std::optional<libyang::DataNode>& tree)
{
    std::map<std::string, kernel::WirelessConfig> configs;
    for (auto& [name, config] : allDesiredConfigs(tree)) {
        // One kernel VAP however many roots name it; identical
        // configs collapse. Conflicting duplicates keep the
        // first here and are rejected in apply(), which is the
        // path that would otherwise act on one of them silently.
        configs.emplace(name, std::move(config));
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
    if (auto conflict = conflictError(allDesiredConfigs(candidate),
            "interface")) {
        return fail(*conflict, EINVAL);
    }
    if (auto conflict = conflictError(allDesiredRadioConfigs(candidate),
            "radio")) {
        return fail(*conflict, EINVAL);
    }
    // Multi-BSS: hostap VAPs sharing one parent radio are BSSs
    // of that radio and must agree on channel/hw-mode/country;
    // checked over the whole desired set before any VAP is
    // touched, so a conflicting BSS fails the commit instead of
    // moving a sibling BSS when its hostapd ENABLEs.
    {
        std::vector<std::pair<std::string, kernel::WirelessConfig>>
            desiredList(desired.begin(), desired.end());
        if (auto res = kernel::validateHostapBssSet(desiredList);
            !res) {
            return res;
        }
    }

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

    // Validate changed long-tail config before touching any
    // VAP, so a bad leaf combination (ampdu-tx without
    // ampdu-rx, ...) fails before a same-commit VAP is cloned.
    for (const auto& [name, config] : desired) {
        const kernel::WirelessConfig empty;
        const auto& had = previous.contains(name)
            ? previous.at(name)
            : empty;
        if (config.longTail == had.longTail) {
            continue;
        }
        if (auto valid = kernel::validateWlanLongTail(config.longTail);
            !valid) {
            return valid;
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
    // kernel defaults, and a radio config that was pending for
    // lack of a VAP can now take effect: re-apply the full
    // unchanged radio config (regdomain/country/tx-power-max)
    // for every radio whose VAPs changed in this commit.
    for (const auto& [name, config] : desiredRadios) {
        if (config.empty() || appliedRadios.contains(name)
            || !changedVapParents.contains(name)) {
            continue;
        }
        const kernel::WirelessRadioConfig empty;
        const auto& had = previousRadios.contains(name)
            ? previousRadios.at(name)
            : empty;
        if (auto res = kernel::applyWirelessRadio(name, config, had);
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
                node.newPath(std::format("{}:wireless/state/", kModule) + path,
                    value, libyang::CreationOptions::Update);
            };
            add("wpa-supplicant-available",
                state.wpaSupplicantAvailable ? "true" : "false");
            add("hostapd-available",
                state.hostapdAvailable ? "true" : "false");
            if (!state.clientState.empty()) {
                add("client-state",
                    std::format("openconfig-wifi-types:{}", state.clientState));
            }
            if (!state.wpaState.empty()) {
                add("wpa-state", state.wpaState);
            }
            if (state.ssid) {
                add("ssid", *state.ssid);
            }
            if (state.ssidOctets) {
                add("ssid-octets", base64Encode(*state.ssidOctets));
            }
            if (state.bssid) {
                add("bssid", *state.bssid);
            }
            if (state.frequency != 0) {
                add("frequency", std::to_string(state.frequency));
            }
            if (!state.operatingFrequency.empty()) {
                add("operating-frequency",
                    std::format("openconfig-wifi-types:{}", state.operatingFrequency));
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
            if (state.regdomain) {
                add("regdomain", *state.regdomain);
            }
            for (const auto& result : state.scanResults) {
                const std::string scanBase
                    = std::format("scan-result[bssid='{}']", result.bssid);
                add(std::format("{}/bssid", scanBase), result.bssid);
                if (result.ssid) {
                    add(std::format("{}/ssid", scanBase), *result.ssid);
                }
                if (result.ssidOctets) {
                    add(std::format("{}/ssid-octets", scanBase),
                        base64Encode(*result.ssidOctets));
                }
                if (result.frequency != 0) {
                    add(std::format("{}/frequency", scanBase),
                        std::to_string(result.frequency));
                }
                if (!result.operatingFrequency.empty()) {
                    add(std::format("{}/operating-frequency", scanBase),
                        std::format("openconfig-wifi-types:{}", result.operatingFrequency));
                }
                if (result.channel != 0) {
                    add(std::format("{}/channel", scanBase),
                        std::to_string(result.channel));
                }
                if (result.signalDb) {
                    add(std::format("{}/signal-db", scanBase),
                        std::to_string(*result.signalDb));
                }
                if (result.noiseDb) {
                    add(std::format("{}/noise-db", scanBase),
                        std::to_string(*result.noiseDb));
                }
                if (!result.security.empty()) {
                    add(std::format("{}/security", scanBase), result.security);
                }
                for (const auto& akm : result.keyManagement) {
                    node.newPath(std::format("{}:wireless/state/{}/key-management", kModule, scanBase),
                        akm);
                }
                add(std::format("{}/privacy", scanBase),
                    result.privacy ? "true" : "false");
                if (result.beaconIntervalMs) {
                    add(std::format("{}/beacon-interval-ms", scanBase),
                        std::to_string(*result.beaconIntervalMs));
                }
            }
            if (auto name = yang::value(node, "name",
                    "ietf-interfaces")) {
                fillLongTailState(node, *name);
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
            const std::string base = std::format("{}/interface[name='{}']", kInterfacesRoot, iface.name);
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
            auto entry = root->newPath(std::format("{}/type", base),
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
                              entry.newPath(std::format("state/{}", path), value,
                                  libyang::CreationOptions::Update);
                          };
                          const auto addList = [&entry](
                                                   const std::string& path,
                                                   const std::string& value) {
                              entry.newPath(std::format("state/{}", path), value);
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
                                  std::format("openconfig-wifi-types:{}", band));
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
                          if (state.regdomain) {
                              add("regdomain", *state.regdomain);
                          }
                          if (state.location) {
                              add("location", *state.location);
                          }
                          if (state.ecm) {
                              add("ecm",
                                  *state.ecm ? "true" : "false");
                          }
                          {
                              // Pending = configured radio leaves
                              // the kernel does not have (yet):
                              // no VAP to carry them, hardware
                              // absent, or values differ.
                              const auto cfgCountry
                                  = leaf(entry, "country");
                              const auto cfgRegdomain
                                  = leaf(entry, "regdomain");
                              const auto cfgTx
                                  = leaf(entry, "tx-power-max");
                              const auto cfgLocation
                                  = leaf(entry, "location");
                              const auto cfgEcm
                                  = leaf(entry, "ecm");
                              bool pending = false;
                              if (cfgCountry || cfgRegdomain
                                  || cfgTx || cfgLocation || cfgEcm) {
                                  if (!state.present
                                      || state.vaps.empty()) {
                                      pending = true;
                                  }
                                  if (cfgCountry
                                      && state.country != cfgCountry) {
                                      pending = true;
                                  }
                                  if (cfgRegdomain
                                      && state.regdomain
                                          != cfgRegdomain) {
                                      pending = true;
                                  }
                                  if (cfgLocation
                                      && state.location
                                          != cfgLocation) {
                                      pending = true;
                                  }
                                  if (cfgEcm) {
                                      const bool want
                                          = *cfgEcm == "true";
                                      if (!state.ecm
                                          || *state.ecm != want) {
                                          pending = true;
                                      }
                                  }
                                  if (cfgTx) {
                                      const double want = std::strtod(
                                          cfgTx->c_str(), nullptr);
                                      if (!state.txPowerMaxDb
                                          || std::fabs(
                                                 *state.txPowerMaxDb
                                                 - want)
                                              > 0.01) {
                                      pending = true;
                                      }
                                  }
                              }
                              add("config-pending",
                                  pending ? "true" : "false");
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
                              const std::string base = std::format(
                                  "channel[frequency='{}'][flags='{}']",
                                  channel.frequency, channel.flags);
                              add(std::format("{}/frequency", base),
                                  std::to_string(channel.frequency));
                              add(std::format("{}/flags", base),
                                  std::to_string(channel.flags));
                              if (channel.channel != 0) {
                                  add(std::format("{}/channel", base),
                                      std::to_string(channel.channel));
                              }
                              if (!channel.operatingFrequency.empty()) {
                                  add(std::format("{}/operating-frequency", base),
                                      std::format("openconfig-wifi-types:{}", channel.operatingFrequency));
                              }
                              if (channel.widthMhz != 0) {
                                  add(std::format("{}/width", base),
                                      std::to_string(channel.widthMhz));
                              }
                              if (channel.maxTxPowerDb) {
                                  add(std::format("{}/max-tx-power", base),
                                      decimal(*channel.maxTxPowerDb));
                              }
                          }
                      };
            if (container) {
                std::map<std::string, libyang::DataNode> entries;
                for (auto entry
                     : yang::children(*container, "radio", kModule)) {
                    if (auto name = leaf(entry, "name")) {
                        entries.emplace(*name, entry);
                    }
                }
                std::set<std::string> detectedNames;
                for (const auto& state : detected) {
                    detectedNames.insert(state.name);
                    auto found = entries.find(state.name);
                    if (found == entries.end()) {
                        // Device names come from the kernel sysctl
                        // and contain no quote.
                        container->newPath(
                            std::format("radio[name='{}']/name", state.name),
                            state.name,
                            libyang::CreationOptions::Update);
                        auto created = yang::subtree(root,
                            std::format("{}/radio[name='{}']", kWirelessRoot, state.name));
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
            // Per-instance radio lists: same fill under each
            // mounted root that already carries a wireless
            // container. A mount whose schema has no
            // stelleri-wireless module is skipped, not fatal.
            if (auto instances = yang::subtree(root,
                    "/ietf-network-instance:network-instances")) {
                for (auto instance : yang::children(*instances,
                         "network-instance",
                         "ietf-network-instance")) {
                    for (const auto& mountedRoot
                         : localyang::mountedRoots(instance)) {
                        auto mounted = yang::child(mountedRoot.node,
                            "wireless", kModule);
                        if (!mounted) {
                            continue;
                        }
                        try {
                            std::map<std::string, libyang::DataNode>
                                entries;
                            for (auto entry : yang::children(*mounted,
                                     "radio", kModule)) {
                                if (auto name = leaf(entry, "name")) {
                                    entries.emplace(*name, entry);
                                }
                            }
                            std::set<std::string> seen;
                            for (const auto& state : detected) {
                                seen.insert(state.name);
                                auto found = entries.find(state.name);
                                if (found == entries.end()) {
                                    mounted->newPath(
                                        std::format("radio[name='{}']/name", state.name),
                                        state.name,
                                        libyang::CreationOptions::
                                            Update);
                                    for (auto entry : yang::children(
                                             *mounted, "radio",
                                             kModule)) {
                                        if (leaf(entry, "name")
                                            == state.name) {
                                            found = entries
                                                        .emplace(
                                                            state.name,
                                                            entry)
                                                        .first;
                                            break;
                                        }
                                    }
                                    if (found == entries.end()) {
                                        continue;
                                    }
                                }
                                fillRadio(found->second, state);
                            }
                            for (const auto& [name, entry] : entries) {
                                if (seen.contains(name)) {
                                    continue;
                                }
                                kernel::WirelessRadioState absent;
                                absent.name = name;
                                absent.driver
                                    = kernel::wirelessDriverName(name);
                                absent.present = false;
                                fillRadio(entry, absent);
                            }
                        } catch (const std::exception&) {
                            continue; // mount without this module
                        }
                    }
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
