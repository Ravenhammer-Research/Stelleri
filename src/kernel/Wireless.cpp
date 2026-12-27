#include "kernel/Wireless.hpp"

#include "kernel/UniqueFd.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <cmath>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net80211/ieee80211_freebsd.h>
#include <net80211/ieee80211_ioctl.h>
#include <net80211/ieee80211_regdomain.h>
#include <net80211/ieee80211_var.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <utility>
#include <array>
#include <chrono>
#include <map>
#include <set>

namespace stelleri::kernel {
namespace {

Error errnoError(const std::string& what, int errorNumber = errno)
{
    return Error{what + ": " + std::strerror(errorNumber), errorNumber};
}

std::string formatMac(const std::uint8_t* mac)
{
    char buffer[18] = {};
    std::snprintf(buffer, sizeof(buffer), "%02x:%02x:%02x:%02x:%02x:%02x",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buffer;
}

bool parseMac(const std::string& text, std::array<std::uint8_t, 6>& mac)
{
    if (text.size() != 17) {
        return false;
    }
    for (int i = 0; i < 6; ++i) {
        const std::string part = text.substr(static_cast<std::size_t>(i) * 3, 2);
        char* end = nullptr;
        const long value = std::strtol(part.c_str(), &end, 16);
        if (end == part.c_str() || *end != '\0' || value < 0 || value > 255) {
            return false;
        }
        if (i < 5 && text[static_cast<std::size_t>(i) * 3 + 2] != ':') {
            return false;
        }
        mac[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(value);
    }
    return true;
}

bool isZeroMac(const std::array<std::uint8_t, 6>& mac)
{
    return std::all_of(mac.begin(), mac.end(),
        [](std::uint8_t byte) { return byte == 0; });
}

/// Strict UTF-8 validation, so a non-UTF-8 SSID is reported as absent
/// rather than as invalid YANG string data.
bool validUtf8(const std::string& text)
{
    std::size_t i = 0;
    while (i < text.size()) {
        const auto byte = static_cast<unsigned char>(text[i]);
        std::size_t length = 0;
        std::uint32_t codepoint = 0;
        if (byte < 0x80) {
            length = 1;
            codepoint = byte;
        } else if ((byte & 0xe0) == 0xc0) {
            length = 2;
            codepoint = byte & 0x1f;
        } else if ((byte & 0xf0) == 0xe0) {
            length = 3;
            codepoint = byte & 0x0f;
        } else if ((byte & 0xf8) == 0xf0) {
            length = 4;
            codepoint = byte & 0x07;
        } else {
            return false;
        }
        if (i + length > text.size()) {
            return false;
        }
        for (std::size_t j = 1; j < length; ++j) {
            const auto cont = static_cast<unsigned char>(text[i + j]);
            if ((cont & 0xc0) != 0x80) {
                return false;
            }
            codepoint = (codepoint << 6) | (cont & 0x3f);
        }
        // Overlong forms, surrogates and out-of-range codepoints.
        if ((length == 2 && codepoint < 0x80)
            || (length == 3 && codepoint < 0x800)
            || (length == 4 && codepoint < 0x10000)
            || codepoint > 0x10ffff
            || (codepoint >= 0xd800 && codepoint <= 0xdfff)) {
            return false;
        }
        i += length;
    }
    return true;
}

std::vector<std::string> splitLines(const std::string& text)
{
    std::vector<std::string> lines;
    std::size_t start = 0;
    while (start <= text.size()) {
        const auto newline = text.find('\n', start);
        std::string line = text.substr(start,
            newline == std::string::npos ? std::string::npos : newline - start);
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        lines.push_back(std::move(line));
        if (newline == std::string::npos) {
            break;
        }
        start = newline + 1;
    }
    return lines;
}

std::string trim(const std::string& text)
{
    const auto first = text.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return {};
    }
    const auto last = text.find_last_not_of(" \t\r\n");
    return text.substr(first, last - first + 1);
}

/// One SIOCG80211/SIOCS80211 request. The socket is opened per call;
/// wireless state reads are not hot enough to pool it, and a fresh
/// socket cannot carry a stale FIB.
Result<ieee80211req> net80211Request(const std::string& interface,
    std::uint16_t type, bool set, std::int16_t value = 0,
    void* data = nullptr, std::uint16_t length = 0)
{
    if (interface.empty() || interface.size() >= IFNAMSIZ) {
        return fail("invalid interface name '" + interface + "'", EINVAL);
    }
    UniqueFd socket(::socket(AF_LOCAL, SOCK_DGRAM, 0));
    if (!socket) {
        return std::unexpected(errnoError("cannot open socket"));
    }
    ieee80211req request{};
    std::strncpy(request.i_name, interface.c_str(), IFNAMSIZ - 1);
    request.i_type = type;
    request.i_val = value;
    request.i_len = length;
    request.i_data = data;
    if (::ioctl(socket.get(), set ? SIOCS80211 : SIOCG80211, &request) != 0) {
        return std::unexpected(errnoError(
            std::string(set ? "SIOCS80211" : "SIOCG80211") + " type "
            + std::to_string(type) + " on " + interface));
    }
    return request;
}

bool enterprise(const std::string& security)
{
    return security == "WPA2_ENTERPRISE" || security == "WPA3_ENTERPRISE";
}

bool validMode(const std::string& mode)
{
    return mode.empty() || mode == "station" || mode == "adhoc"
        || mode == "ibss" || mode == "mesh" || mode == "monitor"
        || mode == "hostap" || mode == "wds";
}

int opmodeFor(const std::string& mode)
{
    if (mode == "adhoc" || mode == "ibss") {
        return IEEE80211_M_IBSS;
    }
    if (mode == "wds") {
        return IEEE80211_M_WDS;
    }
    if (mode == "mesh") {
        return IEEE80211_M_MBSS;
    }
    if (mode == "monitor") {
        return IEEE80211_M_MONITOR;
    }
    if (mode == "hostap") {
        return IEEE80211_M_HOSTAP;
    }
    return IEEE80211_M_STA;
}

bool personal(const std::string& security)
{
    return security == "WPA2_PERSONAL" || security == "WPA3_SAE"
        || security == "WPA3_2_SAE_TRANSITION";
}

int managementFrameProtectionValue(const WirelessNetwork& network)
{
    if (network.managementFrameProtection == "disabled") {
        return 0;
    }
    if (network.managementFrameProtection == "optional") {
        return 1;
    }
    if (network.managementFrameProtection == "required") {
        return 2;
    }
    // Security-mode defaults: WPA3 and Enhanced Open require PMF,
    // WPA2-Enterprise negotiates it, the rest leave it off.
    if (network.security == "WPA3_SAE"
        || network.security == "WPA3_2_SAE_TRANSITION"
        || network.security == "WPA3_ENTERPRISE"
        || network.security == "ENHANCED_OPEN") {
        return 2;
    }
    if (network.security == "WPA2_ENTERPRISE") {
        return 1;
    }
    return 0;
}

bool controlSocketSafe(const std::string& value)
{
    // The control socket is a line protocol: a newline or NUL in a
    // value would split the command. Reject, never sanitize silently.
    return value.find_first_of("\n\r") == std::string::npos
        && value.find('\0') == std::string::npos;
}

} // namespace

std::string wpaQuote(const std::string& value)
{
    std::string quoted = "\"";
    for (const char ch : value) {
        if (ch == '"' || ch == '\\') {
            quoted += '\\';
            quoted += ch;
        } else if (static_cast<unsigned char>(ch) < 0x20) {
            char buffer[5] = {};
            std::snprintf(buffer, sizeof(buffer), "\\x%02x",
                static_cast<unsigned char>(ch));
            quoted += buffer;
        } else {
            quoted += ch;
        }
    }
    quoted += '"';
    return quoted;
}

Result<std::vector<std::pair<std::string, std::string>>>
wpaNetworkFields(const WirelessNetwork& network,
    const std::string& interfaceMode)
{
    using Fields = std::vector<std::pair<std::string, std::string>>;
    if (network.ssid.empty() || network.ssid.size() > IEEE80211_NWID_LEN) {
        return fail("wireless network SSID must be 1..32 bytes", EINVAL);
    }
    if (!controlSocketSafe(network.ssid)) {
        return fail("wireless network SSID contains control characters",
            EINVAL);
    }
    const std::set<std::string> modes{"OPEN", "WPA2_PERSONAL", "WPA3_SAE",
        "WPA3_2_SAE_TRANSITION", "WPA2_ENTERPRISE", "WPA3_ENTERPRISE",
        "ENHANCED_OPEN"};
    if (!modes.contains(network.security)) {
        return fail("unknown wireless security mode '" + network.security
                + "'",
            EINVAL);
    }
    if (!validMode(interfaceMode)) {
        return fail("unknown wireless operating mode '" + interfaceMode + "'",
            EINVAL);
    }
    if (interfaceMode == "monitor" || interfaceMode == "hostap"
        || interfaceMode == "wds") {
        // Monitor VAPs take no network block; hostap needs hostapd,
        // not wpa_supplicant. Reject instead of silently configuring
        // a station network on a non-station VAP.
        return fail("wireless network '" + network.ssid
                + "' cannot be configured on a " + interfaceMode
                + " interface (monitor/wds take no network; hostap is "
                  "hostapd, not wpa_supplicant)",
            EINVAL);
    }
    if (!network.managementFrameProtection.empty()
        && network.managementFrameProtection != "disabled"
        && network.managementFrameProtection != "optional"
        && network.managementFrameProtection != "required") {
        return fail("unknown management-frame-protection '"
                + network.managementFrameProtection + "'",
            EINVAL);
    }
    if (network.bssid) {
        std::array<std::uint8_t, 6> mac{};
        if (!parseMac(*network.bssid, mac) || isZeroMac(mac)) {
            return fail("invalid wireless BSSID '" + *network.bssid + "'",
                EINVAL);
        }
    }
    for (const auto frequency : network.frequencies) {
        if (frequency < 2000 || frequency > 8000) {
            return fail("invalid wireless frequency "
                    + std::to_string(frequency) + " MHz",
                EINVAL);
        }
    }

    if (network.passphraseKeystoreRef && !network.passphrase) {
        return fail("wireless network '" + network.ssid
                + "' passphrase-keystore-ref '"
                + *network.passphraseKeystoreRef
                + "' did not resolve to a cleartext symmetric key "
                  "in ietf-keystore",
            EINVAL);
    }
    if (network.passwordKeystoreRef && !network.password) {
        return fail("wireless network '" + network.ssid
                + "' password-keystore-ref '"
                + *network.passwordKeystoreRef
                + "' did not resolve to a cleartext symmetric key "
                  "in ietf-keystore",
            EINVAL);
    }
    Fields fields;
    fields.emplace_back("ssid", wpaQuote(network.ssid));
    fields.emplace_back("scan_ssid", network.hidden ? "1" : "0");
    fields.emplace_back("priority", std::to_string(network.priority));
    fields.emplace_back("disabled", network.enabled ? "0" : "1");
    if (network.bssid) {
        fields.emplace_back("bssid", *network.bssid);
    }
    if (!network.frequencies.empty()) {
        std::string list;
        for (const auto frequency : network.frequencies) {
            if (!list.empty()) {
                list += ' ';
            }
            list += std::to_string(frequency);
        }
        fields.emplace_back("freq_list", list);
    }
    fields.emplace_back("ieee80211w",
        std::to_string(managementFrameProtectionValue(network)));
    if (interfaceMode == "ibss") {
        fields.emplace_back("mode", "1"); // IBSS (adhoc)
        if (!network.frequencies.empty()) {
            fields.emplace_back("frequency",
                std::to_string(network.frequencies.front()));
        }
    } else if (interfaceMode == "mesh") {
        fields.emplace_back("mode", "5"); // IEEE 802.11s mesh point
        if (network.frequencies.empty()) {
            return fail("mesh network '" + network.ssid
                    + "' needs a frequency (mesh point channel)",
                EINVAL);
        }
        fields.emplace_back("frequency",
            std::to_string(network.frequencies.front()));
    }
    if (network.proactiveKeyCaching) {
        fields.emplace_back("proactive_key_caching",
            *network.proactiveKeyCaching ? "1" : "0");
    }
    if (network.wpsDisabled) {
        fields.emplace_back("wps_disabled", "1");
    }
    if (network.dppConnector) {
        fields.emplace_back("dpp_connector", wpaQuote(*network.dppConnector));
    }
    if (network.dppCsign) {
        fields.emplace_back("dpp_csign", wpaQuote(*network.dppCsign));
    }
    if (network.dppNetAccessKey) {
        fields.emplace_back("dpp_netaccesskey",
            wpaQuote(*network.dppNetAccessKey));
    }

    if (network.security == "OPEN") {
        fields.emplace_back("key_mgmt", "NONE");
    } else if (personal(network.security)) {
        if (!network.passphrase || network.passphrase->size() < 8
            || network.passphrase->size() > 63) {
            return fail("wireless network '" + network.ssid
                    + "' needs an 8..63 character passphrase",
                EINVAL);
        }
        if (!controlSocketSafe(*network.passphrase)) {
            return fail("wireless passphrase contains control characters",
                EINVAL);
        }
        fields.emplace_back("proto", "RSN");
        fields.emplace_back("pairwise", "CCMP");
        fields.emplace_back("group", "CCMP");
        std::string keyMgmt = network.security == "WPA2_PERSONAL"
            ? "WPA-PSK"
            : network.security == "WPA3_SAE" ? "SAE" : "SAE WPA-PSK";
        if (network.fastTransition) {
            // 802.11r: add the FT AKM alongside, so FT and non-FT
            // BSSs of the same ESS both work.
            keyMgmt += network.security == "WPA2_PERSONAL" ? " FT-PSK"
                : network.security == "WPA3_SAE" ? " FT-SAE"
                                                  : " FT-SAE FT-PSK";
        }
        if (network.fils) {
            return fail("FILS is an enterprise AKM; network '"
                    + network.ssid + "' is " + network.security,
                EINVAL);
        }
        fields.emplace_back("key_mgmt", keyMgmt);
        fields.emplace_back("psk", wpaQuote(*network.passphrase));
        if (network.security != "WPA2_PERSONAL") {
            fields.emplace_back("sae_password",
                wpaQuote(*network.passphrase));
        }
    } else if (network.security == "ENHANCED_OPEN") {
        fields.emplace_back("key_mgmt", "OWE");
        fields.emplace_back("proto", "RSN");
        fields.emplace_back("pairwise", "CCMP");
        fields.emplace_back("group", "CCMP");
    } else { // enterprise
        const bool simMethod = network.eapMethod == "SIM"
            || network.eapMethod == "AKA"
            || network.eapMethod == "AKA_PRIME";
        if (network.eapMethod != "PEAP" && network.eapMethod != "TTLS"
            && network.eapMethod != "TLS" && network.eapMethod != "PWD"
            && network.eapMethod != "FAST" && !simMethod) {
            return fail("wireless network '" + network.ssid
                    + "' needs an EAP method "
                      "(PEAP/TTLS/TLS/PWD/FAST/SIM/AKA/AKA_PRIME)",
                EINVAL);
        }
        if (!network.identity || network.identity->empty()) {
            return fail("wireless network '" + network.ssid
                    + "' needs an EAP identity",
                EINVAL);
        }
        std::string keyMgmt = "WPA-EAP";
        if (network.fils) {
            keyMgmt = network.fastTransition
                ? "FT-FILS-SHA256 FILS-SHA256 WPA-EAP"
                : "FILS-SHA256 WPA-EAP";
        } else if (network.fastTransition) {
            keyMgmt = "FT-EAP WPA-EAP";
        }
        fields.emplace_back("key_mgmt", keyMgmt);
        if (network.fils) {
            fields.emplace_back("erp", "1");
        }
        fields.emplace_back("proto", "RSN");
        fields.emplace_back("pairwise", "CCMP");
        fields.emplace_back("group", "CCMP");
        fields.emplace_back("eap",
            network.eapMethod == "AKA_PRIME" ? "AKA'" : network.eapMethod);
        fields.emplace_back("identity", wpaQuote(*network.identity));
        if (network.anonymousIdentity) {
            fields.emplace_back("anonymous_identity",
                wpaQuote(*network.anonymousIdentity));
        }
        if (network.eapMethod != "TLS" && !simMethod
            && network.eapMethod != "FAST") {
            if (!network.password || network.password->empty()) {
                return fail("wireless network '" + network.ssid
                        + "' needs an EAP password",
                    EINVAL);
            }
            if (!controlSocketSafe(*network.password)) {
                return fail("EAP password contains control characters",
                    EINVAL);
            }
            fields.emplace_back("password", wpaQuote(*network.password));
        }
        if (network.eapMethod == "PEAP" || network.eapMethod == "TTLS"
            || (network.eapMethod == "FAST" && network.phase2)) {
            fields.emplace_back("phase2",
                wpaQuote(network.phase2.value_or(
                    network.eapMethod == "PEAP" ? "auth=MSCHAPV2"
                                                : "auth=PAP")));
        }
        if (network.eapMethod == "FAST" && network.password) {
            if (!controlSocketSafe(*network.password)) {
                return fail("EAP password contains control characters",
                    EINVAL);
            }
            fields.emplace_back("password", wpaQuote(*network.password));
        }
        if (simMethod && network.pin) {
            fields.emplace_back("pin", wpaQuote(*network.pin));
        }
        if (network.phase1) {
            fields.emplace_back("phase1", wpaQuote(*network.phase1));
        } else if (network.eapMethod == "FAST") {
            // Anonymous provisioning off by default is wpa's choice;
            // only set phase1 when the operator asked. pac_file
            // below is where provisioned PACs persist.
        }
        if (network.pacFile) {
            fields.emplace_back("pac_file", wpaQuote(*network.pacFile));
        }
        if (network.keyId) {
            fields.emplace_back("key_id", wpaQuote(*network.keyId));
        }
        if (network.caCertificate) {
            fields.emplace_back("ca_cert", wpaQuote(*network.caCertificate));
        }
        if (network.eapMethod == "TLS") {
            if (!network.clientCertificate || !network.privateKey) {
                return fail("wireless network '" + network.ssid
                        + "' (EAP-TLS) needs client-certificate and "
                          "private-key paths",
                    EINVAL);
            }
            fields.emplace_back("client_cert",
                wpaQuote(*network.clientCertificate));
            fields.emplace_back("private_key",
                wpaQuote(*network.privateKey));
        }
        if (network.privateKeyPassphrase) {
            fields.emplace_back("private_key_passwd",
                wpaQuote(*network.privateKeyPassphrase));
        }
        if (network.domainSuffixMatch) {
            fields.emplace_back("domain_suffix_match",
                wpaQuote(*network.domainSuffixMatch));
        }
    }
    if (!enterprise(network.security) && !network.eapMethod.empty()) {
        return fail("wireless network '" + network.ssid
                + "' has EAP parameters but security is "
                + network.security,
            EINVAL);
    }
    if (!personal(network.security) && network.passphrase) {
        return fail("wireless network '" + network.ssid
                + "' has a passphrase but security is " + network.security,
            EINVAL);
    }
    for (const auto& [field, value] : fields) {
        [[maybe_unused]] const auto& name = field;
        if (!controlSocketSafe(value)) {
            return fail("wireless field value contains control characters",
                EINVAL);
        }
    }
    return fields;
}

std::uint32_t channelForFrequency(std::uint32_t frequencyMhz)
{
    if (frequencyMhz == 2484) {
        return 14;
    }
    if (frequencyMhz >= 2412 && frequencyMhz <= 2472
        && (frequencyMhz - 2407) % 5 == 0) {
        return (frequencyMhz - 2407) / 5;
    }
    if (frequencyMhz >= 5000 && frequencyMhz < 5900
        && (frequencyMhz - 5000) % 5 == 0) {
        return (frequencyMhz - 5000) / 5;
    }
    if (frequencyMhz >= 5955 && frequencyMhz <= 7115
        && (frequencyMhz - 5950) % 5 == 0) {
        return (frequencyMhz - 5950) / 5;
    }
    return 0;
}

std::string operatingFrequencyFor(std::uint32_t frequencyMhz)
{
    if (frequencyMhz >= 2400 && frequencyMhz < 2500) {
        return "FREQ_2GHZ";
    }
    if (frequencyMhz >= 4900 && frequencyMhz < 5900) {
        return "FREQ_5GHZ";
    }
    if (frequencyMhz >= 5925 && frequencyMhz <= 7125) {
        return "FREQ_6GHZ";
    }
    return {};
}

namespace {

std::string clientStateFor(const std::string& wpaState)
{
    if (wpaState == "COMPLETED") {
        return "AUTHENTICATED";
    }
    if (wpaState == "ASSOCIATED" || wpaState == "4WAY_HANDSHAKE"
        || wpaState == "GROUP_HANDSHAKE") {
        return "ASSOCIATED";
    }
    if (wpaState == "AUTHENTICATING" || wpaState == "ASSOCIATING"
        || wpaState == "SCANNING") {
        return "L2AUTH_REQD";
    }
    if (wpaState == "DISCONNECTED" || wpaState == "INACTIVE"
        || wpaState == "INTERFACE_DISABLED") {
        return "INACTIVE";
    }
    return {};
}

std::uint32_t parseUnsigned(const std::string& text)
{
    if (text.empty()) {
        return 0;
    }
    char* end = nullptr;
    const auto value = std::strtoul(text.c_str(), &end, 10);
    return end == text.c_str() ? 0 : static_cast<std::uint32_t>(value);
}

std::int32_t parseSigned(const std::string& text)
{
    if (text.empty()) {
        return 0;
    }
    char* end = nullptr;
    const auto value = std::strtol(text.c_str(), &end, 10);
    return end == text.c_str() ? 0 : static_cast<std::int32_t>(value);
}

} // namespace

Result<WirelessState> parseWpaStatus(const std::string& reply)
{
    WirelessState state;
    state.wpaSupplicantAvailable = true;
    for (const auto& line : splitLines(reply)) {
        const auto equals = line.find('=');
        if (equals == std::string::npos) {
            continue;
        }
        const std::string key = line.substr(0, equals);
        const std::string value = line.substr(equals + 1);
        if (key == "wpa_state") {
            state.wpaState = value;
        } else if (key == "ssid" && !value.empty()) {
            state.ssid = value;
        } else if (key == "bssid" && !value.empty()) {
            state.bssid = value;
        } else if (key == "freq") {
            state.frequency = parseUnsigned(value);
        } else if (key == "key_mgmt") {
            state.keyManagement = value;
        } else if (key == "pairwise_cipher") {
            state.pairwiseCipher = value;
        } else if (key == "group_cipher") {
            state.groupCipher = value;
        } else if (key == "mode") {
            state.operatingMode = value;
        }
    }
    if (state.wpaState.empty()) {
        return fail("wpa_supplicant STATUS reply has no wpa_state");
    }
    state.clientState = clientStateFor(state.wpaState);
    if (state.frequency != 0) {
        state.channel = channelForFrequency(state.frequency);
        state.operatingFrequency = operatingFrequencyFor(state.frequency);
    }
    // STATUS reports ssid/bssid of the selected network even before
    // association completes; only call it associated state then.
    if (state.wpaState == "DISCONNECTED" || state.wpaState == "INACTIVE"
        || state.wpaState == "SCANNING"
        || state.wpaState == "INTERFACE_DISABLED") {
        state.ssid.reset();
        state.bssid.reset();
    }
    return state;
}

Result<std::vector<WirelessScanResult>> parseWpaScanResults(
    const std::string& reply)
{
    std::vector<WirelessScanResult> results;
    for (const auto& line : splitLines(reply)) {
        if (line.empty() || line.starts_with("bssid")) {
            continue; // header
        }
        // bssid \t frequency \t signal level \t flags \t ssid
        std::vector<std::string> columns;
        std::size_t start = 0;
        while (columns.size() < 4) {
            const auto tab = line.find('\t', start);
            if (tab == std::string::npos) {
                break;
            }
            columns.push_back(line.substr(start, tab - start));
            start = tab + 1;
        }
        if (columns.size() != 4) {
            continue;
        }
        WirelessScanResult result;
        result.bssid = trim(columns[0]);
        std::array<std::uint8_t, 6> mac{};
        if (!parseMac(result.bssid, mac)) {
            continue;
        }
        result.frequency = parseUnsigned(trim(columns[1]));
        result.channel = channelForFrequency(result.frequency);
        result.operatingFrequency = operatingFrequencyFor(result.frequency);
        result.signalDb = parseSigned(trim(columns[2]));
        const std::string flags = columns[3];
        const std::string ssid = line.substr(start);
        if (!ssid.empty() && validUtf8(ssid)) {
            result.ssid = ssid;
        }
        result.privacy = flags.find("[WPA") != std::string::npos
            || flags.find("[RSN") != std::string::npos
            || flags.find("[WEP") != std::string::npos;
        // Flags look like [WPA2-PSK-CCMP][RSN-SAE-CCMP][ESS]. Map the
        // AKM tokens; anything unrecognized leaves security unset
        // rather than guessed.
        const bool sae = flags.find("SAE") != std::string::npos;
        const bool psk = flags.find("PSK") != std::string::npos;
        const bool eap = flags.find("EAP") != std::string::npos;
        const bool owe = flags.find("OWE") != std::string::npos;
        if (sae) {
            result.keyManagement.push_back("SAE");
        }
        if (psk) {
            result.keyManagement.push_back("PSK");
        }
        if (eap) {
            result.keyManagement.push_back("802.1X");
        }
        if (owe) {
            result.keyManagement.push_back("OWE");
        }
        if (owe) {
            result.security = "ENHANCED_OPEN";
        } else if (sae && psk) {
            result.security = "WPA3_2_SAE_TRANSITION";
        } else if (sae) {
            result.security = "WPA3_SAE";
        } else if (psk && flags.find("WPA2") != std::string::npos) {
            result.security = "WPA2_PERSONAL";
        } else if (eap && flags.find("WPA2") != std::string::npos) {
            result.security = "WPA2_ENTERPRISE";
        } else if (!result.privacy) {
            result.security = "OPEN";
        }
        results.push_back(std::move(result));
    }
    return results;
}

std::pair<std::string, std::vector<std::string>> securityFromIes(
    bool privacy, const std::vector<std::uint8_t>& rsnIe,
    const std::vector<std::uint8_t>& wpaIe)
{
    std::vector<std::string> akms;
    bool rsn = false;
    bool wpa1 = false;
    const auto readAkms = [&akms](const std::uint8_t* data, std::size_t length,
                              bool isRsn) {
        // RSN IE body: version(2) group cipher(4) pairwise count(2)
        // pairwise(4*n) AKM count(2) AKM(4*m) [capabilities(2)...].
        // WPA IE body is the same after the 4-byte OUI/type prefix.
        std::size_t offset = isRsn ? 2 : 6;
        const auto u16le = [data, length](std::size_t at) -> int {
            if (at + 2 > length) {
                return -1;
            }
            return data[at] | (data[at + 1] << 8);
        };
        offset += 4; // group cipher
        const int pairwiseCount = u16le(offset);
        if (pairwiseCount < 0) {
            return;
        }
        offset += 2 + static_cast<std::size_t>(pairwiseCount) * 4;
        const int akmCount = u16le(offset);
        if (akmCount < 0) {
            return;
        }
        offset += 2;
        for (int i = 0; i < akmCount; ++i, offset += 4) {
            if (offset + 4 > length) {
                return;
            }
            // OUI 00-0f-ac (RSN) / 00-50-f2 (WPA), then suite type.
            const std::uint8_t suite = data[offset + 3];
            const char* name = nullptr;
            switch (suite) {
            case 1: name = "802.1X"; break;
            case 2: name = "PSK"; break;
            case 3: name = "FT-802.1X"; break;
            case 4: name = "FT-PSK"; break;
            case 5: name = "802.1X-SHA256"; break;
            case 6: name = "PSK-SHA256"; break;
            case 8: name = "SAE"; break;
            case 9: name = "FT-SAE"; break;
            case 11: name = "802.1X-SUITE-B"; break;
            case 12: name = "802.1X-SUITE-B-192"; break;
            case 18: name = "OWE"; break;
            default: break;
            }
            if (name != nullptr
                && std::find(akms.begin(), akms.end(), name) == akms.end()) {
                akms.emplace_back(name);
            }
        }
    };
    if (rsnIe.size() >= 2) {
        rsn = true;
        readAkms(rsnIe.data(), rsnIe.size(), true);
    }
    if (wpaIe.size() >= 6) {
        wpa1 = true;
        readAkms(wpaIe.data(), wpaIe.size(), false);
    }
    const auto has = [&akms](const char* name) {
        return std::find(akms.begin(), akms.end(), name) != akms.end();
    };
    std::string security;
    if (has("OWE")) {
        security = "ENHANCED_OPEN";
    } else if (has("SAE") && has("PSK")) {
        security = "WPA3_2_SAE_TRANSITION";
    } else if (has("SAE")) {
        security = "WPA3_SAE";
    } else if (rsn && has("PSK")) {
        security = "WPA2_PERSONAL";
    } else if (rsn && (has("802.1X") || has("802.1X-SHA256"))) {
        security = "WPA2_ENTERPRISE";
    } else if (!privacy && !rsn && !wpa1) {
        security = "OPEN";
    }
    // WPA1-only, WEP and unmapped AKMs stay unset: stelleri does not
    // configure them and will not mislabel them as WPA2.
    return {security, akms};
}

std::vector<WirelessScanResult> parseNet80211ScanResults(
    const std::uint8_t* data, std::size_t length)
{
    std::vector<WirelessScanResult> results;
    std::size_t offset = 0;
    while (offset + sizeof(ieee80211req_scan_result) <= length) {
        ieee80211req_scan_result record{};
        std::memcpy(&record, data + offset, sizeof(record));
        if (record.isr_len < sizeof(record)
            || offset + record.isr_len > length) {
            break; // malformed tail; keep what decoded cleanly
        }
        WirelessScanResult result;
        result.bssid = formatMac(record.isr_bssid);
        result.frequency = record.isr_freq;
        result.channel = channelForFrequency(result.frequency);
        if (record.isr_flags & IEEE80211_CHAN_2GHZ) {
            result.operatingFrequency = "FREQ_2GHZ";
        } else if (record.isr_flags & IEEE80211_CHAN_5GHZ) {
            result.operatingFrequency = "FREQ_5GHZ";
        } else {
            result.operatingFrequency
                = operatingFrequencyFor(result.frequency);
        }
        result.signalDb = record.isr_rssi;
        result.noiseDb = record.isr_noise;
        result.beaconIntervalMs = record.isr_intval;
        result.privacy
            = (record.isr_capinfo & IEEE80211_CAPINFO_PRIVACY) != 0;

        const std::size_t ieOff = record.isr_ie_off;
        const std::size_t ssidLen = record.isr_ssid_len;
        const std::size_t meshLen = record.isr_meshid_len;
        if (ieOff + ssidLen + meshLen <= record.isr_len) {
            if (ssidLen > 0) {
                std::string ssid(
                    reinterpret_cast<const char*>(data + offset + ieOff),
                    ssidLen);
                if (validUtf8(ssid)
                    && ssid.find('\0') == std::string::npos) {
                    result.ssid = std::move(ssid);
                }
            }
            // Information elements follow SSID + mesh ID; isr_ie_len
            // is their total length (see get_scan_result in
            // ieee80211_ioctl.c).
            std::vector<std::uint8_t> rsnIe;
            std::vector<std::uint8_t> wpaIe;
            std::size_t at = ieOff + ssidLen + meshLen;
            const std::size_t ieEnd = std::min<std::size_t>(
                at + record.isr_ie_len, record.isr_len);
            while (at + 2 <= ieEnd) {
                const std::uint8_t id = data[offset + at];
                const std::size_t ieLen = data[offset + at + 1];
                if (at + 2 + ieLen > ieEnd) {
                    break;
                }
                const std::uint8_t* body = data + offset + at + 2;
                if (id == IEEE80211_ELEMID_RSN) {
                    rsnIe.assign(body, body + ieLen);
                } else if (id == 221 && ieLen >= 4 && body[0] == 0x00
                    && body[1] == 0x50 && body[2] == 0xf2
                    && body[3] == 0x01) {
                    wpaIe.assign(body, body + ieLen);
                }
                at += 2 + ieLen;
            }
            auto [security, akms]
                = securityFromIes(result.privacy, rsnIe, wpaIe);
            result.security = std::move(security);
            result.keyManagement = std::move(akms);
        }
        results.push_back(std::move(result));
        offset += record.isr_len;
    }
    return results;
}

bool isWirelessInterface(const std::string& name)
{
    std::array<char, IFNAMSIZ> buffer{};
    auto request = net80211Request(name, IEEE80211_IOC_IC_NAME, false, 0,
        buffer.data(), static_cast<std::uint16_t>(buffer.size()));
    return request.has_value();
}


// -- Parent radios ---------------------------------------------------
//
// A parent device (ath0, iwlwifi0, ...) is not an interface: no
// ifnet, nothing in getifaddrs, not usable until a wlanN VAP is
// cloned from it. Enumeration is the net.wlan.devices sysctl plus
// the parents live VAPs report; capability/channel/regdomain/
// tx-power state is ic-level but the SIOCG80211 ioctls are
// dispatched by VAP name, so they are read through a VAP of the
// radio and stay absent when the radio has none.

std::vector<std::string> parseWlanDevices(const std::string& value)
{
    std::vector<std::string> devices;
    std::string current;
    const auto flush = [&devices, &current] {
        if (!current.empty()
            && std::find(devices.begin(), devices.end(), current)
                == devices.end()) {
            devices.push_back(current);
        }
        current.clear();
    };
    for (const char ch : value) {
        if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r'
            || ch == '\0') {
            flush();
        } else {
            current.push_back(ch);
        }
    }
    flush();
    return devices;
}

std::string wirelessDriverName(const std::string& device)
{
    std::size_t length = 0;
    while (length < device.size()
        && std::isalpha(static_cast<unsigned char>(device[length]))) {
        ++length;
    }
    return device.substr(0, length);
}

std::vector<std::string> wirelessSupportedModes(std::uint32_t driverCaps)
{
    std::vector<std::string> modes;
    const auto add = [&modes, driverCaps](std::uint32_t bit,
                         const char* mode) {
        if ((driverCaps & bit) != 0) {
            modes.emplace_back(mode);
        }
    };
    add(IEEE80211_C_STA, "station");
    add(IEEE80211_C_IBSS, "adhoc");
#ifdef IEEE80211_C_MBSS
    add(IEEE80211_C_MBSS, "mesh");
#endif
    add(IEEE80211_C_MONITOR, "monitor");
    add(IEEE80211_C_HOSTAP, "hostap");
#ifdef IEEE80211_C_WDS
    add(IEEE80211_C_WDS, "wds");
#endif
    return modes;
}

std::vector<std::string> wirelessCapabilities(std::uint32_t driverCaps)
{
    std::vector<std::string> caps;
    const auto add = [&caps, driverCaps](std::uint32_t bit,
                         const char* name) {
        if ((driverCaps & bit) != 0) {
            caps.emplace_back(name);
        }
    };
#ifdef IEEE80211_C_PMGT
    add(IEEE80211_C_PMGT, "power-save");
#endif
#ifdef IEEE80211_C_BGSCAN
    add(IEEE80211_C_BGSCAN, "background-scan");
#endif
#ifdef IEEE80211_C_AHDEMO
    add(IEEE80211_C_AHDEMO, "adhoc-demo");
#endif
#ifdef IEEE80211_C_WPA1
    add(IEEE80211_C_WPA1, "wpa1");
#endif
#ifdef IEEE80211_C_WPA2
    add(IEEE80211_C_WPA2, "wpa2");
#endif
#ifdef IEEE80211_C_WME
    add(IEEE80211_C_WME, "wme");
#endif
#ifdef IEEE80211_C_BURST
    add(IEEE80211_C_BURST, "burst");
#endif
#ifdef IEEE80211_C_DFS
    add(IEEE80211_C_DFS, "dfs");
#endif
#ifdef IEEE80211_C_SHSLOT
    add(IEEE80211_C_SHSLOT, "short-slot-time");
#endif
#ifdef IEEE80211_C_SHPREAMBLE
    add(IEEE80211_C_SHPREAMBLE, "short-preamble");
#endif
    return caps;
}

std::vector<std::string> wirelessCryptoCapabilities(
    std::uint32_t cryptoCaps)
{
    std::vector<std::string> caps;
    const auto add = [&caps, cryptoCaps](std::uint32_t bit,
                         const char* name) {
        if ((cryptoCaps & bit) != 0) {
            caps.emplace_back(name);
        }
    };
#ifdef IEEE80211_CRYPTO_WEP
    add(IEEE80211_CRYPTO_WEP, "wep");
#endif
#ifdef IEEE80211_CRYPTO_TKIP
    add(IEEE80211_CRYPTO_TKIP, "tkip");
#endif
#ifdef IEEE80211_CRYPTO_AES_CCM
    add(IEEE80211_CRYPTO_AES_CCM, "aes-ccm");
#endif
#ifdef IEEE80211_CRYPTO_AES_CCM_256
    add(IEEE80211_CRYPTO_AES_CCM_256, "aes-ccm-256");
#endif
#ifdef IEEE80211_CRYPTO_AES_GCM_128
    add(IEEE80211_CRYPTO_AES_GCM_128, "aes-gcm-128");
#endif
#ifdef IEEE80211_CRYPTO_AES_GCM_256
    add(IEEE80211_CRYPTO_AES_GCM_256, "aes-gcm-256");
#endif
    return caps;
}

namespace {

/// wlanN VAPs grouped by parent device, from the interface list
/// plus IEEE80211_IOC_IC_NAME per wireless interface.
std::map<std::string, std::vector<std::string>> wirelessVapsByParent()
{
    std::map<std::string, std::vector<std::string>> byParent;
    ifaddrs* ifap = nullptr;
    if (::getifaddrs(&ifap) != 0) {
        return byParent;
    }
    std::vector<std::string> names;
    for (auto* ifa = ifap; ifa != nullptr; ifa = ifa->ifa_next) {
        if (std::find(names.begin(), names.end(), ifa->ifa_name)
            == names.end()) {
            names.emplace_back(ifa->ifa_name);
        }
    }
    ::freeifaddrs(ifap);
    for (const auto& name : names) {
        std::array<char, IFNAMSIZ> parent{};
        if (auto request = net80211Request(name, IEEE80211_IOC_IC_NAME,
                false, 0, parent.data(),
                static_cast<std::uint16_t>(parent.size()));
            request && parent[0] != '\0') {
            byParent[parent.data()].push_back(name);
        }
    }
    return byParent;
}

std::uint32_t channelWidthMhz(const ieee80211_channel& channel)
{
    // Width from the ic_flags mode bits, widest first. The
    // IEEE80211_IS_CHAN_* macros are the header's own decoding;
    // a width the headers do not name stays 0 (absent in YANG).
#ifdef IEEE80211_IS_CHAN_VHT160
    if (IEEE80211_IS_CHAN_VHT160(&channel)) {
        return 160;
    }
#endif
#ifdef IEEE80211_IS_CHAN_VHT80P80
    if (IEEE80211_IS_CHAN_VHT80P80(&channel)) {
        return 160; // 80+80, reported as its total width
    }
#endif
#ifdef IEEE80211_IS_CHAN_VHT80
    if (IEEE80211_IS_CHAN_VHT80(&channel)) {
        return 80;
    }
#endif
#ifdef IEEE80211_IS_CHAN_HT40
    if (IEEE80211_IS_CHAN_HT40(&channel)) {
        return 40;
    }
#endif
#ifdef IEEE80211_IS_CHAN_VHT40
    if (IEEE80211_IS_CHAN_VHT40(&channel)) {
        return 40;
    }
#endif
    if ((channel.ic_flags & (IEEE80211_CHAN_2GHZ | IEEE80211_CHAN_5GHZ))
        != 0) {
        return 20;
    }
    return 0;
}

/// Read the ioctl-derived radio state through `vap` (a VAP of the
/// radio). Every request is best-effort: a driver that does not
/// answer one leaves those fields absent.
void readRadioStateThroughVap(const std::string& vap,
    WirelessRadioState& state)
{
    // i_len is int16, so cap the channel count the buffer asks
    // for; a list that fills it is reported truncated, not
    // silently complete.
    constexpr std::size_t maxBytes = 30000;
    const std::size_t maxChans
        = (maxBytes - sizeof(ieee80211_devcaps_req))
        / sizeof(ieee80211_channel);

    {
        std::vector<std::uint8_t> buffer(sizeof(ieee80211_devcaps_req)
            + maxChans * sizeof(ieee80211_channel));
        if (auto request = net80211Request(vap, IEEE80211_IOC_DEVCAPS,
                false, 0, buffer.data(),
                static_cast<std::uint16_t>(buffer.size()))) {
            ieee80211_devcaps_req devcaps{};
            std::memcpy(&devcaps, buffer.data(), sizeof(devcaps));
            state.driverCaps = devcaps.dc_drivercaps;
            state.cryptoCaps = devcaps.dc_cryptocaps;
            state.htCaps = devcaps.dc_htcaps;
            state.vhtCaps = devcaps.dc_vhtcaps;
            state.supportedModes
                = wirelessSupportedModes(devcaps.dc_drivercaps);
            state.capabilities
                = wirelessCapabilities(devcaps.dc_drivercaps);
            state.cryptoCapabilities
                = wirelessCryptoCapabilities(devcaps.dc_cryptocaps);
        }
    }
    {
        std::vector<std::uint8_t> buffer(sizeof(ieee80211req_chaninfo)
            + maxChans * sizeof(ieee80211_channel));
        if (auto request = net80211Request(vap, IEEE80211_IOC_CHANINFO,
                false, 0, buffer.data(),
                static_cast<std::uint16_t>(buffer.size()))) {
            ieee80211req_chaninfo info{};
            std::memcpy(&info, buffer.data(), sizeof(info));
            const std::size_t count
                = std::min<std::size_t>(info.ic_nchans, maxChans);
            state.channelsTruncated = info.ic_nchans >= maxChans;
            const std::size_t chansOffset
                = offsetof(ieee80211req_chaninfo, ic_chans);
            for (std::size_t i = 0; i < count; ++i) {
                ieee80211_channel channel{};
                std::memcpy(&channel,
                    buffer.data() + chansOffset
                        + i * sizeof(ieee80211_channel),
                    sizeof(channel));
                if (channel.ic_freq == 0) {
                    continue;
                }
                WirelessRadioChannel entry;
                entry.frequency = channel.ic_freq;
                entry.channel = channel.ic_ieee;
                entry.flags = channel.ic_flags;
                if ((channel.ic_flags & IEEE80211_CHAN_2GHZ) != 0) {
                    entry.operatingFrequency = "FREQ_2GHZ";
                } else if ((channel.ic_flags & IEEE80211_CHAN_5GHZ)
                    != 0) {
                    entry.operatingFrequency = "FREQ_5GHZ";
                } else {
                    entry.operatingFrequency
                        = operatingFrequencyFor(entry.frequency);
                }
                entry.widthMhz = channelWidthMhz(channel);
                entry.maxTxPowerDb = channel.ic_maxpower / 2.0;
                if (!entry.operatingFrequency.empty()
                    && std::find(state.bands.begin(), state.bands.end(),
                           entry.operatingFrequency)
                        == state.bands.end()) {
                    state.bands.push_back(entry.operatingFrequency);
                }
                state.channels.push_back(std::move(entry));
            }
            std::sort(state.channels.begin(), state.channels.end(),
                [](const WirelessRadioChannel& a,
                    const WirelessRadioChannel& b) {
                    return std::tie(a.frequency, a.flags)
                        < std::tie(b.frequency, b.flags);
                });
            state.channels.erase(
                std::unique(state.channels.begin(), state.channels.end(),
                    [](const WirelessRadioChannel& a,
                        const WirelessRadioChannel& b) {
                        return a.frequency == b.frequency
                            && a.flags == b.flags;
                    }),
                state.channels.end());
        }
    }
    {
        ieee80211_regdomain regdomain{};
        if (auto request = net80211Request(vap,
                IEEE80211_IOC_REGDOMAIN, false, 0, &regdomain,
                static_cast<std::uint16_t>(sizeof(regdomain)))) {
            if (regdomain.isocc[0] >= 'A' && regdomain.isocc[0] <= 'Z'
                && regdomain.isocc[1] >= 'A'
                && regdomain.isocc[1] <= 'Z') {
                state.country = std::string{regdomain.isocc[0],
                    regdomain.isocc[1]};
            }
            state.regdomainSku
                = static_cast<std::uint32_t>(regdomain.regdomain);
        }
    }
    if (auto request = net80211Request(vap, IEEE80211_IOC_TXPOWER,
            false)) {
        state.txPowerDb = request->i_val / 2.0;
    }
    if (auto request = net80211Request(vap, IEEE80211_IOC_TXPOWMAX,
            false)) {
        state.txPowerMaxDb = request->i_val / 2.0;
    }
}

} // namespace

Result<std::vector<WirelessRadioState>> listWirelessRadios()
{
    std::vector<std::string> names;
    std::size_t length = 0;
    if (::sysctlbyname("net.wlan.devices", nullptr, &length, nullptr, 0)
            == 0
        && length > 0) {
        std::string value(length, '\0');
        if (::sysctlbyname("net.wlan.devices", value.data(), &length,
                nullptr, 0)
            == 0) {
            value.resize(length);
            names = parseWlanDevices(value);
        }
    }
    const auto byParent = wirelessVapsByParent();
    for (const auto& [parent, vaps] : byParent) {
        [[maybe_unused]] const auto& unused = vaps;
        if (std::find(names.begin(), names.end(), parent)
            == names.end()) {
            names.push_back(parent);
        }
    }
    std::vector<WirelessRadioState> radios;
    for (const auto& name : names) {
        WirelessRadioState state;
        state.name = name;
        state.driver = wirelessDriverName(name);
        state.present = true;
        if (auto it = byParent.find(name); it != byParent.end()) {
            state.vaps = it->second;
            std::sort(state.vaps.begin(), state.vaps.end());
            if (!state.vaps.empty()) {
                readRadioStateThroughVap(state.vaps.front(), state);
            }
        }
        radios.push_back(std::move(state));
    }
    return radios;
}

Result<> validateWirelessRadioConfig(const std::string& name,
    const WirelessRadioConfig& config)
{
    if (name.empty() || name.size() >= IFNAMSIZ
        || wirelessDriverName(name).empty()) {
        return fail("invalid wireless radio name '" + name + "'", EINVAL);
    }
    if (config.country
        && (config.country->size() != 2
            || !std::isupper(
                static_cast<unsigned char>((*config.country)[0]))
            || !std::isupper(
                static_cast<unsigned char>((*config.country)[1])))) {
        return fail("invalid wireless radio country code '"
                + config.country.value_or("") + "' for " + name,
            EINVAL);
    }
    if (config.regdomain) {
        const auto& regdomain = *config.regdomain;
        const bool valid = !regdomain.empty()
            && std::isupper(static_cast<unsigned char>(regdomain[0]))
            && std::all_of(regdomain.begin(), regdomain.end(),
                   [](char ch) {
                       return std::isupper(
                                  static_cast<unsigned char>(ch))
                           || std::isdigit(
                                  static_cast<unsigned char>(ch))
                           || ch == '_' || ch == '-';
                   });
        if (!valid) {
            return fail("invalid wireless radio regdomain '"
                    + regdomain + "' for " + name,
                EINVAL);
        }
    }
    if (config.txPowerMaxDb) {
        const double db = *config.txPowerMaxDb;
        if (db < -10.0 || db > 30.0
            || std::fabs(db * 2.0 - std::round(db * 2.0)) > 1e-9) {
            return fail("wireless radio tx-power-max for " + name
                    + " must be -10..30 dBm in .5 dB steps (the "
                      "IEEE80211_IOC_TXPOWMAX resolution)",
                EINVAL);
        }
    }
    return {};
}

Result<> applyWirelessRadioTxPower(const std::string& name,
    double txPowerMaxDb)
{
    WirelessRadioConfig config;
    config.txPowerMaxDb = txPowerMaxDb;
    if (auto valid = validateWirelessRadioConfig(name, config); !valid) {
        return valid;
    }
    const auto byParent = wirelessVapsByParent();
    const auto it = byParent.find(name);
    if (it == byParent.end() || it->second.empty()) {
        return fail("wireless radio " + name
            + " has no wlan VAP to carry the tx-power-max cap "
              "(IEEE80211_IOC_TXPOWMAX is per-VAP); clone a VAP "
              "from it first");
    }
    const auto halfDb = static_cast<std::int16_t>(
        std::round(txPowerMaxDb * 2.0));
    for (const auto& vap : it->second) {
        if (auto res = net80211Request(vap, IEEE80211_IOC_TXPOWMAX,
                true, halfDb);
            !res) {
            return std::unexpected(res.error());
        }
    }
    return {};
}

Result<> applyWirelessRadio(const std::string& name,
    const WirelessRadioConfig& config,
    const WirelessRadioConfig& previous)
{
    [[maybe_unused]] const auto& unused = previous;
    if (auto valid = validateWirelessRadioConfig(name, config);
        !valid) {
        return valid;
    }
    if (config.empty()) {
        // No unset exists for the cap/regdomain; removal leaves
        // the kernel as-is (see the YANG leaf descriptions).
        return {};
    }
    // Country/regdomain are checked before the tx-power cap is
    // applied, so a commit that cannot take the regulatory part
    // does not half-apply the rest.
    if (config.regdomain) {
        return fail("wireless radio " + name + " regdomain "
            + *config.regdomain
            + " cannot be set or verified yet: setting "
              "IEEE80211_IOC_REGDOMAIN needs a channel list built "
              "from the lib80211 regdata database (/etc/"
              "regdomain.xml), which stelleri does not link, and "
              "the kernel reports the domain only as a numeric "
              "SKU with no name table here; set it with ifconfig "
              "regdomain/country on a VAP, or configure country "
              "once the kernel already has it");
    }
    if (config.country) {
        const auto byParent = wirelessVapsByParent();
        const auto it = byParent.find(name);
        if (it == byParent.end() || it->second.empty()) {
            return fail("wireless radio " + name + " country "
                + *config.country
                + " cannot be checked: the radio has no wlan VAP "
                  "to read IEEE80211_IOC_REGDOMAIN through, and "
                  "setting the kernel regdomain needs the "
                  "lib80211 regdata database stelleri does not "
                  "link yet");
        }
        WirelessRadioState state;
        state.name = name;
        readRadioStateThroughVap(it->second.front(), state);
        if (!state.country || *state.country != *config.country) {
            return fail("wireless radio " + name + " country "
                + *config.country + " does not match the kernel "
                + "regulatory country "
                + state.country.value_or("(unreported)")
                + "; setting it needs a channel list built from "
                  "the lib80211 regdata database (/etc/"
                  "regdomain.xml), which stelleri does not link "
                  "yet -- set it with ifconfig country on a VAP "
                  "first, then this leaf checks it");
        }
    }
    if (config.txPowerMaxDb) {
        return applyWirelessRadioTxPower(name, *config.txPowerMaxDb);
    }
    return {};
}

std::string wpaSupplicantControlDir()
{
    return "/var/run/wpa_supplicant";
}

namespace {

/// One wpa_supplicant control-socket connection (unix datagram).
/// The client socket is bound to a private path and unlinked on
/// destruction, like wpa_ctrl does.
class WpaControl {
public:
    static Result<WpaControl> connect(const std::string& interface)
    {
        if (interface.empty() || interface.size() >= IFNAMSIZ
            || interface.find('/') != std::string::npos) {
            return fail("invalid interface name '" + interface + "'", EINVAL);
        }
        WpaControl control;
        control.m_socket.reset(::socket(AF_LOCAL, SOCK_DGRAM, 0));
        if (!control.m_socket) {
            return std::unexpected(errnoError("cannot open socket"));
        }
        static std::atomic<unsigned> counter{0};
        control.m_clientPath = "/tmp/stelleri-wpa-"
            + std::to_string(static_cast<long long>(::getpid())) + "-"
            + std::to_string(counter.fetch_add(1)) + ".sock";
        sockaddr_un local{};
        local.sun_family = AF_LOCAL;
        std::strncpy(local.sun_path, control.m_clientPath.c_str(),
            sizeof(local.sun_path) - 1);
        ::unlink(control.m_clientPath.c_str());
        if (::bind(control.m_socket.get(),
                reinterpret_cast<sockaddr*>(&local), sizeof(local))
            != 0) {
            return std::unexpected(errnoError(
                "cannot bind wpa_supplicant control client socket"));
        }
        sockaddr_un remote{};
        remote.sun_family = AF_LOCAL;
        const std::string path
            = wpaSupplicantControlDir() + "/" + interface;
        if (path.size() >= sizeof(remote.sun_path)) {
            return fail("wpa_supplicant control path too long", ENAMETOOLONG);
        }
        std::strncpy(remote.sun_path, path.c_str(),
            sizeof(remote.sun_path) - 1);
        if (::connect(control.m_socket.get(),
                reinterpret_cast<sockaddr*>(&remote), sizeof(remote))
            != 0) {
            return std::unexpected(errnoError(
                "cannot connect to wpa_supplicant control socket " + path));
        }
        return control;
    }

    ~WpaControl()
    {
        if (!m_clientPath.empty()) {
            ::unlink(m_clientPath.c_str());
        }
    }
    WpaControl(const WpaControl&) = delete;
    WpaControl& operator=(const WpaControl&) = delete;
    WpaControl(WpaControl&& other) noexcept
        : m_socket(std::move(other.m_socket))
        , m_clientPath(std::move(other.m_clientPath))
    {
        other.m_clientPath.clear();
    }
    WpaControl& operator=(WpaControl&&) = delete;

    /// Send one command, return the reply text. Unsolicited event
    /// messages ("<3>CTRL-EVENT-...") are skipped; we never ATTACH,
    /// so they should not arrive, but a shared socket must not wedge
    /// the reply matching if they do.
    Result<std::string> command(const std::string& command)
    {
        if (::send(m_socket.get(), command.data(), command.size(), 0)
            != static_cast<ssize_t>(command.size())) {
            return std::unexpected(errnoError(
                "cannot send '" + command.substr(0, command.find(' '))
                + "' to wpa_supplicant"));
        }
        const auto deadline = std::chrono::steady_clock::now()
            + std::chrono::seconds(10);
        std::array<char, 65536> buffer{};
        while (std::chrono::steady_clock::now() < deadline) {
            pollfd pfd{m_socket.get(), POLLIN, 0};
            const auto remaining = std::chrono::duration_cast<
                std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            const int ready = ::poll(&pfd, 1,
                static_cast<int>(remaining.count()));
            if (ready < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return std::unexpected(
                    errnoError("poll on wpa_supplicant control socket"));
            }
            if (ready == 0) {
                break;
            }
            const ssize_t received
                = ::recv(m_socket.get(), buffer.data(), buffer.size() - 1, 0);
            if (received < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return std::unexpected(errnoError(
                    "cannot read wpa_supplicant reply"));
            }
            std::string reply(buffer.data(),
                static_cast<std::size_t>(received));
            if (reply.starts_with("<")) {
                continue; // unsolicited event, not our reply
            }
            return reply;
        }
        return fail("wpa_supplicant did not answer '"
            + command.substr(0, command.find(' ')) + "' within 10s",
            ETIMEDOUT);
    }

    /// Command that must answer OK.
    Result<> commandOk(const std::string& commandText)
    {
        auto reply = command(commandText);
        if (!reply) {
            return std::unexpected(reply.error());
        }
        if (trim(*reply) != "OK") {
            // Never echo the command: SET_NETWORK carries secrets.
            return fail("wpa_supplicant rejected '"
                + commandText.substr(0, commandText.find(' ')) + "': "
                + trim(*reply));
        }
        return {};
    }

private:
    WpaControl() = default;
    UniqueFd m_socket;
    std::string m_clientPath;
};

/// Networks in wpa_supplicant that stelleri installed, by SSID.
/// Ours are marked id_str="stelleri"; foreign networks are never
/// touched, even with a colliding SSID.
Result<std::map<std::string, int>> stelleriNetworks(WpaControl& control)
{
    auto reply = control.command("LIST_NETWORKS");
    if (!reply) {
        return std::unexpected(reply.error());
    }
    std::map<std::string, int> ours;
    for (const auto& line : splitLines(*reply)) {
        if (line.empty() || line.starts_with("network id")) {
            continue;
        }
        const auto tab = line.find('\t');
        if (tab == std::string::npos) {
            continue;
        }
        const int id = static_cast<int>(parseSigned(line.substr(0, tab)));
        auto marker = control.command(
            "GET_NETWORK " + std::to_string(id) + " id_str");
        if (!marker || trim(*marker) != "\"stelleri\"") {
            continue;
        }
        auto ssid = control.command(
            "GET_NETWORK " + std::to_string(id) + " ssid");
        if (!ssid) {
            continue;
        }
        std::string value = trim(*ssid);
        if (value.size() >= 2 && value.front() == '"'
            && value.back() == '"') {
            value = value.substr(1, value.size() - 2);
        }
        ours[value] = id;
    }
    return ours;
}

Result<> applyNet80211Settings(const std::string& interface,
    const WirelessConfig& config)
{
    std::string roaming = config.roaming;
    if (roaming.empty() && !config.networks.empty()) {
        roaming = "manual"; // wpa_supplicant drives the state machine
    }
    if (!roaming.empty()) {
        std::int16_t value = IEEE80211_ROAMING_AUTO;
        if (roaming == "manual") {
            value = IEEE80211_ROAMING_MANUAL;
        } else if (roaming == "device") {
            value = IEEE80211_ROAMING_DEVICE;
        } else if (roaming != "auto") {
            return fail("unknown roaming mode '" + roaming + "'", EINVAL);
        }
        if (auto res = net80211Request(interface, IEEE80211_IOC_ROAMING,
                true, value);
            !res) {
            return std::unexpected(res.error());
        }
    }
    if (config.powerSave) {
        if (auto res = net80211Request(interface, IEEE80211_IOC_POWERSAVE,
                true,
                *config.powerSave ? IEEE80211_POWERSAVE_ON
                                  : IEEE80211_POWERSAVE_OFF);
            !res) {
            return std::unexpected(res.error());
        }
    }
    if (config.backgroundScan) {
        if (auto res = net80211Request(interface, IEEE80211_IOC_BGSCAN,
                true, *config.backgroundScan ? 1 : 0);
            !res) {
            return std::unexpected(res.error());
        }
    }
    return {};
}

} // namespace

bool wpaSupplicantAvailable(const std::string& interface)
{
    auto control = WpaControl::connect(interface);
    if (!control) {
        return false;
    }
    auto reply = control->command("PING");
    return reply && trim(*reply) == "PONG";
}


Result<> createWirelessVap(const std::string& interface,
    const std::string& parentDevice, const std::string& mode,
    const std::optional<std::string>& macAddress, bool uniqueBssid,
    const std::optional<std::string>& vapBssid,
    std::optional<bool> beacons)
{
    if (!validMode(mode)) {
        return fail("unknown wireless operating mode '" + mode + "'", EINVAL);
    }
    if (interface.empty() || interface.size() >= IFNAMSIZ
        || parentDevice.empty() || parentDevice.size() >= IFNAMSIZ) {
        return fail("invalid wireless VAP/parent name '" + interface + "'/'"
                + parentDevice + "'",
            EINVAL);
    }
    if (isWirelessInterface(interface)) {
        // Already exists: verify it hangs off the requested parent.
        // Mode cannot be read back reliably without ifmedia parsing
        // here; a mode change on an existing VAP requires destroy +
        // recreate by the operator, which apply() will not do
        // silently under a live association.
        std::array<char, IFNAMSIZ> parent{};
        if (auto request = net80211Request(interface, IEEE80211_IOC_IC_NAME,
                false, 0, parent.data(),
                static_cast<std::uint16_t>(parent.size()));
            request && parentDevice != parent.data()) {
            return fail(interface + " already exists on parent "
                + std::string(parent.data()) + ", not " + parentDevice
                + "; destroy it before re-cloning on another radio");
        }
        return {};
    }
    ieee80211_clone_params params{};
    std::strncpy(params.icp_parent, parentDevice.c_str(), IFNAMSIZ - 1);
    params.icp_opmode = static_cast<std::uint16_t>(opmodeFor(mode));
    if (uniqueBssid) {
        params.icp_flags |= IEEE80211_CLONE_BSSID;
    }
    if (beacons && !*beacons) {
        params.icp_flags |= IEEE80211_CLONE_NOBEACONS;
    }
    if (vapBssid) {
        std::array<std::uint8_t, 6> bssid{};
        if (!parseMac(*vapBssid, bssid) || isZeroMac(bssid)) {
            return fail("invalid wireless BSSID '" + *vapBssid + "'", EINVAL);
        }
        std::memcpy(params.icp_bssid, bssid.data(), bssid.size());
    }
    if (macAddress) {
        std::array<std::uint8_t, 6> mac{};
        if (!parseMac(*macAddress, mac) || isZeroMac(mac)) {
            return fail("invalid wireless MAC address '" + *macAddress + "'",
                EINVAL);
        }
        std::memcpy(params.icp_macaddr, mac.data(), mac.size());
        params.icp_flags |= IEEE80211_CLONE_MACADDR;
    }
    UniqueFd socket(::socket(AF_LOCAL, SOCK_DGRAM, 0));
    if (!socket) {
        return std::unexpected(errnoError("cannot open socket"));
    }
    ifreq request{};
    std::strncpy(request.ifr_name, interface.c_str(), IFNAMSIZ - 1);
    request.ifr_data = reinterpret_cast<caddr_t>(&params);
    if (::ioctl(socket.get(), SIOCIFCREATE2, &request) != 0) {
        return std::unexpected(errnoError("SIOCIFCREATE2 " + interface
            + " wlandev " + parentDevice + " wlanmode "
            + (mode.empty() ? "station" : mode)));
    }
    return {};
}

Result<> destroyWirelessVap(const std::string& interface)
{
    if (interface.empty() || interface.size() >= IFNAMSIZ) {
        return fail("invalid interface name '" + interface + "'", EINVAL);
    }
    UniqueFd socket(::socket(AF_LOCAL, SOCK_DGRAM, 0));
    if (!socket) {
        return std::unexpected(errnoError("cannot open socket"));
    }
    ifreq request{};
    std::strncpy(request.ifr_name, interface.c_str(), IFNAMSIZ - 1);
    if (::ioctl(socket.get(), SIOCIFDESTROY, &request) != 0) {
        return std::unexpected(
            errnoError("SIOCIFDESTROY " + interface));
    }
    return {};
}

Result<std::vector<WirelessScanResult>> triggerWirelessScan(
    const std::string& interface)
{
    if (!isWirelessInterface(interface)) {
        return fail(interface + " is not a wireless (net80211) interface",
            ENOTTY);
    }
    if (auto control = WpaControl::connect(interface)) {
        auto reply = control->command("SCAN");
        if (reply && trim(*reply) == "OK") {
            // wpa_supplicant scans asynchronously; return what the
            // cache holds now. The scan RPC output is this snapshot,
            // refreshed state arrives via operational data.
            if (auto results = control->command("SCAN_RESULTS")) {
                return parseWpaScanResults(*results);
            }
            return std::vector<WirelessScanResult>{};
        }
        if (reply && trim(*reply) != "FAIL-BUSY") {
            return fail("wpa_supplicant SCAN on " + interface
                + " failed: " + trim(*reply));
        }
        // FAIL-BUSY: a scan is already running; fall through to
        // returning the kernel cache below.
    } else {
        // No wpa_supplicant: trigger via net80211 directly, the
        // same IEEE80211_IOC_SCAN_REQ ifconfig scan uses.
        ieee80211_scan_req scan{};
        scan.sr_flags = IEEE80211_IOC_SCAN_ACTIVE
            | IEEE80211_IOC_SCAN_BGSCAN | IEEE80211_IOC_SCAN_NOPICK
            | IEEE80211_IOC_SCAN_ONCE;
        scan.sr_duration = IEEE80211_IOC_SCAN_FOREVER;
        scan.sr_nssid = 0;
        if (auto res = net80211Request(interface, IEEE80211_IOC_SCAN_REQ,
                true, 0, &scan, static_cast<std::uint16_t>(sizeof(scan)));
            !res) {
            return std::unexpected(res.error());
        }
    }
    auto state = readWirelessState(interface);
    if (!state) {
        return std::unexpected(state.error());
    }
    return state->scanResults;
}

Result<std::string> wpsPushButton(const std::string& interface,
    const std::optional<std::string>& bssid)
{
    auto control = WpaControl::connect(interface);
    if (!control) {
        return std::unexpected(control.error());
    }
    std::string command = "WPS_PBC";
    if (bssid) {
        std::array<std::uint8_t, 6> mac{};
        if (!parseMac(*bssid, mac)) {
            return fail("invalid BSSID '" + *bssid + "'", EINVAL);
        }
        command += " " + *bssid;
    }
    auto reply = control->command(command);
    if (!reply) {
        return std::unexpected(reply.error());
    }
    if (trim(*reply) != "OK") {
        return fail("wpa_supplicant WPS_PBC on " + interface
            + " failed: " + trim(*reply)
            + " (WPS may not be compiled in: CONFIG_WPS)");
    }
    return std::string{"OK"};
}

Result<std::string> wpsPin(const std::string& interface,
    const std::optional<std::string>& bssid,
    const std::optional<std::string>& pin)
{
    auto control = WpaControl::connect(interface);
    if (!control) {
        return std::unexpected(control.error());
    }
    std::string command = "WPS_PIN "
        + (bssid ? *bssid : std::string{"any"});
    if (bssid) {
        std::array<std::uint8_t, 6> mac{};
        if (!parseMac(*bssid, mac)) {
            return fail("invalid BSSID '" + *bssid + "'", EINVAL);
        }
    }
    if (pin) {
        if (!controlSocketSafe(*pin)
            || pin->find_first_not_of("0123456789") != std::string::npos) {
            return fail("WPS PIN must be digits", EINVAL);
        }
        command += " " + *pin;
    }
    auto reply = control->command(command);
    if (!reply) {
        return std::unexpected(reply.error());
    }
    if (trim(*reply) == "FAIL") {
        return fail("wpa_supplicant WPS_PIN on " + interface
            + " failed (WPS may not be compiled in: CONFIG_WPS)");
    }
    return trim(*reply); // the PIN in use (generated when not given)
}

Result<> dppBootstrapQrCode(const std::string& interface,
    const std::string& uri)
{
    if (!controlSocketSafe(uri) || !uri.starts_with("DPP:")) {
        return fail("DPP bootstrap URI must start with DPP:", EINVAL);
    }
    auto control = WpaControl::connect(interface);
    if (!control) {
        return std::unexpected(control.error());
    }
    auto id = control->command("DPP_QR_CODE " + uri);
    if (!id || trim(*id) == "FAIL") {
        return fail("wpa_supplicant DPP_QR_CODE on " + interface
            + " failed (DPP may not be compiled in: CONFIG_DPP)");
    }
    // Enrollee: listen/authenticate against the bootstrapped peer.
    // Configurator-issued connectors are not modeled (see header).
    if (auto res = control->commandOk(
            "DPP_AUTH_INIT peer=" + trim(*id) + " conf=sta-dpp");
        !res) {
        return res;
    }
    return {};
}

Result<std::string> wpaSupplicantConfig(const std::string& interface,
    const WirelessConfig& config)
{
    if (interface.empty() || interface.find('/') != std::string::npos) {
        return fail("invalid interface name '" + interface + "'", EINVAL);
    }
    std::string text = "# Generated by stelleri for " + interface
        + ". Do not edit: regenerated on commit.\n"
        + "# Launch owner: the service manager (sparverius), as with\n"
        + "# lldpd; stellerid configures the running daemon over\n"
        + "# ctrl_interface and never execs wpa_supplicant itself.\n"
        + "ctrl_interface=" + wpaSupplicantControlDir() + "\n"
        + "ctrl_interface_group=wheel\n"
        + "update_config=0\n";
    if (config.country) {
        text += "country=" + *config.country + "\n";
    }
    if (config.scanIntervalSeconds) {
        text += "scan_interval="
            + std::to_string(*config.scanIntervalSeconds) + "\n";
    }
    for (const auto& network : config.networks) {
        auto fields = wpaNetworkFields(network, config.mode);
        if (!fields) {
            return std::unexpected(fields.error());
        }
        text += "\nnetwork={\n\tid_str=\"stelleri\"\n";
        for (const auto& [field, value] : *fields) {
            text += "\t" + field + "=" + value + "\n";
        }
        if (config.bgscanThresholdDb) {
            text += "\tbgscan=\"simple:"
                + std::to_string(
                      config.bgscanShortIntervalSeconds.value_or(30))
                + ":" + std::to_string(*config.bgscanThresholdDb) + ":"
                + std::to_string(
                      config.bgscanLongIntervalSeconds.value_or(300))
                + "\"\n";
        }
        text += "}\n";
    }
    return text;
}

Result<std::string> writeWpaSupplicantConfig(const std::string& interface,
    const WirelessConfig& config, const std::string& directory)
{
    auto text = wpaSupplicantConfig(interface, config);
    if (!text) {
        return std::unexpected(text.error());
    }
    if (::mkdir(directory.c_str(), 0700) != 0 && errno != EEXIST) {
        return std::unexpected(
            errnoError("cannot create " + directory));
    }
    const std::string path
        = directory + "/wpa_supplicant-" + interface + ".conf";
    const std::string temporary = path + ".tmp";
    UniqueFd fd(::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600));
    if (!fd) {
        return std::unexpected(errnoError("cannot write " + temporary));
    }
    if (::fchmod(fd.get(), 0600) != 0
        || ::write(fd.get(), text->data(), text->size())
            != static_cast<ssize_t>(text->size())) {
        return std::unexpected(errnoError("cannot write " + temporary));
    }
    fd.reset();
    if (::rename(temporary.c_str(), path.c_str()) != 0) {
        return std::unexpected(errnoError("cannot rename to " + path));
    }
    return path;
}

Result<> wpaSupplicantReconfigure(const std::string& interface)
{
    auto control = WpaControl::connect(interface);
    if (!control) {
        return std::unexpected(control.error());
    }
    return control->commandOk("RECONFIGURE");
}

Result<> wpaSupplicantTerminate(const std::string& interface)
{
    auto control = WpaControl::connect(interface);
    if (!control) {
        return std::unexpected(control.error());
    }
    return control->commandOk("TERMINATE");
}

Result<> applyWireless(const std::string& interface,
    const WirelessConfig& config, const WirelessConfig& previous)
{
    // Validate everything before changing anything.
    std::map<std::string, std::vector<std::pair<std::string, std::string>>>
        fieldsBySsid;
    for (const auto& network : config.networks) {
        auto fields = wpaNetworkFields(network, config.mode);
        if (!fields) {
            return std::unexpected(fields.error());
        }
        if (!fieldsBySsid.emplace(network.ssid, std::move(*fields)).second) {
            return fail("duplicate wireless network SSID '" + network.ssid
                    + "' on " + interface,
                EINVAL);
        }
    }
    if (config.country
        && (config.country->size() != 2
            || !std::isupper(static_cast<unsigned char>((*config.country)[0]))
            || !std::isupper(
                static_cast<unsigned char>((*config.country)[1])))) {
        return fail("invalid wireless country code '"
                + config.country.value_or("") + "'",
            EINVAL);
    }
    if (!validMode(config.mode)) {
        return fail("unknown wireless operating mode '" + config.mode + "'",
            EINVAL);
    }
    if (config.relativeRssi
        && (*config.relativeRssi < -1 || *config.relativeRssi > 100)) {
        return fail("relative-rssi must be -1 (disable) or 0..100", EINVAL);
    }
    // Removing the whole wireless container for a VAP stelleri
    // cloned (previous config named a parent) destroys the VAP;
    // a pre-existing VAP (no parent in previous config) is left.
    if (config.empty() && previous.parentDevice
        && isWirelessInterface(interface)) {
        if (wpaSupplicantAvailable(interface)) {
            // Best-effort: stop the per-interface supplicant the
            // service manager started for this VAP. If it is not
            // ours to terminate the service manager restarts it
            // against a now-missing interface and fails visibly.
            [[maybe_unused]] auto terminated
                = wpaSupplicantTerminate(interface);
        }
        return destroyWirelessVap(interface);
    }
    if (!isWirelessInterface(interface)) {
        if (!config.parentDevice) {
            return fail(interface
                + " is not a wireless (net80211) interface and no "
                  "parent-device is configured to clone a wlan VAP "
                  "from");
        }
        if (auto res = createWirelessVap(interface, *config.parentDevice,
                config.mode, config.macAddress, config.uniqueBssid,
                config.vapBssid, config.beacons);
            !res) {
            return res;
        }
    } else if (config.parentDevice) {
        // Exists: verify parent matches (mode is creation-fixed).
        if (auto res = createWirelessVap(interface, *config.parentDevice,
                config.mode, config.macAddress, config.uniqueBssid,
                config.vapBssid, config.beacons);
            !res) {
            return res;
        }
    }
    // Regenerate the service-manager config file so a (re)started
    // wpa_supplicant comes up with the desired networks even
    // before stellerid reconciles over the control socket. A
    // missing/unwritable runtime dir is not fatal to applying to
    // an already-running supplicant, but is named in the error
    // path below when no supplicant answers.
    std::string configWriteError;
    if (!config.networks.empty() || config.country) {
        if (auto written = writeWpaSupplicantConfig(interface, config);
            !written) {
            configWriteError = written.error().message;
        }
    }

    const bool stationLike = config.mode.empty() || config.mode == "station"
        || config.mode == "adhoc" || config.mode == "ibss"
        || config.mode == "mesh";
    const bool needsWpa = stationLike
        && (!config.networks.empty() || !previous.networks.empty()
            || config.country.has_value() || config.scanIntervalSeconds
            || config.relativeRssi || config.bgscanThresholdDb);
    std::optional<WpaControl> control;
    if (needsWpa) {
        auto connected = WpaControl::connect(interface);
        if (!connected) {
            return fail("wireless networks are configured on " + interface
                + " but no wpa_supplicant control socket answers at "
                + wpaSupplicantControlDir() + "/" + interface
                + " (launch owner is the service manager, as with "
                  "lldpd: start wpa_supplicant for this interface "
                  "with the generated "
                  "/var/run/stelleri/wpa_supplicant-" + interface
                + ".conf and ctrl_interface="
                + wpaSupplicantControlDir()
                + (configWriteError.empty()
                        ? ""
                        : "; config file write also failed: "
                            + configWriteError)
                + "): " + connected.error().message);
        }
        control.emplace(std::move(*connected));
        if (auto reply = control->command("PING");
            !reply || trim(*reply) != "PONG") {
            return fail("wpa_supplicant control socket for " + interface
                + " does not answer PING");
        }
    }

    if (auto res = applyNet80211Settings(interface, config); !res) {
        return res;
    }
    if (!control) {
        return {};
    }

    if (config.country) {
        if (auto res = control->commandOk("SET country " + *config.country);
            !res) {
            return res;
        }
    }

    if (config.scanIntervalSeconds) {
        if (auto res = control->commandOk("SCAN_INTERVAL "
                + std::to_string(*config.scanIntervalSeconds));
            !res) {
            return res;
        }
    }
    if (config.relativeRssi) {
        if (auto res = control->commandOk("SET relative_rssi "
                + (*config.relativeRssi < 0
                        ? std::string{"disable"}
                        : std::to_string(*config.relativeRssi)));
            !res) {
            return res;
        }
    }
    // Country removal: wpa_supplicant has no SET country unset
    // (empty value is rejected); removing the leaf therefore
    // leaves the running supplicant's country until restart with
    // the regenerated config file, which no longer sets it. The
    // kernel regdomain is likewise not unset here (see yang).
    auto ours = stelleriNetworks(*control);
    if (!ours) {
        return std::unexpected(ours.error());
    }
    // Remove networks stelleri installed that are no longer desired.
    for (const auto& [ssid, id] : *ours) {
        if (!fieldsBySsid.contains(ssid)) {
            if (auto res = control->commandOk(
                    "REMOVE_NETWORK " + std::to_string(id));
                !res) {
                return res;
            }
        }
    }
    for (const auto& network : config.networks) {
        int id = -1;
        bool created = false;
        if (auto it = ours->find(network.ssid); it != ours->end()) {
            id = it->second;
        } else {
            auto reply = control->command("ADD_NETWORK");
            if (!reply || trim(*reply) == "FAIL") {
                return fail("wpa_supplicant ADD_NETWORK failed on "
                    + interface);
            }
            id = static_cast<int>(parseSigned(trim(*reply)));
            created = true;
            if (auto res = control->commandOk("SET_NETWORK "
                    + std::to_string(id) + " id_str \"stelleri\"");
                !res) {
                [[maybe_unused]] auto removed = control->command(
                    "REMOVE_NETWORK " + std::to_string(id));
                return res;
            }
        }
        for (const auto& [field, value] : fieldsBySsid[network.ssid]) {
            if (auto res = control->commandOk("SET_NETWORK "
                    + std::to_string(id) + " " + field + " " + value);
                !res) {
                if (created) {
                    [[maybe_unused]] auto removed = control->command(
                        "REMOVE_NETWORK " + std::to_string(id));
                }
                return fail("wpa_supplicant rejected field '" + field
                    + "' for network '" + network.ssid + "' on "
                    + interface + ": " + res.error().message);
            }
        }
        if (config.bgscanThresholdDb) {
            const std::string bgscan = "\"simple:"
                + std::to_string(
                      config.bgscanShortIntervalSeconds.value_or(30))
                + ":" + std::to_string(*config.bgscanThresholdDb) + ":"
                + std::to_string(
                      config.bgscanLongIntervalSeconds.value_or(300))
                + "\"";
            if (auto res = control->commandOk("SET_NETWORK "
                    + std::to_string(id) + " bgscan " + bgscan);
                !res) {
                return res;
            }
        }
        if (auto res = control->commandOk(
                std::string(network.enabled ? "ENABLE_NETWORK "
                                            : "DISABLE_NETWORK ")
                + std::to_string(id));
            !res) {
            return res;
        }
    }
    // Refresh the scan cache so operational scan-results are current
    // after a configuration change. A scan already in progress
    // answers FAIL-BUSY; that is not a configuration error.
    [[maybe_unused]] auto scan = control->command("SCAN");
    return {};
}

Result<WirelessState> readWirelessState(const std::string& interface)
{
    if (!isWirelessInterface(interface)) {
        return fail(interface + " is not a wireless (net80211) interface",
            ENOTTY);
    }
    WirelessState state;

    std::array<char, IFNAMSIZ> parent{};
    if (auto request = net80211Request(interface, IEEE80211_IOC_IC_NAME,
            false, 0, parent.data(),
            static_cast<std::uint16_t>(parent.size()))) {
        state.parentDevice = parent.data();
    }

    // Kernel regulatory state (read-only here: setting it needs
    // the lib80211 regdata database to build a channel list for
    // IEEE80211_IOC_REGDOMAIN; a bare country write would leave
    // the channel table inconsistent, so stelleri does not fake
    // it -- country config goes to wpa_supplicant, and this state
    // shows what the kernel actually has).
    ieee80211_regdomain regdomain{};
    if (auto request = net80211Request(interface, IEEE80211_IOC_REGDOMAIN,
            false, 0, &regdomain,
            static_cast<std::uint16_t>(sizeof(regdomain)))) {
        if (regdomain.isocc[0] >= 'A' && regdomain.isocc[0] <= 'Z'
            && regdomain.isocc[1] >= 'A' && regdomain.isocc[1] <= 'Z') {
            state.country = std::string{regdomain.isocc[0],
                regdomain.isocc[1]};
        }
        state.regdomainSku
            = static_cast<std::uint32_t>(regdomain.regdomain);
    }

    // Current channel (frequency + band from the kernel, not derived).
    ieee80211_channel channel{};
    if (auto request = net80211Request(interface, IEEE80211_IOC_CURCHAN,
            false, 0, &channel,
            static_cast<std::uint16_t>(sizeof(channel)))) {
        state.frequency = channel.ic_freq;
        state.channel = channel.ic_ieee;
        if (channel.ic_flags & IEEE80211_CHAN_2GHZ) {
            state.operatingFrequency = "FREQ_2GHZ";
        } else if (channel.ic_flags & IEEE80211_CHAN_5GHZ) {
            state.operatingFrequency = "FREQ_5GHZ";
        } else {
            state.operatingFrequency
                = operatingFrequencyFor(state.frequency);
        }
    }

    // BSSID: in RUN/SLEEP this is the associated BSS, otherwise the
    // desired BSSID (zero when none). Only report it together with
    // station info for that node, which only exists when the node is
    // known to net80211.
    std::array<std::uint8_t, IEEE80211_ADDR_LEN> bssid{};
    const bool haveBssid = net80211Request(interface, IEEE80211_IOC_BSSID,
                               false, 0, bssid.data(),
                               static_cast<std::uint16_t>(bssid.size()))
        .has_value()
        && !isZeroMac(bssid);
    if (haveBssid) {
        std::vector<std::uint8_t> buffer(
            sizeof(ieee80211req_sta_req) + 4096);
        std::memcpy(buffer.data(), bssid.data(), bssid.size());
        if (auto request = net80211Request(interface,
                IEEE80211_IOC_STA_INFO, false, 0, buffer.data(),
                static_cast<std::uint16_t>(buffer.size()))) {
            const std::size_t infoOffset
                = offsetof(ieee80211req_sta_req, info);
            if (request->i_len >= sizeof(ieee80211req_sta_info)
                && infoOffset + sizeof(ieee80211req_sta_info)
                    <= buffer.size()) {
                ieee80211req_sta_info info{};
                std::memcpy(&info, buffer.data() + infoOffset, sizeof(info));
                state.bssid = formatMac(info.isi_macaddr);
                state.signalDb = info.isi_rssi;
                state.noiseDb = info.isi_noise;
                if (info.isi_txmbps != 0) {
                    state.txRateMbps = info.isi_txmbps / 2.0;
                }
                if (info.isi_freq != 0) {
                    state.frequency = info.isi_freq;
                    state.channel = channelForFrequency(state.frequency);
                    state.operatingFrequency
                        = operatingFrequencyFor(state.frequency);
                }
                std::array<char, IEEE80211_NWID_LEN + 1> ssid{};
                if (auto ssidRequest = net80211Request(interface,
                        IEEE80211_IOC_SSID, false, 0, ssid.data(),
                        static_cast<std::uint16_t>(ssid.size() - 1));
                    ssidRequest && ssidRequest->i_len > 0) {
                    std::string value(ssid.data(),
                        std::min<std::size_t>(ssidRequest->i_len,
                            IEEE80211_NWID_LEN));
                    if (validUtf8(value)) {
                        state.ssid = std::move(value);
                    }
                }
            }
        }
    }

    // Kernel scan cache.
    std::vector<WirelessScanResult> kernelScan;
    {
        std::vector<std::uint8_t> buffer(65536);
        if (auto request = net80211Request(interface,
                IEEE80211_IOC_SCAN_RESULTS, false, 0, buffer.data(),
                static_cast<std::uint16_t>(buffer.size()))) {
            kernelScan = parseNet80211ScanResults(buffer.data(),
                std::min<std::size_t>(request->i_len, buffer.size()));
        }
    }

    // wpa_supplicant status + scan results, merged by BSSID. The
    // kernel cache has noise/IEs; wpa_supplicant has the flags form
    // and fresher signal. Neither alone is complete.
    if (auto control = WpaControl::connect(interface)) {
        if (auto reply = control->command("STATUS")) {
            if (auto status = parseWpaStatus(*reply)) {
                state.wpaSupplicantAvailable = true;
                state.wpaState = status->wpaState;
                state.clientState = status->clientState;
                state.keyManagement = status->keyManagement;
                state.pairwiseCipher = status->pairwiseCipher;
                state.groupCipher = status->groupCipher;
                state.operatingMode = status->operatingMode;
                if (status->ssid) {
                    state.ssid = status->ssid;
                }
                if (status->bssid) {
                    state.bssid = status->bssid;
                }
                if (status->frequency != 0) {
                    state.frequency = status->frequency;
                    state.channel = status->channel;
                    state.operatingFrequency = status->operatingFrequency;
                }
                if (!status->ssid && !status->bssid
                    && (state.wpaState == "DISCONNECTED"
                        || state.wpaState == "INACTIVE"
                        || state.wpaState == "INTERFACE_DISABLED")) {
                    // Not associated: kernel desired-SSID/BSSID must
                    // not be reported as association state.
                    state.ssid.reset();
                    state.bssid.reset();
                    state.signalDb.reset();
                    state.noiseDb.reset();
                    state.txRateMbps.reset();
                }
            }
        }
        if (state.wpaSupplicantAvailable) {
            if (auto reply = control->command("SCAN_RESULTS")) {
                if (auto wpaScan = parseWpaScanResults(*reply)) {
                    std::map<std::string, WirelessScanResult> merged;
                    for (auto& result : kernelScan) {
                        merged[result.bssid] = std::move(result);
                    }
                    for (auto& result : *wpaScan) {
                        auto it = merged.find(result.bssid);
                        if (it == merged.end()) {
                            merged.emplace(result.bssid, std::move(result));
                            continue;
                        }
                        auto& existing = it->second;
                        if (!existing.ssid && result.ssid) {
                            existing.ssid = result.ssid;
                        }
                        if (result.signalDb) {
                            existing.signalDb = result.signalDb;
                        }
                        if (existing.security.empty()) {
                            existing.security = result.security;
                        }
                        if (existing.keyManagement.empty()) {
                            existing.keyManagement = result.keyManagement;
                        }
                    }
                    for (auto& [bssidKey, result] : merged) {
                        [[maybe_unused]] const auto& key = bssidKey;
                        state.scanResults.push_back(std::move(result));
                    }
                }
            }
        }
    }
    if (state.scanResults.empty()) {
        state.scanResults = std::move(kernelScan);
    }
    std::sort(state.scanResults.begin(), state.scanResults.end(),
        [](const WirelessScanResult& a, const WirelessScanResult& b) {
            return a.signalDb.value_or(-1000)
                > b.signalDb.value_or(-1000);
        });
    return state;
}

} // namespace stelleri::kernel
