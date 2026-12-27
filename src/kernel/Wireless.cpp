#include "kernel/Wireless.hpp"

#include "kernel/UniqueFd.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <net/if.h>
#include <net80211/ieee80211_ioctl.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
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
wpaNetworkFields(const WirelessNetwork& network)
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
        fields.emplace_back("key_mgmt",
            network.security == "WPA2_PERSONAL" ? "WPA-PSK"
                : network.security == "WPA3_SAE" ? "SAE"
                                                  : "SAE WPA-PSK");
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
        if (network.eapMethod != "PEAP" && network.eapMethod != "TTLS"
            && network.eapMethod != "TLS" && network.eapMethod != "PWD") {
            return fail("wireless network '" + network.ssid
                    + "' needs an EAP method (PEAP/TTLS/TLS/PWD)",
                EINVAL);
        }
        if (!network.identity || network.identity->empty()) {
            return fail("wireless network '" + network.ssid
                    + "' needs an EAP identity",
                EINVAL);
        }
        fields.emplace_back("key_mgmt", "WPA-EAP");
        fields.emplace_back("proto", "RSN");
        fields.emplace_back("pairwise", "CCMP");
        fields.emplace_back("group", "CCMP");
        fields.emplace_back("eap", network.eapMethod);
        fields.emplace_back("identity", wpaQuote(*network.identity));
        if (network.anonymousIdentity) {
            fields.emplace_back("anonymous_identity",
                wpaQuote(*network.anonymousIdentity));
        }
        if (network.eapMethod != "TLS") {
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
        if (network.eapMethod == "PEAP" || network.eapMethod == "TTLS") {
            fields.emplace_back("phase2",
                wpaQuote(network.phase2.value_or(
                    network.eapMethod == "PEAP" ? "auth=MSCHAPV2"
                                                : "auth=PAP")));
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
    Result<> commandOk(const std::string& command)
    {
        auto reply = command(command);
        if (!reply) {
            return std::unexpected(reply.error());
        }
        if (trim(*reply) != "OK") {
            // Never echo the command: SET_NETWORK carries secrets.
            return fail("wpa_supplicant rejected '"
                + command.substr(0, command.find(' ')) + "': "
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

Result<> applyWireless(const std::string& interface,
    const WirelessConfig& config, const WirelessConfig& previous)
{
    // Validate everything before changing anything.
    std::map<std::string, std::vector<std::pair<std::string, std::string>>>
        fieldsBySsid;
    for (const auto& network : config.networks) {
        auto fields = wpaNetworkFields(network);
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
    if (!isWirelessInterface(interface)) {
        return fail(interface
            + " is not a wireless (net80211) interface; wireless "
              "configuration needs an existing wlan VAP on a parent "
              "radio; stelleri does not create wlan VAPs yet)");
    }

    const bool needsWpa = !config.networks.empty()
        || !previous.networks.empty() || config.country.has_value();
    std::optional<WpaControl> control;
    if (needsWpa) {
        auto connected = WpaControl::connect(interface);
        if (!connected) {
            return fail("wireless networks are configured on " + interface
                + " but no wpa_supplicant control socket answers at "
                + wpaSupplicantControlDir() + "/" + interface
                + " (stelleri does not start wpa_supplicant yet; run "
                  "wpa_supplicant for this interface with "
                  "ctrl_interface="
                + wpaSupplicantControlDir() + "): "
                + connected.error().message);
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
