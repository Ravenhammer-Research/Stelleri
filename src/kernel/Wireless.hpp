#pragma once

#include "core/Error.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace stelleri::kernel {

/// One desired station network, in wpa_supplicant network-block terms.
/// This is the kernel-layer value object: it knows wpa_supplicant field
/// semantics but nothing about YANG (the plugin translates).
struct WirelessNetwork {
    std::string ssid;
    /// OPEN, WPA2_PERSONAL, WPA3_SAE, WPA3_2_SAE_TRANSITION,
    /// WPA2_ENTERPRISE, WPA3_ENTERPRISE or ENHANCED_OPEN (the
    /// stelleri-wireless security-mode names, which are also the
    /// openconfig-wifi-mac opmode names).
    std::string security;
    bool enabled{true};
    std::int32_t priority{0};
    bool hidden{false};
    std::optional<std::string> bssid; // "aa:bb:cc:dd:ee:ff"
    std::vector<std::uint32_t> frequencies; // MHz, empty = any
    std::optional<std::string> passphrase;
    /// disabled / optional / required; empty = security-mode default.
    std::string managementFrameProtection;

    // EAP supplicant fields (enterprise modes only).
    std::string eapMethod; // PEAP, TTLS, TLS, PWD
    std::optional<std::string> identity;
    std::optional<std::string> anonymousIdentity;
    std::optional<std::string> password;
    std::optional<std::string> phase2;
    std::optional<std::string> caCertificate;
    std::optional<std::string> clientCertificate;
    std::optional<std::string> privateKey;
    std::optional<std::string> privateKeyPassphrase;
    std::optional<std::string> domainSuffixMatch;

    bool operator==(const WirelessNetwork&) const = default;
};

/// The wireless configuration of one interface as a whole: apply is
/// reconciliation, so the plugin hands over the complete desired set
/// and networks stelleri previously installed that are no longer in
/// the set are removed from wpa_supplicant.
struct WirelessConfig {
    std::optional<std::string> country; // ISO alpha-2
    /// auto / manual / device; empty = manual when networks exist.
    std::string roaming;
    std::optional<bool> powerSave;
    std::optional<bool> backgroundScan;
    std::vector<WirelessNetwork> networks;

    bool empty() const
    {
        return !country && roaming.empty() && !powerSave && !backgroundScan
            && networks.empty();
    }
};

/// One scanned BSS. Sources: the net80211 scan cache
/// (IEEE80211_IOC_SCAN_RESULTS) and wpa_supplicant SCAN_RESULTS;
/// fields a source does not report stay unset.
struct WirelessScanResult {
    std::string bssid; // "aa:bb:cc:dd:ee:ff"
    std::optional<std::string> ssid; // unset: hidden or non-UTF-8
    std::uint32_t frequency{0}; // MHz, 0 = unknown
    std::uint32_t channel{0}; // IEEE channel, 0 = unknown
    /// openconfig-wifi-types OPERATING_FREQUENCY identity suffix
    /// (FREQ_2GHZ / FREQ_5GHZ / FREQ_6GHZ), empty = unknown.
    std::string operatingFrequency;
    std::optional<std::int32_t> signalDb;
    std::optional<std::int32_t> noiseDb;
    /// security-mode name inferred from RSN/WPA IEs; empty = unmapped
    /// (WEP, WPA1-only, ...). Never guessed from the SSID.
    std::string security;
    std::vector<std::string> keyManagement; // PSK, SAE, 802.1X, OWE...
    bool privacy{false};
    std::optional<std::uint32_t> beaconIntervalMs;
};

/// Association state of one station interface.
struct WirelessState {
    bool wpaSupplicantAvailable{false};
    std::string wpaState; // STATUS wpa_state, empty when unavailable
    /// openconfig-wifi-types CLIENT_STATE identity suffix derived from
    /// wpaState, empty when unavailable.
    std::string clientState;
    std::optional<std::string> ssid;
    std::optional<std::string> bssid;
    std::uint32_t frequency{0}; // MHz
    std::uint32_t channel{0};
    std::string operatingFrequency; // identity suffix, as above
    std::optional<std::int32_t> signalDb;
    std::optional<std::int32_t> noiseDb;
    std::optional<double> txRateMbps;
    std::string keyManagement; // STATUS key_mgmt
    std::string pairwiseCipher;
    std::string groupCipher;
    std::string parentDevice; // IEEE80211_IOC_IC_NAME, e.g. iwn0
    std::vector<WirelessScanResult> scanResults;
};

/// True when `name` answers net80211 ioctls (i.e. is a wireless VAP).
bool isWirelessInterface(const std::string& name);

/// Control-socket directory wpa_supplicant is expected in. The socket
/// for an interface is <dir>/<interface>; FreeBSD's wpa_supplicant
/// (base and ports, and the vendored build when it lands) uses
/// /var/run/wpa_supplicant.
std::string wpaSupplicantControlDir();

/// True when the wpa_supplicant control socket for `interface`
/// exists and answers PING.
bool wpaSupplicantAvailable(const std::string& interface);

/// Reconcile one interface with `config`: net80211 ioctls for
/// roaming/power-save/background-scan, and the wpa_supplicant control
/// socket (ADD_NETWORK/SET_NETWORK/ENABLE_NETWORK/DISABLE_NETWORK/
/// REMOVE_NETWORK, SET country, SCAN) for the network list.
/// `previous` is the configuration stelleri last applied, used to
/// remove only networks stelleri installed; networks added by anyone
/// else in wpa_supplicant are left alone. Fails, changing nothing in
/// wpa_supplicant, when networks are configured but no
/// wpa_supplicant answers for the interface: stelleri does not start
/// wpa_supplicant itself yet (see cmake/WpaSupplicant.cmake).
Result<> applyWireless(const std::string& interface,
    const WirelessConfig& config, const WirelessConfig& previous);

/// Association + scan-cache state. Best-effort per source: a missing
/// wpa_supplicant or an empty scan cache yields the fields that do
/// exist, not an error. Errors only when the interface is not a
/// wireless interface at all.
Result<WirelessState> readWirelessState(const std::string& interface);

// -- Pure protocol encoders/parsers (unit tested, no I/O) -------------

/// The SET_NETWORK field assignments for one network, in order, as
/// (field, value) pairs ready for the control socket. Values that
/// wpa_supplicant expects quoted are returned quoted (ssid, psk,
/// identity, ...); the caller sends `SET_NETWORK <id> <field> <value>`
/// verbatim. Fails on an inconsistent network (missing passphrase,
/// EAP fields on a non-enterprise network, bad BSSID, ...).
Result<std::vector<std::pair<std::string, std::string>>>
wpaNetworkFields(const WirelessNetwork& network);

/// Parse a wpa_supplicant STATUS reply (key=value lines).
/// Unknown keys are ignored; a reply without wpa_state is an error.
Result<WirelessState> parseWpaStatus(const std::string& reply);

/// Parse a wpa_supplicant SCAN_RESULTS reply (tab-separated rows
/// under a header line: bssid, frequency, signal level, flags, ssid).
Result<std::vector<WirelessScanResult>> parseWpaScanResults(
    const std::string& reply);

/// Parse one net80211 scan-cache record buffer (the variable-length
/// ieee80211req_scan_result records IEEE80211_IOC_SCAN_RESULTS
/// returns). Malformed trailing records stop the parse; the records
/// decoded so far are returned.
std::vector<WirelessScanResult> parseNet80211ScanResults(
    const std::uint8_t* data, std::size_t length);

/// Security mode + AKM names from RSN (element 48) and WPA (vendor
/// element) information-element bodies, plus the capability privacy
/// bit. Returns {"", {}} when nothing maps (open without privacy is
/// OPEN; privacy without RSN/WPA is unmapped, e.g. WEP).
std::pair<std::string, std::vector<std::string>> securityFromIes(
    bool privacy, const std::vector<std::uint8_t>& rsnIe,
    const std::vector<std::uint8_t>& wpaIe);

/// IEEE channel number for a center frequency in MHz (0 = unknown).
std::uint32_t channelForFrequency(std::uint32_t frequencyMhz);

/// openconfig-wifi-types OPERATING_FREQUENCY suffix for a frequency
/// (empty = unknown band).
std::string operatingFrequencyFor(std::uint32_t frequencyMhz);

/// Quote a value the way wpa_supplicant's config parser expects for
/// string fields: double quotes, backslash-escaping quotes,
/// backslashes and control characters. SSIDs/passwords with bytes
/// that cannot survive the control socket are rejected by
/// wpaNetworkFields before this is called.
std::string wpaQuote(const std::string& value);

} // namespace stelleri::kernel
