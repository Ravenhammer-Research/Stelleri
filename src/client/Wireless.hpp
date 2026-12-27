#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace stelleri::client {

/// One desired station network from the running configuration
/// (`stelleri-wireless:wireless/network`). Secrets are deliberately
/// not carried here: show surfaces never need them, and a struct that
/// cannot hold a passphrase cannot leak one into a table.
struct WirelessNetwork {
    std::string interface;
    std::string ssid;
    std::string security; // OPEN, WPA2_PERSONAL, WPA3_SAE, ...
    bool enabled{true};
    std::int32_t priority{0};
    bool hidden{false};
    std::string bssid; // pinned BSSID, empty = roam
    std::vector<std::uint32_t> frequencies; // MHz
    std::string eapMethod; // enterprise only
    std::string identity; // EAP identity, enterprise only
};

/// One scanned BSS from operational state.
struct WirelessScanResult {
    std::string interface;
    std::string bssid;
    std::string ssid; // empty = hidden / non-UTF-8
    std::uint32_t frequency{0}; // MHz
    std::uint32_t channel{0};
    std::string operatingFrequency; // identity suffix, e.g. FREQ_5GHZ
    std::optional<std::int32_t> signalDb;
    std::optional<std::int32_t> noiseDb;
    std::string security; // empty = unmapped (WEP/WPA1/...)
    std::vector<std::string> keyManagement;
    bool privacy{false};
};

/// Association state of one wireless interface from operational data.
/// `available` is false when the instance reports no wireless state
/// for the interface (not a net80211 VAP, or no state reported).
struct WirelessState {
    std::string interface;
    bool available{false};
    bool wpaSupplicantAvailable{false};
    std::string clientState; // identity suffix, e.g. AUTHENTICATED
    std::string wpaState; // raw wpa_supplicant state
    std::string ssid;
    std::string bssid;
    std::uint32_t frequency{0};
    std::uint32_t channel{0};
    std::string operatingFrequency;
    std::optional<std::int32_t> signalDb;
    std::optional<std::int32_t> noiseDb;
    std::optional<double> txRateMbps;
    std::string keyManagement;
    std::string pairwiseCipher;
    std::string groupCipher;
    std::string parentDevice;
    std::vector<WirelessScanResult> scanResults;
};

/// A change to one desired wireless network on one interface. With
/// `remove`, the network entry (or, when `ssid` is empty, the whole
/// wireless container) is deleted instead of set. Fields left unset
/// are not touched, except that setting a network always sets ssid +
/// security together (the schema requires both).
struct WirelessEdit {
    std::string interface;
    std::string ssid;
    std::optional<std::string> security;
    std::optional<bool> enabled;
    std::optional<std::int32_t> priority;
    std::optional<bool> hidden;
    std::optional<std::string> bssid;
    std::vector<std::uint32_t> frequencies;
    std::optional<std::string> passphrase;
    std::optional<std::string> managementFrameProtection;
    // EAP (enterprise security modes).
    std::optional<std::string> eapMethod;
    std::optional<std::string> identity;
    std::optional<std::string> anonymousIdentity;
    std::optional<std::string> password;
    std::optional<std::string> phase2;
    std::optional<std::string> caCertificate;
    std::optional<std::string> clientCertificate;
    std::optional<std::string> privateKey;
    std::optional<std::string> privateKeyPassphrase;
    std::optional<std::string> domainSuffixMatch;
    // Interface-level wireless leaves (ssid empty edits only these).
    std::optional<std::string> country;
    std::optional<std::string> roaming;
    std::optional<bool> powerSave;
    std::optional<bool> backgroundScan;
    bool remove{false};
};

} // namespace stelleri::client
