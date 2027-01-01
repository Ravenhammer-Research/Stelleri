#pragma once

#include "core/Error.hpp"
#include "kernel/WlanLongTail.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri::kernel {

  /// One desired station network, in wpa_supplicant network-block terms.
  /// This is the kernel-layer value object: it knows wpa_supplicant field
  /// semantics but nothing about YANG (the plugin translates).
  struct WirelessNetwork {
    /// YANG list key / UTF-8 SSID. When ssidOctets is set it is the
    /// actual on-air SSID and this is only the operator's key for
    /// it (a placeholder, or the UTF-8 rendering when one exists).
    std::string ssid;
    /// Raw SSID octets (1..32) for a non-UTF-8 SSID, from the
    /// ssid-octets binary leaf. Encoded to wpa_supplicant/hostapd
    /// as an unquoted hex string, the form both accept for
    /// arbitrary octets.
    std::optional<std::string> ssidOctets;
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
    /// Unresolved ietf-keystore ref (plugin resolves it into
    /// passphrase; if it reaches the encoder, resolution failed).
    std::optional<std::string> passphraseKeystoreRef;
    std::optional<std::string> passwordKeystoreRef;
    /// Unresolved ietf-keystore asymmetric-key / certificate /
    /// private-key-passphrase refs and ietf-truststore CA bag ref
    /// (plugin resolves them into the PEM fields below; a ref that
    /// reaches the encoder unresolved fails naming it).
    std::optional<std::string> asymmetricKeyRef;
    std::optional<std::string> certificateRef;
    std::optional<std::string> privateKeyPassphraseKeystoreRef;
    std::optional<std::string> caTruststoreRef;
    /// Resolved PEM material from keystore/truststore. Sent to
    /// wpa_supplicant as named configuration blobs over the
    /// control socket (SET blob <name> <hexdump>, referenced as
    /// blob://<name> from ca_cert/client_cert/private_key --
    /// verified against hostap ctrl_iface.c/eap_config.h: there
    /// is no SET_BLOB command, blob is a SET variable, and it
    /// needs a build without CONFIG_NO_CONFIG_BLOBS). No
    /// credential files are written for the supplicant.
    std::optional<std::string> clientCertificatePem;
    std::optional<std::string> privateKeyPem;
    std::optional<std::string> caCertificatePem;
    /// disabled / optional / required; empty = security-mode default.
    std::string managementFrameProtection;

    // EAP supplicant fields (enterprise modes only).
    std::string eapMethod; // PEAP, TTLS, TLS, PWD, SIM, AKA, AKA_PRIME, FAST
    std::optional<std::string> identity;
    std::optional<std::string> anonymousIdentity;
    std::optional<std::string> password;
    std::optional<std::string> phase2;
    std::optional<std::string> caCertificate;
    std::optional<std::string> clientCertificate;
    std::optional<std::string> privateKey;
    std::optional<std::string> privateKeyPassphrase;
    std::optional<std::string> domainSuffixMatch;
    std::optional<std::string> phase1; // outer tunnel params (FAST/PEAP/TTLS)
    std::optional<std::string> pacFile; // EAP-FAST PAC file / blob:// name
    std::optional<std::string> pin; // SIM/USIM PIN (EAP-SIM/AKA)
    std::optional<std::string> keyId; // engine/smartcard key id (EAP-TLS)

    // 802.11r FT / FILS AKM selection and provisioning knobs. These
    // only change the key_mgmt list / network-block fields handed to
    // wpa_supplicant; the driver must still advertise the AKM.
    bool fastTransition{false};
    std::optional<bool> proactiveKeyCaching;
    bool fils{false}; // FILS-SHA256 AKM instead of plain WPA-EAP (enterprise)
    bool wpsDisabled{false};
    std::optional<std::string> dppConnector;
    std::optional<std::string> dppCsign;
    std::optional<std::string> dppNetAccessKey;

    bool operator==(const WirelessNetwork&) const = default;
  };

  /// One FT R0/R1 key holder (hostapd r0kh=/r1kh= entries).
  /// `key` is the 128/256-bit FT key as hex; it is a secret.
  struct WirelessFtKeyHolder {
    std::string mac; // peer AP MAC, or ff:ff:ff:ff:ff:ff wildcard (r0kh)
    std::string id; // r0kh: NAS identifier (or *); r1kh: R1KH id MAC
    std::string key; // 32 or 64 hex digits
    bool operator==(const WirelessFtKeyHolder&) const = default;
  };

  /// hostapd parameters for a hostap-mode VAP. The SSID/security/
  /// passphrase come from the single desired network on this VAP;
  /// this carries the AP-only remainder. Multi-BSS is multiple
  /// hostap VAPs cloned from one parent radio, each with its own
  /// hostapd process and control socket (the FreeBSD net80211
  /// shape: every VAP is a BSS with its own BSSID). hostapd's
  /// Linux-style bss= list is fixed by its bootstrap file at
  /// startup and cannot be added over the control socket, so
  /// stelleri does not use it; validateHostapBssSet() checks the
  /// BSSs of one radio agree on channel/hw-mode/country.
  struct WirelessHostapConfig {
    std::optional<std::uint32_t> channel; // 0/absent = ACS (channel=0)
    std::string hwMode; // a / b / g / ad, empty = derive from channel
    std::optional<bool> ieee80211n;
    std::optional<bool> ieee80211ac;
    std::optional<bool> ieee80211ax;
    /// ht_capab/vht_capab flag names without brackets, e.g.
    /// HT40+, SHORT-GI-40 / SHORT-GI-80, RX-STBC-1. Validated
    /// against the hostapd flag vocabulary by the encoder.
    std::vector<std::string> htCapab;
    std::vector<std::string> vhtCapab;
    std::optional<std::uint32_t> maxNumSta;
    std::optional<bool> apIsolate;
    std::optional<bool> ignoreBroadcastSsid;
    std::optional<std::string> bridge; // bridge interface name
    std::optional<std::uint32_t> wpaGroupRekeySeconds;
    // Enterprise (WPA2/WPA3-Enterprise) authenticator side:
    // external RADIUS, or the integrated EAP server below.
    std::optional<std::string> radiusAuthServer;
    std::optional<std::uint32_t> radiusAuthPort; // default 1812
    std::optional<std::string> radiusAuthSecret;
    std::optional<std::string> radiusAuthSecretKeystoreRef;
    // Integrated EAP server (eap_server=1). hostapd has no
    // configuration-blob mechanism (SET blob is wpa_supplicant
    // only; hostapd ca_cert/server_cert/private_key are file
    // paths), so keystore/truststore PEM resolved into the
    // *Pem fields is materialized to 0600 credential files
    // under /var/run/stelleri and SET by path. That is the one
    // place wireless still writes credential material; no
    // hostapd configuration file is generated. The EAP user
    // database is an operator-managed file (eap_user_file);
    // stelleri does not generate it.
    std::optional<bool> eapServer;
    std::optional<std::string> eapUserFile;
    std::optional<std::string> eapCaCertificate; // path
    std::optional<std::string> eapServerCertificate; // path
    std::optional<std::string> eapPrivateKey; // path
    std::optional<std::string> eapPrivateKeyPassphrase;
    std::optional<std::string> eapServerId;
    std::optional<std::string> eapAsymmetricKeyRef;
    std::optional<std::string> eapCertificateRef;
    std::optional<std::string> eapCaTruststoreRef;
    std::optional<std::string> eapPrivateKeyPassphraseKeystoreRef;
    std::optional<std::string> eapCaPem;
    std::optional<std::string> eapServerCertificatePem;
    std::optional<std::string> eapPrivateKeyPem;
    // 802.11r FT (network/fast-transition selects the AKM; these
    // are the AP-side mobility-domain/key-holder parameters).
    std::optional<std::string> mobilityDomain; // 4 hex digits
    std::optional<std::string> nasIdentifier;
    std::optional<std::uint32_t> r0KeyLifetimeMinutes;
    std::optional<std::string> r1KeyHolder; // 12 hex digits
    std::optional<std::uint32_t> reassociationDeadlineMs;
    std::optional<bool> ftOverDs;
    std::optional<bool> ftPskGenerateLocal;
    std::optional<bool> pmkR1Push;
    std::vector<WirelessFtKeyHolder> r0kh;
    std::vector<WirelessFtKeyHolder> r1kh;
    // FILS (network/fils selects the AKM; enterprise only).
    std::optional<std::string> filsRealm;
    std::optional<std::string> filsCacheId; // 4 hex digits
    std::optional<std::uint32_t> filsDhGroup;
    // DPP configurator connectivity (network dpp-* leaves carry
    // the connector/csign/netaccesskey for this BSS).
    std::optional<std::string> dppConfiguratorConnectivity;
    std::optional<std::string> dppMudUrl;
    bool empty() const
    {
      return !channel && hwMode.empty() && !ieee80211n && !ieee80211ac &&
        !ieee80211ax && htCapab.empty() && vhtCapab.empty() && !maxNumSta &&
        !apIsolate && !ignoreBroadcastSsid && !bridge &&
        !wpaGroupRekeySeconds && !radiusAuthServer && !radiusAuthPort &&
        !radiusAuthSecret && !radiusAuthSecretKeystoreRef && !eapServer &&
        !eapUserFile && !eapCaCertificate && !eapServerCertificate &&
        !eapPrivateKey && !eapPrivateKeyPassphrase && !eapServerId &&
        !eapAsymmetricKeyRef && !eapCertificateRef && !eapCaTruststoreRef &&
        !eapPrivateKeyPassphraseKeystoreRef && !eapCaPem &&
        !eapServerCertificatePem && !eapPrivateKeyPem && !mobilityDomain &&
        !nasIdentifier && !r0KeyLifetimeMinutes && !r1KeyHolder &&
        !reassociationDeadlineMs && !ftOverDs && !ftPskGenerateLocal &&
        !pmkR1Push && r0kh.empty() && r1kh.empty() && !filsRealm &&
        !filsCacheId && !filsDhGroup && !dppConfiguratorConnectivity &&
        !dppMudUrl;
    }
    bool operator==(const WirelessHostapConfig&) const = default;
  };

  /// The wireless configuration of one interface as a whole: apply is
  /// reconciliation, so the plugin hands over the complete desired set
  /// and networks stelleri previously installed that are no longer in
  /// the set are removed from wpa_supplicant.
  struct WirelessConfig {
    /// station / adhoc / ibss / mesh / monitor / hostap / wds /
    /// ahdemo / tdma. Empty = station. adhoc and ibss are the
    /// same kernel mode; tdma is ahdemo + IEEE80211_CLONE_TDMA.
    /// The mode is fixed at VAP creation time by net80211; changing
    /// it on an existing VAP is an error, not a reconfiguration.
    std::string mode;
    /// Parent radio (e.g. iwn0) used to clone the wlan VAP when the
    /// interface does not exist yet. Empty = VAP must already exist.
    std::optional<std::string> parentDevice;
    std::optional<std::string> macAddress; // VAP MAC at creation
    bool uniqueBssid{false}; // IEEE80211_CLONE_BSSID at creation
    std::optional<std::string> vapBssid; // icp_bssid at creation
    std::optional<bool> beacons; // false = IEEE80211_CLONE_NOBEACONS
    std::optional<std::string> country; // ISO alpha-2
    /// Per-interface country goes to wpa_supplicant/hostapd. The
    /// kernel regdomain is set per parent radio (WirelessRadioConfig
    /// via lib80211 regdata), not per VAP, so there is deliberately
    /// no regdomain field here.
    std::optional<std::uint32_t> scanIntervalSeconds;
    /// bgscan simple-module thresholds: scan when signal drops
    /// below thresholdDb, every shortIntervalSeconds while below
    /// and longIntervalSeconds while above. Mapped to the
    /// per-network bgscan field + SET relative_rssi is separate.
    std::optional<std::int32_t> bgscanThresholdDb;
    std::optional<std::uint32_t> bgscanShortIntervalSeconds;
    std::optional<std::uint32_t> bgscanLongIntervalSeconds;
    std::optional<std::int32_t>
      relativeRssi; // SET relative_rssi (0..100, -1 = disable)
    /// auto / manual / device; empty = manual when networks exist.
    std::string roaming;
    std::optional<bool> powerSave;
    std::optional<bool> backgroundScan;
    std::optional<WirelessHostapConfig> hostap;
    std::vector<WirelessNetwork> networks;
    /// The wlan long tail (stelleri-wireless long-tail
    /// container): net80211 parameters beyond the station/
    /// hostap model, applied by applyWireless after the VAP
    /// exists and before wpa_supplicant/hostapd are driven.
    /// Absent leaves leave the kernel alone; removing a leaf
    /// does not revert it (no unset ioctl).
    WlanLongTailConfig longTail;

    bool empty() const
    {
      return mode.empty() && !parentDevice && !macAddress && !uniqueBssid &&
        !vapBssid && !beacons && !country && roaming.empty() && !powerSave &&
        !backgroundScan && !scanIntervalSeconds && !bgscanThresholdDb &&
        !bgscanShortIntervalSeconds && !bgscanLongIntervalSeconds &&
        !relativeRssi && !hostap && networks.empty() && longTail.empty();
    }
    bool operator==(const WirelessConfig&) const = default;
  };

  /// One scanned BSS. Sources: the net80211 scan cache
  /// (IEEE80211_IOC_SCAN_RESULTS) and wpa_supplicant SCAN_RESULTS;
  /// fields a source does not report stay unset.
  struct WirelessScanResult {
    std::string bssid; // "aa:bb:cc:dd:ee:ff"
    std::optional<std::string> ssid; // unset: hidden or non-UTF-8
    /// Raw SSID octets when the source reported them (net80211
    /// scan cache always; wpa_supplicant SCAN_RESULTS only as
    /// text, so only when it decodes). Exact form of a non-UTF-8
    /// SSID; ssid above is its UTF-8 rendering when one exists.
    std::optional<std::string> ssidOctets;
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
    bool hostapdAvailable{false}; // hostapd ctrl socket answered PING
    std::string wpaState; // STATUS wpa_state, empty when unavailable
    /// openconfig-wifi-types CLIENT_STATE identity suffix derived from
    /// wpaState, empty when unavailable.
    std::string clientState;
    std::optional<std::string> ssid;
    std::optional<std::string> ssidOctets; // raw associated SSID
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
    std::string operatingMode; // wpa STATUS mode=, empty if unknown
    std::optional<std::string> country; // net80211 regdomain isocc
    std::optional<std::uint32_t> regdomainSku;
    /// Regdomain name for the SKU from lib80211 regdata, absent
    /// when the database is unavailable or has no such SKU.
    std::optional<std::string> regdomain;
    std::vector<WirelessScanResult> scanResults;
  };

  /// One usable channel of a parent radio (IEEE80211_IOC_CHANINFO,
  /// the regdomain-filtered ieee80211_channel list). One frequency
  /// can appear several times at different widths/modes; `flags` is
  /// the raw ic_flags word that distinguishes those entries.
  struct WirelessRadioChannel {
    std::uint32_t frequency{0}; // MHz
    std::uint32_t channel{0}; // IEEE channel number, 0 = unknown
    std::uint32_t flags{0}; // raw ic_flags
    /// openconfig-wifi-types OPERATING_FREQUENCY suffix, empty =
    /// unknown band.
    std::string operatingFrequency;
    std::uint32_t widthMhz{0}; // 20/40/80/160, 0 = not decoded
    std::optional<double> maxTxPowerDb; // ic_maxpower, .5 dBm units
    bool operator==(const WirelessRadioChannel&) const = default;
  };

  /// Operational state of one parent radio device (ath0, iwlwifi0,
  /// ...). The parent is not an interface: it is named by the
  /// net.wlan.devices sysctl and only becomes usable through wlanN
  /// VAPs cloned from it. Bands/channels/capabilities come from
  /// net80211 SIOCG80211 ioctls (IEEE80211_IOC_DEVCAPS/CHANINFO/
  /// REGDOMAIN/TXPOWER/TXPOWMAX) issued through a VAP of the radio,
  /// because the ioctls are ic-level but dispatched by VAP name; a
  /// radio with no VAP therefore reports name/driver/present only
  /// and the ioctl-derived fields stay empty, never fabricated.
  struct WirelessRadioState {
    std::string name; // parent device, e.g. iwlwifi0
    std::string driver; // alphabetic prefix of name, e.g. iwlwifi
    bool present{false}; // named by net.wlan.devices or a live VAP
    std::vector<std::string> vaps; // wlanN interfaces on this radio
    /// station/adhoc/mesh/monitor/hostap/wds modes the driver
    /// advertises (dc_drivercaps mode bits).
    std::vector<std::string> supportedModes;
    /// OPERATING_FREQUENCY suffixes present in the channel list.
    std::vector<std::string> bands;
    std::vector<std::string> capabilities; // named dc_drivercaps bits
    std::vector<std::string> cryptoCapabilities; // named dc_cryptocaps
    std::optional<std::uint32_t> driverCaps; // raw dc_drivercaps
    std::optional<std::uint32_t> cryptoCaps; // raw dc_cryptocaps
    std::optional<std::uint32_t> htCaps; // raw dc_htcaps
    std::optional<std::uint32_t> vhtCaps; // raw dc_vhtcaps
    std::optional<std::string> country; // kernel regdomain isocc
    std::optional<std::uint32_t> regdomainSku;
    std::optional<std::string> regdomain; // name via lib80211 regdata
    /// ieee80211_regdomain location: "indoor" ('I'), "outdoor"
    /// ('O') or "unrestricted" (anything else the kernel holds).
    std::optional<std::string> location;
    /// ieee80211_regdomain ecm (extended channel mode allowed).
    std::optional<bool> ecm;
    std::optional<double> txPowerDb; // effective limit, TXPOWER
    std::optional<double> txPowerMaxDb; // user cap, TXPOWMAX
    std::vector<WirelessRadioChannel> channels;
    bool channelsTruncated{false};
  };

  /// Desired parent-radio configuration. country/regdomain are set
  /// on the kernel (SIOCS80211 IEEE80211_IOC_REGDOMAIN) with a
  /// channel list built from the lib80211 regdata database
  /// (/etc/regdomain.xml) exactly as ifconfig does; txPowerMaxDb is
  /// applied per-VAP (IEEE80211_IOC_TXPOWMAX to every VAP). All
  /// three need a VAP as the ioctl channel: with no VAP the config
  /// is validated against regdata and left pending (reported as
  /// such in operational state), applied when a VAP exists -- no
  /// temporary VAP is cloned as a side effect.
  struct WirelessRadioConfig {
    std::optional<std::string> country; // ISO alpha-2
    std::optional<std::string> regdomain; // e.g. FCC, ETSI
    /// indoor / outdoor / unrestricted (ieee80211_regdomain
    /// location); channels the regdata marks indoor-only or
    /// outdoor-only are filtered by it during channel
    /// construction, exactly as ifconfig does.
    std::optional<std::string> location;
    /// Extended channel mode (ieee80211_regdomain ecm): regdata
    /// channels flagged REQ_ECM are included only when true.
    std::optional<bool> ecm;
    std::optional<double> txPowerMaxDb; // dBm, .5 dB resolution
    bool empty() const
    {
      return !country && !regdomain && !location && !ecm && !txPowerMaxDb;
    }
    bool operator==(const WirelessRadioConfig&) const = default;
  };

  /// Every parent radio on the host: net.wlan.devices union the
  /// parents live VAPs report (IEEE80211_IOC_IC_NAME), each with the
  /// state a VAP of it can read. Best-effort per radio.
  Result<std::vector<WirelessRadioState>> listWirelessRadios();

  /// Pure validation of a radio config (country/regdomain form,
  /// tx-power range/resolution). No I/O; applyWirelessRadio runs it
  /// first, and the plugin runs it before touching VAPs so a bad
  /// radio leaf fails before a same-commit VAP is cloned.
  Result<> validateWirelessRadioConfig(
    const std::string& name, const WirelessRadioConfig& config);

  /// Reconcile one parent radio with `config` (see
  /// WirelessRadioConfig for what is applied vs checked). An empty
  /// desired config is a no-op: net80211 has no unset for the
  /// tx-power cap or regdomain, so removal leaves the kernel as-is
  /// (documented in the YANG), it does not pretend to clear it.
  Result<> applyWirelessRadio(const std::string& name,
    const WirelessRadioConfig& config,
    const WirelessRadioConfig& previous);

  /// Apply only the tx-power cap to the radio's current VAPs.
  /// Used when a VAP of the radio changed in the same commit (a
  /// freshly cloned VAP starts at the kernel default cap). Fails
  /// when the radio has no VAP to carry the per-VAP cap; callers
  /// that accept pending config check for a VAP first.
  Result<> applyWirelessRadioTxPower(
    const std::string& name, double txPowerMaxDb);

  /// True when `name` answers net80211 ioctls (i.e. is a wireless VAP).
  bool isWirelessInterface(const std::string& name);

  /// Clone a wlan VAP: SIOCIFCREATE2 on "wlan<N>" with
  /// ieee80211_clone_params {icp_parent, icp_opmode, icp_flags,
  /// icp_bssid, icp_macaddr}. `mode` is station/adhoc/ibss/mesh/
  /// monitor/hostap/wds (empty = station; adhoc == ibss). The kernel rejects modes the parent
  /// driver does not advertise (EOPNOTSUPP) -- that error is surfaced,
  /// never retried as station. No-op success if the VAP already
  /// exists as a wireless interface on the same parent.
  Result<> createWirelessVap(const std::string& interface,
    const std::string& parentDevice,
    const std::string& mode,
    const std::optional<std::string>& macAddress = std::nullopt,
    bool uniqueBssid = false,
    const std::optional<std::string>& vapBssid = std::nullopt,
    std::optional<bool> beacons = std::nullopt);

  /// Destroy a wlan VAP (SIOCIFDESTROY). Only call for VAPs stelleri
  /// created from configuration that is being removed.
  Result<> destroyWirelessVap(const std::string& interface);

  /// Trigger an on-demand scan, wait (bounded) for it to complete,
  /// and return the resulting snapshot -- the scan-window semantics
  /// `show wifi ap-scan` needs: enabling scanning briefly and
  /// displaying the AP table from this one call, not a stale cache.
  /// With wpa_supplicant: ATTACH for events, SCAN (FAIL-BUSY means a
  /// scan is already running and is waited on the same way), then
  /// wait for CTRL-EVENT-SCAN-RESULTS (CTRL-EVENT-SCAN-FAILED is an
  /// error) up to timeoutSeconds, then SCAN_RESULTS merged with the
  /// kernel cache for noise/IE fields wpa does not report. Without
  /// a supplicant: open a PF_ROUTE socket first, then
  /// IEEE80211_IOC_SCAN_REQ, then wait for the routing-socket
  /// RTM_IEEE80211_SCAN event for this interface -- the same
  /// scan-done signal wpa_supplicant's driver_bsd waits on, and
  /// the kernel sends it on scan completion and cancellation.
  /// Cache-change polling remains only as the fallback when the
  /// routing socket cannot be opened. On timeout the best
  /// snapshot so far
  /// is returned, never an unbounded wait; timeoutSeconds is
  /// clamped to 1..60.
  Result<std::vector<WirelessScanResult>> triggerWirelessScan(
    const std::string& interface, std::uint32_t timeoutSeconds = 15);

  /// WPS push-button / PIN enrolment via the wpa_supplicant control
  /// socket (WPS_PBC / WPS_PIN). PIN enrolment returns the generated
  /// PIN when `pin` is empty (wpa_supplicant picks one); the
  /// resulting credential arrives as a new wpa_supplicant network,
  /// it is NOT written back into YANG configuration by stelleri.
  Result<std::string> wpsPushButton(const std::string& interface,
    const std::optional<std::string>& bssid = std::nullopt);
  Result<std::string> wpsPin(const std::string& interface,
    const std::optional<std::string>& bssid,
    const std::optional<std::string>& pin);

  /// DPP bootstrap via control socket: DPP_QR_CODE <uri> enrollee, or
  /// DPP_NFC_URI / DPP_PKEX. Only the QR-code enrollee path is
  /// exposed; configurator role (issuing connectors) is a gap: it
  /// needs persistent DPP key/connector state stelleri does not own.
  Result<> dppBootstrapQrCode(
    const std::string& interface, const std::string& uri);

  /// One named wpa_supplicant configuration blob to install with
  /// SET blob <name> <hexdump> before the network fields that
  /// reference it as blob://<name> are SET_NETWORKed.
  struct WpaBlob {
    std::string name;
    std::string data; // PEM bytes
    bool operator==(const WpaBlob&) const = default;
  };

  /// Deterministic blob-name prefix for one network of one
  /// interface: stelleri-<interface>-net<index>. The credential
  /// blobs are <prefix>-ca / -client-cert / -private-key, and
  /// wpaNetworkFields() references exactly those names when
  /// handed this prefix. Pure.
  std::string wpaBlobPrefix(
    const std::string& interface, std::size_t networkIndex);

  /// The credential blobs one interface configuration needs
  /// (resolved keystore/truststore PEM), in network order. Pure;
  /// the apply path SETs each blob before its network.
  Result<std::vector<WpaBlob>> wpaCredentialBlobs(
    const std::string& interface, const WirelessConfig& config);

  /// The control-socket command installing one blob:
  /// "SET blob <name> <hexdump>". Pure. (hostap has no SET_BLOB
  /// command; blob is a SET variable in wpa_supplicant's
  /// ctrl_iface, hex-encoded, and the build must not define
  /// CONFIG_NO_CONFIG_BLOBS.)
  Result<std::string> wpaBlobCommand(const WpaBlob& blob);

  /// Terminate a running wpa_supplicant (TERMINATE). Lifecycle
  /// helper for the service-manager-owned daemon; stelleri does
  /// not start it. There is deliberately no reconfigure helper:
  /// the bootstrap config is static and holds no networks, so
  /// RECONFIGURE would only drop the runtime networks.
  Result<> wpaSupplicantTerminate(const std::string& interface);

  /// Control-socket directory wpa_supplicant is expected in. The socket
  /// for an interface is <dir>/<interface>; FreeBSD's wpa_supplicant
  /// (base and ports, and the vendored build when it lands) uses
  /// /var/run/wpa_supplicant.
  std::string wpaSupplicantControlDir();

  /// The hostapd SET field assignments for one hostap VAP, in
  /// order, as (field, value) pairs for `SET <field> <value>`.
  /// Pure; this is the whole AP configuration -- no hostapd.conf
  /// is generated. Coverage decision, from hostap source:
  /// hostapd's ctrl_iface SET falls through to
  /// hostapd_set_iface(), the same config_file parser that reads
  /// hostapd.conf, so field coverage is the config-file
  /// vocabulary; but SET alone only mutates the in-memory
  /// configuration (UPDATE_BEACON refreshes beacon IEs, nothing
  /// re-runs driver/channel/security setup). The apply path
  /// therefore DISABLEs the BSS, SETs every field, then ENABLEs
  /// (hostapd_enable_iface re-runs interface setup from the
  /// in-memory config). The static bootstrap config carries
  /// start_disabled=1 so the bootstrap SSID never beacons.
  /// Fields with no safe zero value (ht_capab, wpa_passphrase,
  /// auth_server_*, ...) are only SET when configured: removing
  /// such a leaf leaves the running hostapd's value until it
  /// restarts from bootstrap, the same no-unset class as
  /// wpa_supplicant country. Exactly one enabled network (one
  /// BSS on this VAP) is required; multi-BSS is several VAPs.
  Result<std::vector<std::pair<std::string, std::string>>> hostapdSetFields(
    const std::string& interface, const WirelessConfig& config);

  /// Multi-BSS consistency: hostap VAPs sharing a parent radio
  /// are BSSs of one physical radio and must agree on the
  /// radio-wide parameters (channel, hw-mode, country) wherever
  /// both configure them; BSSs on different radios (or with no
  /// parent configured, so the radio is unknown here) are not
  /// compared. Pure.
  Result<> validateHostapBssSet(
    const std::vector<std::pair<std::string, WirelessConfig>>& configs);

  /// hostapd control-socket directory (/var/run/hostapd).
  std::string hostapdControlDir();

  /// True when the hostapd control socket answers PING.
  bool hostapdAvailable(const std::string& interface);

  /// True when one PF_ROUTE datagram is the RTM_IEEE80211_SCAN
  /// scan-done event for `interfaceIndex` (if_nametoindex).
  /// Pure; the ioctl scan path waits on this instead of polling
  /// the scan cache when the routing socket opens.
  bool isRouteScanEvent(const std::uint8_t* data,
    std::size_t length,
    std::uint32_t interfaceIndex);

  /// The on-air SSID bytes of a network: ssidOctets when set, else
  /// the UTF-8 ssid. Pure.
  std::string effectiveSsid(const WirelessNetwork& network);

  /// PEM-encode DER bytes under `label` (64-column base64). Pure;
  /// used for keystore/truststore credential resolution (wpa
  /// blobs, and hostapd EAP-server credential files).
  std::string pemEncode(const std::string& label, const std::string& der);

  /// Base64-encode raw bytes (YANG binary leaf form, e.g.
  /// ssid-octets in RPC output). Pure.
  std::string base64Encode(const std::string& bytes);

  /// True when the wpa_supplicant control socket for `interface`
  /// exists and answers PING.
  bool wpaSupplicantAvailable(const std::string& interface);

  /// Reconcile one interface with `config`: create the wlan VAP
  /// first when parentDevice is set and it does not exist, net80211
  /// ioctls for roaming/power-save/background-scan, and the
  /// wpa_supplicant control
  /// socket (SET blob for EAP credentials, ADD_NETWORK/
  /// SET_NETWORK/ENABLE_NETWORK/DISABLE_NETWORK/REMOVE_NETWORK,
  /// SET country, SCAN) for the network list. No daemon
  /// configuration file is generated or written: both daemons
  /// start from the static bootstrap configs installed with
  /// stelleri (cmake/WpaSupplicant.cmake) and every desired
  /// value arrives over the control socket. Hostap mode is
  /// DISABLE + SET (hostapdSetFields) + ENABLE on the hostapd
  /// control socket, and fails when no hostapd answers, exactly
  /// like the station path.
  /// `previous` is the configuration stelleri last applied, used to
  /// remove only networks stelleri installed; networks added by anyone
  /// else in wpa_supplicant are left alone. Fails, changing nothing in
  /// wpa_supplicant, when networks are configured but no
  /// wpa_supplicant answers for the interface: stelleri does not start
  /// wpa_supplicant itself yet (see cmake/WpaSupplicant.cmake).
  Result<> applyWireless(const std::string& interface,
    const WirelessConfig& config,
    const WirelessConfig& previous);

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
  /// verbatim. Resolved PEM credentials are referenced as
  /// blob://<blobPrefix>-ca etc.; PEM without a blob prefix is an
  /// error (the blobs must be SET first, see wpaCredentialBlobs).
  /// Fails on an inconsistent network (missing passphrase,
  /// EAP fields on a non-enterprise network, bad BSSID, ...).
  Result<std::vector<std::pair<std::string, std::string>>> wpaNetworkFields(
    const WirelessNetwork& network,
    const std::string& interfaceMode = "",
    const std::string& blobPrefix = "");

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
    bool privacy,
    const std::vector<std::uint8_t>& rsnIe,
    const std::vector<std::uint8_t>& wpaIe);

  /// IEEE channel number for a center frequency in MHz (0 = unknown).
  std::uint32_t channelForFrequency(std::uint32_t frequencyMhz);

  /// openconfig-wifi-types OPERATING_FREQUENCY suffix for a frequency
  /// (empty = unknown band).
  std::string operatingFrequencyFor(std::uint32_t frequencyMhz);

  /// Parse the net.wlan.devices sysctl value (whitespace-separated
  /// parent device names, e.g. "iwlwifi0 ath0"). Pure; duplicates
  /// and empty fields are dropped, order is kept.
  std::vector<std::string> parseWlanDevices(const std::string& value);

  /// Driver name of a parent device: its alphabetic prefix
  /// ("iwlwifi0" -> "iwlwifi"). Pure.
  std::string wirelessDriverName(const std::string& device);

  /// Named capabilities / supported modes decoded from a
  /// dc_drivercaps word, and named ciphers from dc_cryptocaps.
  /// Only bits stelleri names are returned; the raw word is
  /// reported alongside in WirelessRadioState. Pure.
  std::vector<std::string> wirelessSupportedModes(std::uint32_t driverCaps);
  std::vector<std::string> wirelessCapabilities(std::uint32_t driverCaps);
  std::vector<std::string> wirelessCryptoCapabilities(
    std::uint32_t cryptoCaps);

  /// Quote a value the way wpa_supplicant's config parser expects for
  /// string fields: double quotes, backslash-escaping quotes,
  /// backslashes and control characters. SSIDs/passwords with bytes
  /// that cannot survive the control socket are rejected by
  /// wpaNetworkFields before this is called.
  std::string wpaQuote(const std::string& value);

} // namespace stelleri::kernel
