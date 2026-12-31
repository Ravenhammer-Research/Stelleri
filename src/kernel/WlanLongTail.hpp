#pragma once

#include "core/Error.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri::kernel {

/// The wlan cloned-interface long tail: every ifconfig(8) IEEE
/// 802.11 parameter that stelleri-wireless did not already model
/// (ampdu/amsdu/ht/wme/mesh/tdma/wep/mac-ACL/...), as one value
/// object applied/read through SIOCS80211/SIOCG80211
/// (net80211/ieee80211_ioctl.h). Deliberately separate from
/// Wireless.hpp/Wireless.cpp: the plugin translates the
/// stelleri-wireless long-tail container to/from this struct.
///
/// Already modeled elsewhere, deliberately absent here: SSID and
/// desired networks, roaming mode, power-save on/off, background
/// scan on/off, country/regdomain/location/ecm (parent radio),
/// VAP clone mode/parent/MAC/BSSID/beacons, hostapd/wpa_supplicant
/// fields, scan/WPS/DPP actions. Supplicant-owned key state
/// (WPAKEY/DELKEY/MLME authorize, privacy/drop-unencrypted/
/// countermeasures, MFP) is also absent: wpa_supplicant/hostapd
/// own it and a second writer would fight them; mac:kick is the
/// one MLME action exposed, as an explicit function below.
///
/// Absent optional = leave the kernel setting alone on apply and
/// not reported on read. There is no unset for most of these
/// ioctls, so removing a YANG leaf does not revert the kernel;
/// the YANG descriptions say so per container.
struct WlanLongTailConfig {
    // A-MPDU / A-MSDU aggregation (802.11n). tx/rx are the two
    // direction bits of IEEE80211_IOC_AMPDU / _AMSDU (1=tx, 2=rx);
    // both must be present to apply (a partial pair would have to
    // read-modify-write, which apply does not do silently).
    std::optional<bool> ampduTx;
    std::optional<bool> ampduRx;
    /// Minimum MPDU start spacing, microseconds: one of
    /// 0, 0.25, 0.5, 1, 2, 4, 8, 16 (IEEE80211_IOC_AMPDU_DENSITY
    /// codes 0..7).
    std::optional<double> ampduDensityUs;
    /// Receive A-MPDU length limit, bytes: 8192/16384/32768/65536
    /// (IEEE80211_IOC_AMPDU_LIMIT codes 0..3).
    std::optional<std::uint32_t> ampduLimitBytes;
    std::optional<bool> amsduTx;
    std::optional<bool> amsduRx;
    /// A-MSDU length limit, bytes: 3839 or 7935
    /// (IEEE80211_IOC_AMSDU_LIMIT, raw byte value).
    std::optional<std::uint32_t> amsduLimitBytes;

    // HT/VHT configuration.
    /// off / ht20 / ht40 (IEEE80211_IOC_HTCONF 0/1/3; ht40
    /// implies ht20, there is no ht40-only value).
    std::optional<std::string> htConf;
    /// VHT feature bits (IEEE80211_IOC_VHTCONF, IEEE80211_FVHT_*):
    /// each present leaf sets/clears its bit, absent leaves keep
    /// the kernel bit (read-modify-write, the only honest way to
    /// apply a partial bitmask).
    std::optional<bool> vht;
    std::optional<bool> vht40;
    std::optional<bool> vht80;
    std::optional<bool> vht160;
    std::optional<bool> vht80p80;
    std::optional<bool> vhtStbcTx;
    std::optional<bool> vhtStbcRx;
    std::optional<bool> htCompat;   // IEEE80211_IOC_HTCOMPAT
    std::optional<bool> shortGi;    // IEEE80211_IOC_SHORTGI
    std::optional<bool> rifs;       // IEEE80211_IOC_RIFS
    std::optional<bool> greenfield; // IEEE80211_IOC_GREENFIELD
    std::optional<bool> stbc;       // IEEE80211_IOC_STBC
    std::optional<bool> ldpc;       // IEEE80211_IOC_LDPC
    std::optional<bool> uapsd;      // IEEE80211_IOC_UAPSD
    /// off / static / dynamic (IEEE80211_IOC_SMPS,
    /// IEEE80211_HTCAP_SMPS_* values).
    std::optional<std::string> smps;
    /// off / rts (IEEE80211_IOC_HTPROTMODE).
    std::optional<std::string> htProtMode;
    /// off / cts / rtscts (IEEE80211_IOC_PROTMODE, 802.11g).
    std::optional<std::string> protMode;
    std::optional<bool> pureG; // IEEE80211_IOC_PUREG
    std::optional<bool> pureN; // IEEE80211_IOC_PUREN

    // AP / station behaviour booleans.
    std::optional<bool> apBridge;      // IEEE80211_IOC_APBRIDGE
    std::optional<bool> hideSsid;      // IEEE80211_IOC_HIDESSID
    std::optional<bool> inactivity;    // IEEE80211_IOC_INACTIVITY
    std::optional<bool> tsn;           // IEEE80211_IOC_TSN
    std::optional<bool> dwds;          // IEEE80211_IOC_DWDS
    std::optional<bool> burst;         // IEEE80211_IOC_BURST
    std::optional<bool> fastFrames;    // IEEE80211_IOC_FF
    std::optional<bool> dynamicTurbo;  // IEEE80211_IOC_TURBOP
    std::optional<bool> dfs;           // IEEE80211_IOC_DFS
    std::optional<bool> dotd;          // IEEE80211_IOC_DOTD (802.11d)
    std::optional<bool> doth;          // IEEE80211_IOC_DOTH (802.11h)
    std::optional<bool> wps;           // IEEE80211_IOC_WPS
    std::optional<bool> quiet;         // IEEE80211_IOC_QUIET

    /// none / open / shared / 8021x / wpa
    /// (IEEE80211_IOC_AUTHMODE, IEEE80211_AUTH_*).
    std::optional<std::string> authMode;
    /// Station name (IEEE80211_IOC_STATIONNAME, <= 32 bytes).
    std::optional<std::string> stationName;
    /// Desired channel (IEEE80211_IOC_CURCHAN): resolved against
    /// the kernel channel table (IEEE80211_IOC_CHANINFO) by
    /// frequency, or by IEEE channel number when frequency is 0.
    /// widthMhz 0 = any width the table offers for that channel;
    /// mode is the ifconfig channel attribute vocabulary
    /// (a/b/g/n/vht/turbo/sturbo/half/quarter), empty = any.
    /// A channel the radio does not offer is an apply error
    /// naming it, never a silent nearest match.
    struct DesiredChannel {
        std::uint32_t frequencyMhz{0};
        std::uint32_t channel{0};
        std::uint32_t widthMhz{0}; // 0, 5, 10, 20, 40, 80, 160
        std::string mode;
        bool operator==(const DesiredChannel&) const = default;
    };
    std::optional<DesiredChannel> desiredChannel;
    /// Active scan channel list (IEEE80211_IOC_CHANLIST bit
    /// vector of IEEE channel numbers 1..255). Empty vector is
    /// an error (it would disable scanning entirely); absent
    /// leaves the kernel list alone.
    std::optional<std::vector<std::uint32_t>> chanList;

    // Timers / thresholds (units in the field names).
    std::optional<std::uint32_t> beaconIntervalTu;   // IOC_BEACON_INTERVAL
    std::optional<std::uint32_t> dtimPeriod;         // 1..15
    std::optional<std::uint32_t> bmissThreshold;     // 1..255
    std::optional<std::uint32_t> bgscanIdleMs;       // >= 100
    std::optional<std::uint32_t> bgscanIntervalSec;  // >= 15
    std::optional<std::uint32_t> scanValidSec;       // >= 10
    std::optional<std::uint32_t> fragThresholdBytes; // 256..2346
    std::optional<std::uint32_t> rtsThresholdBytes;  // 1..2346
    std::optional<std::uint32_t> powersaveSleepTu;   // IOC_POWERSAVESLEEP
    std::optional<std::uint32_t> quietPeriod;        // beacon intervals
    std::optional<std::uint32_t> quietCount;         // TBTTs, != 0
    std::optional<std::uint32_t> quietOffsetTu;
    std::optional<std::uint32_t> quietDurationTu;
    /// Transmit power cap for this VAP, dBm in 0.5 steps
    /// (IEEE80211_IOC_TXPOWER, half-dBm units). Distinct from
    /// the parent-radio tx-power-max (IOC_TXPOWMAX).
    std::optional<double> txPowerDbm;

    /// Per-phy-mode transmit parameters (IEEE80211_IOC_TXPARAMS,
    /// ieee80211_txparams_req): fixed rates in Mb/s in 0.5 steps
    /// (0 = automatic), MCS rates as mcsIndex instead of a rate.
    /// mode is the IEEE80211_MODE_* name (11a/11b/11g/11na/11ng/
    /// turboA/turboG/sturbo/half/quarter/11ac/11acg). Applying
    /// reads the current table, replaces the listed modes'
    /// listed fields, and writes the whole table back, so modes
    /// and fields not listed keep their kernel values.
    struct TxParams {
        std::string mode;
        std::optional<double> unicastRateMbps;
        std::optional<std::uint32_t> unicastMcs;
        std::optional<double> multicastRateMbps;
        std::optional<double> managementRateMbps;
        std::optional<std::uint32_t> maxRetry; // 0..255
        bool operator==(const TxParams&) const = default;
    };
    std::vector<TxParams> txParams;
    /// Per-phy-mode roaming thresholds (IEEE80211_IOC_ROAM,
    /// ieee80211_roamparams_req), same read-modify-write shape.
    /// rssiDbm in 0.5 steps; rateMbps in 0.5 steps or rateMcs.
    struct RoamParams {
        std::string mode;
        std::optional<double> rssiDbm;
        std::optional<double> rateMbps;
        std::optional<std::uint32_t> rateMcs;
        bool operator==(const RoamParams&) const = default;
    };
    std::vector<RoamParams> roamParams;

    // WEP (legacy; modeled because ifconfig exposes it and some
    // IBSS/TSN setups still need it, not encouraged).
    /// off / on / mixed (IEEE80211_IOC_WEP).
    std::optional<std::string> wepMode;
    /// Default transmit key index, 1-based as in ifconfig
    /// (IEEE80211_IOC_WEPTXKEY is 0-based; 0 here clears to
    /// IEEE80211_KEYIX_NONE).
    std::optional<std::uint32_t> wepTxKey;
    struct WepKey {
        std::uint32_t index{1}; // 1-based
        /// Raw key bytes, 5 or 13 (40/104-bit). Empty clears
        /// the key slot (length 0, as ifconfig wepkey -).
        std::string key;
        bool operator==(const WepKey&) const = default;
    };
    std::vector<WepKey> wepKeys;

    // WME/WMM (IEEE80211_IOC_WME + per-AC parameters).
    std::optional<bool> wme;
    struct WmeAc {
        std::string ac; // BE / BK / VI / VO
        // Self (channel) parameters.
        std::optional<bool> ackPolicy; // IOC_WME_ACKPOLICY
        std::optional<bool> acm;       // IOC_WME_ACM (read-only on sta)
        std::optional<std::uint32_t> aifs;
        std::optional<std::uint32_t> cwMinLog2;
        std::optional<std::uint32_t> cwMaxLog2;
        std::optional<std::uint32_t> txopLimitMs;
        // BSS parameters advertised to stations (hostap only;
        // IEEE80211_WMEPARAM_BSS flag in i_len).
        std::optional<std::uint32_t> bssAifs;
        std::optional<std::uint32_t> bssCwMinLog2;
        std::optional<std::uint32_t> bssCwMaxLog2;
        std::optional<std::uint32_t> bssTxopLimitMs;
        bool operator==(const WmeAc&) const = default;
    };
    std::vector<WmeAc> wmeAcs;

    // MAC ACL (wlan_acl(4), IEEE80211_IOC_MACCMD/ADDMAC/DELMAC).
    /// open / allow / deny / radius / detach. flush is an
    /// action, not a policy: see flushWlanMacAcl().
    std::optional<std::string> macAclPolicy;
    /// Complete desired ACL database. Applying reconciles:
    /// entries in the kernel but not here are deleted, entries
    /// here but not in the kernel are added (list read via
    /// MACCMD_LIST). Absent = database unmanaged.
    std::optional<std::vector<std::string>> macAclEntries;

    // Mesh (802.11s, MBSS VAPs).
    std::optional<std::string> meshId; // <= 32 bytes, IOC_MESH_ID
    std::optional<std::uint32_t> meshTtl;
    std::optional<bool> meshPeering; // IOC_MESH_AP
    std::optional<bool> meshForward; // IOC_MESH_FWRD
    std::optional<bool> meshGate;    // IOC_MESH_GATE
    /// Link metric / path selection protocol names, <= 11 chars
    /// (IOC_MESH_PR_METRIC / _PR_PATH; AIRTIME / HWMP today).
    std::optional<std::string> meshMetric;
    std::optional<std::string> meshPath;
    /// disabled / normal / proactive / rann
    /// (IEEE80211_IOC_HWMP_ROOTMODE).
    std::optional<std::string> hwmpRootMode;
    std::optional<std::uint32_t> hwmpMaxHops;
    std::optional<std::uint32_t> hwmpTtl;

    // TDMA (adhoc-demo VAP with TDMA properties; the vap-mode
    // enum gains tdma/ahdemo alongside this container).
    std::optional<std::uint32_t> tdmaSlot;        // 0 = master
    std::optional<std::uint32_t> tdmaSlotCount;   // 1..8
    std::optional<std::uint32_t> tdmaSlotLengthUs; // 150..65000
    std::optional<std::uint32_t> tdmaBeaconInterval; // superframes, != 0

    /// Application information elements appended to management
    /// frames (IEEE80211_IOC_APPIE): frameType is the 802.11
    /// FC0 type/subtype byte mask ifconfig passes in i_val,
    /// data the opaque IE bytes (<= IEEE80211_MAX_APPIE).
    /// Empty data removes previously configured IEs for that
    /// frame type. wpa_supplicant/hostapd use this too (WPA
    /// IE); configuring it here on a supplicant-managed VAP
    /// fights them and is the operator's explicit choice.
    struct AppIe {
        std::uint32_t frameType{0};
        std::string data;
        bool operator==(const AppIe&) const = default;
    };
    std::vector<AppIe> appIes;

    bool empty() const;
    bool operator==(const WlanLongTailConfig&) const = default;
};

/// Operational readback: same fields, best-effort per ioctl.
/// A field the driver does not support (EOPNOTSUPP/EINVAL on
/// get) stays absent, never fabricated. WEP key material is
/// never read back (the kernel zeroes it for non-root and
/// secrets do not belong in operational data); wepKeys stays
/// empty and numWepKeys reports the slot count instead.
struct WlanLongTailState {
    WlanLongTailConfig values;
    std::optional<std::uint32_t> numWepKeys; // IOC_NUMWEPKEYS
    /// Current channel as the kernel reports it
    /// (IEEE80211_IOC_CURCHAN), when it differs from desired.
    std::optional<WlanLongTailConfig::DesiredChannel> currentChannel;
    /// Mesh routing table (IOC_MESH_RTCMD list), when readable.
    struct MeshRoute {
        std::string destination;
        std::string nextHop;
        std::uint32_t hops{0};
        std::uint32_t metric{0};
        std::uint32_t lifetimeSec{0};
        bool valid{false};
        bool gate{false};
        bool proxy{false};
        bool operator==(const MeshRoute&) const = default;
    };
    std::vector<MeshRoute> meshRoutes;
};

/// Pure validation: ranges, enum vocabularies, pair rules
/// (ampdu tx/rx together), duplicates. No I/O.
Result<> validateWlanLongTail(const WlanLongTailConfig& config);

/// One planned ioctl, for tests and for the plugin's error
/// messages. `type` is the IEEE80211_IOC_* number, `value` the
/// i_val, `length` the i_len, `data` the i_data payload bytes
/// (empty when the request carries none). Channel resolution,
/// tx/roam table read-modify-write, VHT bitmask merge and MAC
/// ACL reconciliation need kernel reads and are not in the
/// plan; planWlanLongTail covers every direct scalar/string/
/// key/WME/mesh/tdma/appie request in apply order.
struct WlanIoctlOp {
    std::uint16_t type{0};
    std::int16_t value{0};
    std::uint16_t length{0};
    std::string data;
    std::string description;
    bool operator==(const WlanIoctlOp&) const = default;
};
Result<std::vector<WlanIoctlOp>> planWlanLongTail(
    const WlanLongTailConfig& config);

/// Apply the complete desired long-tail config to one VAP.
/// Validates first (nothing is touched on a validation error);
/// then applies in plan order plus the read-modify-write
/// pieces. A kernel rejection (unsupported on this driver,
/// wrong VAP mode) fails naming the leaf; earlier ioctls in
/// the same apply are not rolled back (net80211 has no
/// transaction), which the plugin reports as a commit error
/// with the interface left at the partially applied state --
/// same contract as the rest of applyWireless.
Result<> applyWlanLongTail(const std::string& interface,
    const WlanLongTailConfig& config);

/// Best-effort operational readback (see WlanLongTailState).
/// Errors only when the interface does not answer net80211
/// ioctls at all.
Result<WlanLongTailState> readWlanLongTail(const std::string& interface);

/// mac:kick -- deauthenticate one station (IEEE80211_IOC_MLME,
/// MLME_DEAUTH / REASON_AUTH_EXPIRE). An action, not config.
Result<> kickWlanStation(const std::string& interface,
    const std::string& macAddress);
/// mac:flush -- empty the MAC ACL database (MACCMD_FLUSH).
Result<> flushWlanMacAcl(const std::string& interface);
/// Mesh routing-table flush (MESH_RTCMD_FLUSH).
Result<> flushWlanMeshRoutes(const std::string& interface);

/// Pure encoders/decoders (unit tested, no I/O).
std::optional<std::uint32_t> ampduDensityCode(double densityUs);
std::optional<double> ampduDensityUs(std::uint32_t code);
std::optional<std::uint32_t> ampduLimitCode(std::uint32_t bytes);
std::optional<std::uint32_t> ampduLimitBytes(std::uint32_t code);
/// IEEE80211_MODE_* index for a mode name, -1 when unknown.
int wlanPhyModeIndex(const std::string& mode);
std::string wlanPhyModeName(int index);
/// WME AC index (BE=0 BK=1 VI=2 VO=3, WME_AC_*), -1 unknown.
int wlanWmeAcIndex(const std::string& ac);
/// Chanlist bit vector (32 bytes, setbit numbering) for a
/// channel list; inverse decoder for readback.
Result<std::array<std::uint8_t, 32>> encodeChanList(
    const std::vector<std::uint32_t>& channels);
std::vector<std::uint32_t> decodeChanList(
    const std::array<std::uint8_t, 32>& bits);

} // namespace stelleri::kernel
