#include "kernel/WlanLongTail.hpp"

#include "kernel/UniqueFd.hpp"

#include <cerrno>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <net/if.h>
#include <net80211/ieee80211_ioctl.h>

// net80211/ieee80211_var.h defines these but is kernel-internal on
// FreeBSD 16 (pulls in lock/callout/ticks types that do not exist in
// userland). Guarded so a future userland-safe header wins.
#ifndef IEEE80211_FVHT_VHT
#define IEEE80211_FVHT_VHT 0x000000001
#define IEEE80211_FVHT_USEVHT40 0x000000002
#define IEEE80211_FVHT_USEVHT80 0x000000004
#define IEEE80211_FVHT_USEVHT80P80 0x000000008
#define IEEE80211_FVHT_USEVHT160 0x000000010
#define IEEE80211_FVHT_STBC_TX 0x00000020
#define IEEE80211_FVHT_STBC_RX 0x00000040
#endif
#include <set>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

namespace stelleri::kernel {
namespace {

Error errnoError(const std::string& what, int errorNumber = errno)
{
    return Error{what + ": " + std::strerror(errorNumber), errorNumber};
}

Result<ieee80211req> request(const std::string& interface, std::uint16_t type,
    bool set, std::int16_t value = 0, void* data = nullptr,
    std::uint16_t length = 0)
{
    if (interface.empty() || interface.size() >= IFNAMSIZ) {
        return fail("invalid interface name '" + interface + "'", EINVAL);
    }
    UniqueFd socket(::socket(AF_LOCAL, SOCK_DGRAM, 0));
    if (!socket) {
        return std::unexpected(errnoError("cannot open socket"));
    }
    ieee80211req req{};
    std::strncpy(req.i_name, interface.c_str(), IFNAMSIZ - 1);
    req.i_type = type;
    req.i_val = value;
    req.i_len = length;
    req.i_data = data;
    if (::ioctl(socket.get(), set ? SIOCS80211 : SIOCG80211, &req) != 0) {
        return std::unexpected(errnoError(
            std::string(set ? "SIOCS80211" : "SIOCG80211") + " type "
            + std::to_string(type) + " on " + interface));
    }
    return req;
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
        if (end == part.c_str() || *end != '\0' || value < 0 || value > 255
            || (i < 5 && text[static_cast<std::size_t>(i) * 3 + 2] != ':')) {
            return false;
        }
        mac[static_cast<std::size_t>(i)] = static_cast<std::uint8_t>(value);
    }
    return true;
}

std::string formatMac(const std::uint8_t* mac)
{
    char buffer[18] = {};
    std::snprintf(buffer, sizeof(buffer), "%02x:%02x:%02x:%02x:%02x:%02x",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buffer;
}

bool halfStep(double value)
{
    return std::isfinite(value) && std::abs(value * 2 - std::round(value * 2)) < 1e-9;
}

template <typename T>
Result<> rangeCheck(const std::optional<T>& value, T low, T high,
    const char* leaf)
{
    if (value && (*value < low || *value > high)) {
        return fail(std::string("wlan long-tail ") + leaf + " value "
            + std::to_string(*value) + " is outside "
            + std::to_string(low) + ".." + std::to_string(high));
    }
    return {};
}

Result<> enumCheck(const std::optional<std::string>& value,
    std::initializer_list<const char*> allowed, const char* leaf)
{
    if (!value) {
        return {};
    }
    for (const char* candidate : allowed) {
        if (*value == candidate) {
            return {};
        }
    }
    std::string list;
    for (const char* candidate : allowed) {
        list += list.empty() ? "" : "/";
        list += candidate;
    }
    return fail(std::string("wlan long-tail ") + leaf + " '" + *value
        + "' is not one of " + list);
}

} // namespace

bool WlanLongTailConfig::empty() const
{
    return *this == WlanLongTailConfig{};
}

std::optional<std::uint32_t> ampduDensityCode(double densityUs)
{
    static constexpr double kValues[] = {0, 0.25, 0.5, 1, 2, 4, 8, 16};
    for (std::uint32_t i = 0; i < 8; ++i) {
        if (std::abs(densityUs - kValues[i]) < 1e-9) {
            return i;
        }
    }
    return std::nullopt;
}

std::optional<double> ampduDensityUs(std::uint32_t code)
{
    static constexpr double kValues[] = {0, 0.25, 0.5, 1, 2, 4, 8, 16};
    if (code > 7) {
        return std::nullopt;
    }
    return kValues[code];
}

std::optional<std::uint32_t> ampduLimitCode(std::uint32_t bytes)
{
    switch (bytes) {
    case 8192: return 0;
    case 16384: return 1;
    case 32768: return 2;
    case 65536: return 3;
    default: return std::nullopt;
    }
}

std::optional<std::uint32_t> ampduLimitBytes(std::uint32_t code)
{
    if (code > 3) {
        return std::nullopt;
    }
    return 8192u << code;
}

int wlanPhyModeIndex(const std::string& mode)
{
    static constexpr const char* kNames[] = {"auto", "11a", "11b", "11g",
        "fh", "turboA", "turboG", "sturbo", "11na", "11ng", "half",
        "quarter", "11acg", "11ac"};
    for (int i = 0; i < static_cast<int>(IEEE80211_MODE_MAX); ++i) {
        if (mode == kNames[i]) {
            return i;
        }
    }
    return -1;
}

std::string wlanPhyModeName(int index)
{
    static constexpr const char* kNames[] = {"auto", "11a", "11b", "11g",
        "fh", "turboA", "turboG", "sturbo", "11na", "11ng", "half",
        "quarter", "11acg", "11ac"};
    if (index < 0 || index >= static_cast<int>(IEEE80211_MODE_MAX)) {
        return {};
    }
    return kNames[index];
}

int wlanWmeAcIndex(const std::string& ac)
{
    if (ac == "BE") return WME_AC_BE;
    if (ac == "BK") return WME_AC_BK;
    if (ac == "VI") return WME_AC_VI;
    if (ac == "VO") return WME_AC_VO;
    return -1;
}

Result<std::array<std::uint8_t, 32>> encodeChanList(
    const std::vector<std::uint32_t>& channels)
{
    std::array<std::uint8_t, 32> bits{};
    for (const std::uint32_t channel : channels) {
        if (channel < 1 || channel > 255) {
            return fail("wlan long-tail chan-list channel "
                + std::to_string(channel) + " is outside 1..255");
        }
        // setbit(3) numbering, as ifconfig chanlist uses.
        bits[channel / 8] |= static_cast<std::uint8_t>(1u << (channel % 8));
    }
    return bits;
}

std::vector<std::uint32_t> decodeChanList(
    const std::array<std::uint8_t, 32>& bits)
{
    std::vector<std::uint32_t> channels;
    for (std::uint32_t channel = 1; channel <= 255; ++channel) {
        if ((bits[channel / 8] & (1u << (channel % 8))) != 0) {
            channels.push_back(channel);
        }
    }
    return channels;
}

Result<> validateWlanLongTail(const WlanLongTailConfig& config)
{
    if (config.ampduTx.has_value() != config.ampduRx.has_value()) {
        return fail("wlan long-tail ampdu-tx and ampdu-rx must be "
                    "configured together (one ioctl carries both bits)");
    }
    if (config.amsduTx.has_value() != config.amsduRx.has_value()) {
        return fail("wlan long-tail amsdu-tx and amsdu-rx must be "
                    "configured together (one ioctl carries both bits)");
    }
    if (config.ampduDensityUs && !ampduDensityCode(*config.ampduDensityUs)) {
        return fail("wlan long-tail ampdu-density must be one of "
                    "0/0.25/0.5/1/2/4/8/16 microseconds");
    }
    if (config.ampduLimitBytes && !ampduLimitCode(*config.ampduLimitBytes)) {
        return fail("wlan long-tail ampdu-limit must be one of "
                    "8192/16384/32768/65536 bytes");
    }
    if (config.amsduLimitBytes && *config.amsduLimitBytes != 3839
        && *config.amsduLimitBytes != 7935) {
        return fail("wlan long-tail amsdu-limit must be 3839 or 7935 bytes");
    }
    for (auto res : {enumCheck(config.htConf, {"off", "ht20", "ht40"}, "ht-conf"),
             enumCheck(config.smps, {"off", "static", "dynamic"}, "smps"),
             enumCheck(config.htProtMode, {"off", "rts"}, "ht-prot-mode"),
             enumCheck(config.protMode, {"off", "cts", "rtscts"}, "prot-mode"),
             enumCheck(config.authMode,
                 {"none", "open", "shared", "8021x", "wpa"}, "auth-mode"),
             enumCheck(config.wepMode, {"off", "on", "mixed"}, "wep-mode"),
             enumCheck(config.macAclPolicy,
                 {"open", "allow", "deny", "radius", "detach"},
                 "mac-acl-policy"),
             enumCheck(config.hwmpRootMode,
                 {"disabled", "normal", "proactive", "rann"},
                 "hwmp-root-mode")}) {
        if (!res) {
            return res;
        }
    }
    if (config.stationName && config.stationName->size() > 32) {
        return fail("wlan long-tail station-name exceeds 32 bytes");
    }
    if (config.desiredChannel) {
        const auto& channel = *config.desiredChannel;
        if (channel.frequencyMhz == 0 && channel.channel == 0) {
            return fail("wlan long-tail desired-channel needs a "
                        "frequency or a channel number");
        }
        if (channel.channel > 255) {
            return fail("wlan long-tail desired-channel channel exceeds 255");
        }
        bool widthOk = false;
        for (const std::uint32_t width : {0u, 5u, 10u, 20u, 40u, 80u, 160u}) {
            widthOk = widthOk || channel.widthMhz == width;
        }
        if (!widthOk) {
            return fail("wlan long-tail desired-channel width must be "
                        "one of 5/10/20/40/80/160 MHz");
        }
        if (!channel.mode.empty()) {
            if (auto res = enumCheck(channel.mode,
                    {"a", "b", "g", "n", "vht", "turbo", "sturbo", "half",
                        "quarter"},
                    "desired-channel mode");
                !res) {
                return res;
            }
        }
    }
    if (config.chanList) {
        if (config.chanList->empty()) {
            return fail("wlan long-tail chan-list must not be empty "
                        "(it would disable scanning)");
        }
        if (auto bits = encodeChanList(*config.chanList); !bits) {
            return std::unexpected(bits.error());
        }
        std::set<std::uint32_t> seen;
        for (const std::uint32_t channel : *config.chanList) {
            if (!seen.insert(channel).second) {
                return fail("wlan long-tail chan-list repeats channel "
                    + std::to_string(channel));
            }
        }
    }
    for (auto res : {rangeCheck(config.dtimPeriod, 1u, 15u, "dtim-period"),
             rangeCheck(config.bmissThreshold, 1u, 255u, "bmiss-threshold"),
             rangeCheck(config.bgscanIdleMs, 100u, 65535u, "bgscan-idle"),
             rangeCheck(config.bgscanIntervalSec, 15u, 65535u,
                 "bgscan-interval"),
             rangeCheck(config.scanValidSec, 10u, 65535u, "scan-valid"),
             rangeCheck(config.fragThresholdBytes, 256u, 2346u,
                 "frag-threshold"),
             rangeCheck(config.rtsThresholdBytes, 1u, 2346u, "rts-threshold"),
             rangeCheck(config.beaconIntervalTu, 1u, 65535u,
                 "beacon-interval"),
             rangeCheck(config.powersaveSleepTu, 0u, 65535u,
                 "powersave-sleep"),
             rangeCheck(config.wepTxKey, 0u, 16u, "wep-tx-key"),
             rangeCheck(config.tdmaSlot, 0u, 7u, "tdma-slot"),
             rangeCheck(config.tdmaSlotCount, 1u, 8u, "tdma-slot-count"),
             rangeCheck(config.tdmaSlotLengthUs, 150u, 65000u,
                 "tdma-slot-length"),
             rangeCheck(config.tdmaBeaconInterval, 1u, 65535u,
                 "tdma-beacon-interval"),
             rangeCheck(config.meshTtl, 0u, 255u, "mesh-ttl"),
             rangeCheck(config.hwmpMaxHops, 0u, 255u, "hwmp-max-hops"),
             rangeCheck(config.hwmpTtl, 0u, 255u, "hwmp-ttl"),
             rangeCheck(config.quietPeriod, 0u, 255u, "quiet-period"),
             rangeCheck(config.quietCount, 1u, 255u, "quiet-count"),
             rangeCheck(config.quietOffsetTu, 0u, 65535u, "quiet-offset"),
             rangeCheck(config.quietDurationTu, 0u, 65535u,
                 "quiet-duration")}) {
        if (!res) {
            return res;
        }
    }
    if (config.tdmaSlot && config.tdmaSlotCount
        && *config.tdmaSlot >= *config.tdmaSlotCount) {
        return fail("wlan long-tail tdma-slot must be below tdma-slot-count");
    }
    if (config.txPowerDbm && !halfStep(*config.txPowerDbm)) {
        return fail("wlan long-tail tx-power must be in 0.5 dBm steps");
    }
    std::set<std::string> modes;
    for (const auto& params : config.txParams) {
        if (wlanPhyModeIndex(params.mode) <= 0) {
            return fail("wlan long-tail tx-params mode '" + params.mode
                + "' is not a phy mode (11a/11b/11g/11na/11ng/turboA/"
                  "turboG/sturbo/half/quarter/11acg/11ac)");
        }
        if (!modes.insert(params.mode).second) {
            return fail("wlan long-tail tx-params repeats mode " + params.mode);
        }
        for (const auto rate : {params.unicastRateMbps,
                 params.multicastRateMbps, params.managementRateMbps}) {
            if (rate && (!halfStep(*rate) || *rate < 0 || *rate > 127.5)) {
                return fail("wlan long-tail tx-params rates must be "
                            "0..127.5 Mb/s in 0.5 steps (0 = automatic)");
            }
        }
        if (params.unicastMcs && *params.unicastMcs > 127) {
            return fail("wlan long-tail tx-params unicast-mcs exceeds 127");
        }
        if (params.unicastRateMbps && params.unicastMcs) {
            return fail("wlan long-tail tx-params mode " + params.mode
                + " sets both unicast-rate and unicast-mcs");
        }
        if (auto res = rangeCheck(params.maxRetry, 0u, 255u, "max-retry");
            !res) {
            return res;
        }
    }
    modes.clear();
    for (const auto& params : config.roamParams) {
        if (wlanPhyModeIndex(params.mode) <= 0) {
            return fail("wlan long-tail roam-params mode '" + params.mode
                + "' is not a phy mode");
        }
        if (!modes.insert(params.mode).second) {
            return fail("wlan long-tail roam-params repeats mode "
                + params.mode);
        }
        if (params.rssiDbm
            && (!halfStep(*params.rssiDbm) || *params.rssiDbm < -63.5
                || *params.rssiDbm > 63.5)) {
            return fail("wlan long-tail roam-params rssi must be "
                        "-63.5..63.5 dBm in 0.5 steps");
        }
        if (params.rateMbps
            && (!halfStep(*params.rateMbps) || *params.rateMbps < 0
                || *params.rateMbps > 127.5)) {
            return fail("wlan long-tail roam-params rate must be "
                        "0..127.5 Mb/s in 0.5 steps");
        }
        if (params.rateMcs && *params.rateMcs > 127) {
            return fail("wlan long-tail roam-params rate-mcs exceeds 127");
        }
        if (params.rateMbps && params.rateMcs) {
            return fail("wlan long-tail roam-params mode " + params.mode
                + " sets both rate and rate-mcs");
        }
    }
    std::set<std::uint32_t> keyIndexes;
    for (const auto& key : config.wepKeys) {
        if (key.index < 1 || key.index > 16) {
            return fail("wlan long-tail wep-key index must be 1..16");
        }
        if (!keyIndexes.insert(key.index).second) {
            return fail("wlan long-tail wep-key repeats index "
                + std::to_string(key.index));
        }
        if (!key.key.empty() && key.key.size() != 5 && key.key.size() != 13) {
            return fail("wlan long-tail wep-key " + std::to_string(key.index)
                + " must be 5 or 13 bytes (40/104-bit), or empty to clear");
        }
    }
    std::set<std::string> acs;
    for (const auto& ac : config.wmeAcs) {
        if (wlanWmeAcIndex(ac.ac) < 0) {
            return fail("wlan long-tail wme ac '" + ac.ac
                + "' is not one of BE/BK/VI/VO");
        }
        if (!acs.insert(ac.ac).second) {
            return fail("wlan long-tail wme repeats ac " + ac.ac);
        }
        for (auto res : {rangeCheck(ac.aifs, 0u, 255u, "wme aifs"),
                 rangeCheck(ac.cwMinLog2, 0u, 15u, "wme cwmin"),
                 rangeCheck(ac.cwMaxLog2, 0u, 15u, "wme cwmax"),
                 rangeCheck(ac.txopLimitMs, 0u, 65535u, "wme txop-limit"),
                 rangeCheck(ac.bssAifs, 0u, 255u, "wme bss-aifs"),
                 rangeCheck(ac.bssCwMinLog2, 0u, 15u, "wme bss-cwmin"),
                 rangeCheck(ac.bssCwMaxLog2, 0u, 15u, "wme bss-cwmax"),
                 rangeCheck(ac.bssTxopLimitMs, 0u, 65535u,
                     "wme bss-txop-limit")}) {
            if (!res) {
                return res;
            }
        }
        if (ac.cwMinLog2 && ac.cwMaxLog2 && *ac.cwMinLog2 > *ac.cwMaxLog2) {
            return fail("wlan long-tail wme ac " + ac.ac
                + " cwmin exceeds cwmax");
        }
    }
    if (config.macAclEntries) {
        std::set<std::string> seen;
        for (const std::string& entry : *config.macAclEntries) {
            std::array<std::uint8_t, 6> mac{};
            if (!parseMac(entry, mac)) {
                return fail("wlan long-tail mac-acl entry '" + entry
                    + "' is not a MAC address");
            }
            if (!seen.insert(entry).second) {
                return fail("wlan long-tail mac-acl repeats entry " + entry);
            }
        }
    }
    if (config.meshId && config.meshId->size() > 32) {
        return fail("wlan long-tail mesh-id exceeds 32 bytes");
    }
    for (const auto& proto : {config.meshMetric, config.meshPath}) {
        if (proto && (proto->empty() || proto->size() > 11)) {
            return fail("wlan long-tail mesh protocol names are 1..11 "
                        "characters (AIRTIME/HWMP)");
        }
    }
    std::set<std::uint32_t> frameTypes;
    for (const auto& ie : config.appIes) {
        if (ie.frameType > 255) {
            return fail("wlan long-tail app-ie frame-type exceeds 255");
        }
        if (!frameTypes.insert(ie.frameType).second) {
            return fail("wlan long-tail app-ie repeats frame-type "
                + std::to_string(ie.frameType));
        }
        if (ie.data.size() > IEEE80211_MAX_APPIE) {
            return fail("wlan long-tail app-ie data exceeds "
                + std::to_string(IEEE80211_MAX_APPIE) + " bytes");
        }
    }
    return {};
}

Result<std::vector<WlanIoctlOp>> planWlanLongTail(
    const WlanLongTailConfig& config)
{
    if (auto valid = validateWlanLongTail(config); !valid) {
        return std::unexpected(valid.error());
    }
    std::vector<WlanIoctlOp> ops;
    const auto scalar = [&ops](std::uint16_t type, std::int32_t value,
                            const char* leaf) {
        ops.push_back(WlanIoctlOp{type, static_cast<std::int16_t>(value), 0,
            {}, leaf});
    };
    const auto boolean = [&scalar](std::uint16_t type,
                             const std::optional<bool>& value,
                             const char* leaf) {
        if (value) {
            scalar(type, *value ? 1 : 0, leaf);
        }
    };
    const auto number = [&scalar](std::uint16_t type,
                            const std::optional<std::uint32_t>& value,
                            const char* leaf) {
        if (value) {
            scalar(type, static_cast<std::int32_t>(*value), leaf);
        }
    };
    const auto text = [&ops](std::uint16_t type, const std::string& value,
                          const char* leaf) {
        ops.push_back(WlanIoctlOp{type, 0,
            static_cast<std::uint16_t>(value.size()), value, leaf});
    };

    if (config.ampduTx) {
        scalar(IEEE80211_IOC_AMPDU,
            (*config.ampduTx ? 1 : 0) | (*config.ampduRx ? 2 : 0),
            "ampdu-tx/ampdu-rx");
    }
    if (config.ampduDensityUs) {
        scalar(IEEE80211_IOC_AMPDU_DENSITY,
            static_cast<std::int32_t>(*ampduDensityCode(*config.ampduDensityUs)),
            "ampdu-density");
    }
    if (config.ampduLimitBytes) {
        scalar(IEEE80211_IOC_AMPDU_LIMIT,
            static_cast<std::int32_t>(*ampduLimitCode(*config.ampduLimitBytes)),
            "ampdu-limit");
    }
    if (config.amsduTx) {
        scalar(IEEE80211_IOC_AMSDU,
            (*config.amsduTx ? 1 : 0) | (*config.amsduRx ? 2 : 0),
            "amsdu-tx/amsdu-rx");
    }
    number(IEEE80211_IOC_AMSDU_LIMIT, config.amsduLimitBytes, "amsdu-limit");
    if (config.htConf) {
        scalar(IEEE80211_IOC_HTCONF,
            *config.htConf == "off" ? 0 : *config.htConf == "ht20" ? 1 : 3,
            "ht-conf");
    }
    boolean(IEEE80211_IOC_HTCOMPAT, config.htCompat, "ht-compat");
    boolean(IEEE80211_IOC_SHORTGI, config.shortGi, "short-gi");
    boolean(IEEE80211_IOC_RIFS, config.rifs, "rifs");
    boolean(IEEE80211_IOC_GREENFIELD, config.greenfield, "greenfield");
    boolean(IEEE80211_IOC_STBC, config.stbc, "stbc");
    boolean(IEEE80211_IOC_LDPC, config.ldpc, "ldpc");
    boolean(IEEE80211_IOC_UAPSD, config.uapsd, "uapsd");
    if (config.smps) {
        scalar(IEEE80211_IOC_SMPS,
            *config.smps == "off" ? IEEE80211_HTCAP_SMPS_OFF
                : *config.smps == "static" ? IEEE80211_HTCAP_SMPS_ENA
                                           : IEEE80211_HTCAP_SMPS_DYNAMIC,
            "smps");
    }
    if (config.htProtMode) {
        scalar(IEEE80211_IOC_HTPROTMODE,
            *config.htProtMode == "off" ? IEEE80211_PROTMODE_OFF
                                        : IEEE80211_PROTMODE_RTSCTS,
            "ht-prot-mode");
    }
    if (config.protMode) {
        scalar(IEEE80211_IOC_PROTMODE,
            *config.protMode == "off" ? IEEE80211_PROTMODE_OFF
                : *config.protMode == "cts" ? IEEE80211_PROTMODE_CTS
                                            : IEEE80211_PROTMODE_RTSCTS,
            "prot-mode");
    }
    boolean(IEEE80211_IOC_PUREG, config.pureG, "pure-g");
    boolean(IEEE80211_IOC_PUREN, config.pureN, "pure-n");
    boolean(IEEE80211_IOC_APBRIDGE, config.apBridge, "ap-bridge");
    boolean(IEEE80211_IOC_HIDESSID, config.hideSsid, "hide-ssid");
    boolean(IEEE80211_IOC_INACTIVITY, config.inactivity, "inactivity");
    boolean(IEEE80211_IOC_TSN, config.tsn, "tsn");
    boolean(IEEE80211_IOC_DWDS, config.dwds, "dwds");
    boolean(IEEE80211_IOC_BURST, config.burst, "burst");
    boolean(IEEE80211_IOC_FF, config.fastFrames, "fast-frames");
    boolean(IEEE80211_IOC_TURBOP, config.dynamicTurbo, "dynamic-turbo");
    boolean(IEEE80211_IOC_DFS, config.dfs, "dfs");
    boolean(IEEE80211_IOC_DOTD, config.dotd, "dotd");
    boolean(IEEE80211_IOC_DOTH, config.doth, "doth");
    boolean(IEEE80211_IOC_WPS, config.wps, "wps");
    boolean(IEEE80211_IOC_QUIET, config.quiet, "quiet");
    if (config.authMode) {
        scalar(IEEE80211_IOC_AUTHMODE,
            *config.authMode == "none" ? IEEE80211_AUTH_NONE
                : *config.authMode == "open" ? IEEE80211_AUTH_OPEN
                : *config.authMode == "shared" ? IEEE80211_AUTH_SHARED
                : *config.authMode == "8021x" ? IEEE80211_AUTH_8021X
                                              : IEEE80211_AUTH_WPA,
            "auth-mode");
    }
    if (config.stationName) {
        text(IEEE80211_IOC_STATIONNAME, *config.stationName, "station-name");
    }
    if (config.chanList) {
        auto bits = encodeChanList(*config.chanList);
        ops.push_back(WlanIoctlOp{IEEE80211_IOC_CHANLIST, 0,
            static_cast<std::uint16_t>(bits->size()),
            std::string(reinterpret_cast<const char*>(bits->data()),
                bits->size()),
            "chan-list"});
    }
    number(IEEE80211_IOC_BEACON_INTERVAL, config.beaconIntervalTu,
        "beacon-interval");
    number(IEEE80211_IOC_DTIM_PERIOD, config.dtimPeriod, "dtim-period");
    number(IEEE80211_IOC_BMISSTHRESHOLD, config.bmissThreshold,
        "bmiss-threshold");
    number(IEEE80211_IOC_BGSCAN_IDLE, config.bgscanIdleMs, "bgscan-idle");
    number(IEEE80211_IOC_BGSCAN_INTERVAL, config.bgscanIntervalSec,
        "bgscan-interval");
    number(IEEE80211_IOC_SCANVALID, config.scanValidSec, "scan-valid");
    number(IEEE80211_IOC_FRAGTHRESHOLD, config.fragThresholdBytes,
        "frag-threshold");
    number(IEEE80211_IOC_RTSTHRESHOLD, config.rtsThresholdBytes,
        "rts-threshold");
    number(IEEE80211_IOC_POWERSAVESLEEP, config.powersaveSleepTu,
        "powersave-sleep");
    number(IEEE80211_IOC_QUIET_PERIOD, config.quietPeriod, "quiet-period");
    number(IEEE80211_IOC_QUIET_COUNT, config.quietCount, "quiet-count");
    number(IEEE80211_IOC_QUIET_OFFSET, config.quietOffsetTu, "quiet-offset");
    number(IEEE80211_IOC_QUIET_DUR, config.quietDurationTu, "quiet-duration");
    if (config.txPowerDbm) {
        scalar(IEEE80211_IOC_TXPOWER,
            static_cast<std::int32_t>(std::round(*config.txPowerDbm * 2)),
            "tx-power");
    }
    if (config.wepMode) {
        scalar(IEEE80211_IOC_WEP,
            *config.wepMode == "off" ? IEEE80211_WEP_OFF
                : *config.wepMode == "on" ? IEEE80211_WEP_ON
                                          : IEEE80211_WEP_MIXED,
            "wep-mode");
    }
    for (const auto& key : config.wepKeys) {
        ops.push_back(WlanIoctlOp{IEEE80211_IOC_WEPKEY,
            static_cast<std::int16_t>(key.index - 1),
            static_cast<std::uint16_t>(key.key.size()), key.key,
            "wep-key " + std::to_string(key.index)});
    }
    if (config.wepTxKey) {
        scalar(IEEE80211_IOC_WEPTXKEY,
            *config.wepTxKey == 0 ? -1
                                  : static_cast<std::int32_t>(*config.wepTxKey - 1),
            "wep-tx-key");
    }
    boolean(IEEE80211_IOC_WME, config.wme, "wme");
    for (const auto& ac : config.wmeAcs) {
        const std::uint16_t index
            = static_cast<std::uint16_t>(wlanWmeAcIndex(ac.ac));
        const auto wmeOp = [&ops, index, &ac](std::uint16_t type,
                               std::uint32_t value, bool bss,
                               const char* leaf) {
            ops.push_back(WlanIoctlOp{type,
                static_cast<std::int16_t>(value),
                static_cast<std::uint16_t>(
                    index | (bss ? IEEE80211_WMEPARAM_BSS : 0)),
                {}, std::string("wme ") + ac.ac + " " + leaf});
        };
        if (ac.ackPolicy) {
            wmeOp(IEEE80211_IOC_WME_ACKPOLICY, *ac.ackPolicy ? 1 : 0, false,
                "ack-policy");
        }
        if (ac.acm) {
            wmeOp(IEEE80211_IOC_WME_ACM, *ac.acm ? 1 : 0, false, "acm");
        }
        if (ac.aifs) wmeOp(IEEE80211_IOC_WME_AIFS, *ac.aifs, false, "aifs");
        if (ac.cwMinLog2) {
            wmeOp(IEEE80211_IOC_WME_CWMIN, *ac.cwMinLog2, false, "cwmin");
        }
        if (ac.cwMaxLog2) {
            wmeOp(IEEE80211_IOC_WME_CWMAX, *ac.cwMaxLog2, false, "cwmax");
        }
        if (ac.txopLimitMs) {
            wmeOp(IEEE80211_IOC_WME_TXOPLIMIT, *ac.txopLimitMs, false,
                "txop-limit");
        }
        if (ac.bssAifs) {
            wmeOp(IEEE80211_IOC_WME_AIFS, *ac.bssAifs, true, "bss-aifs");
        }
        if (ac.bssCwMinLog2) {
            wmeOp(IEEE80211_IOC_WME_CWMIN, *ac.bssCwMinLog2, true,
                "bss-cwmin");
        }
        if (ac.bssCwMaxLog2) {
            wmeOp(IEEE80211_IOC_WME_CWMAX, *ac.bssCwMaxLog2, true,
                "bss-cwmax");
        }
        if (ac.bssTxopLimitMs) {
            wmeOp(IEEE80211_IOC_WME_TXOPLIMIT, *ac.bssTxopLimitMs, true,
                "bss-txop-limit");
        }
    }
    if (config.macAclPolicy) {
        scalar(IEEE80211_IOC_MACCMD,
            *config.macAclPolicy == "open" ? IEEE80211_MACCMD_POLICY_OPEN
                : *config.macAclPolicy == "allow"
                    ? IEEE80211_MACCMD_POLICY_ALLOW
                : *config.macAclPolicy == "deny"
                    ? IEEE80211_MACCMD_POLICY_DENY
                : *config.macAclPolicy == "radius"
                    ? IEEE80211_MACCMD_POLICY_RADIUS
                    : IEEE80211_MACCMD_DETACH,
            "mac-acl-policy");
    }
    if (config.meshId) {
        text(IEEE80211_IOC_MESH_ID, *config.meshId, "mesh-id");
    }
    number(IEEE80211_IOC_MESH_TTL, config.meshTtl, "mesh-ttl");
    boolean(IEEE80211_IOC_MESH_AP, config.meshPeering, "mesh-peering");
    boolean(IEEE80211_IOC_MESH_FWRD, config.meshForward, "mesh-forward");
    boolean(IEEE80211_IOC_MESH_GATE, config.meshGate, "mesh-gate");
    // Mesh protocol names: fixed 12-byte buffer, i_len 0, as
    // ifconfig sends them.
    const auto meshProto = [&ops](std::uint16_t type,
                               const std::optional<std::string>& value,
                               const char* leaf) {
        if (!value) {
            return;
        }
        std::string buffer(12, '\0');
        std::memcpy(buffer.data(), value->data(), value->size());
        ops.push_back(WlanIoctlOp{type, 0, 0, buffer, leaf});
    };
    meshProto(IEEE80211_IOC_MESH_PR_METRIC, config.meshMetric, "mesh-metric");
    meshProto(IEEE80211_IOC_MESH_PR_PATH, config.meshPath, "mesh-path");
    if (config.hwmpRootMode) {
        scalar(IEEE80211_IOC_HWMP_ROOTMODE,
            *config.hwmpRootMode == "disabled"
                    ? IEEE80211_HWMP_ROOTMODE_DISABLED
                : *config.hwmpRootMode == "normal"
                    ? IEEE80211_HWMP_ROOTMODE_NORMAL
                : *config.hwmpRootMode == "proactive"
                    ? IEEE80211_HWMP_ROOTMODE_PROACTIVE
                    : IEEE80211_HWMP_ROOTMODE_RANN,
            "hwmp-root-mode");
    }
    number(IEEE80211_IOC_HWMP_MAXHOPS, config.hwmpMaxHops, "hwmp-max-hops");
    number(IEEE80211_IOC_HWMP_TTL, config.hwmpTtl, "hwmp-ttl");
    number(IEEE80211_IOC_TDMA_SLOT, config.tdmaSlot, "tdma-slot");
    number(IEEE80211_IOC_TDMA_SLOTCNT, config.tdmaSlotCount,
        "tdma-slot-count");
    number(IEEE80211_IOC_TDMA_SLOTLEN, config.tdmaSlotLengthUs,
        "tdma-slot-length");
    number(IEEE80211_IOC_TDMA_BINTERVAL, config.tdmaBeaconInterval,
        "tdma-beacon-interval");
    for (const auto& ie : config.appIes) {
        ops.push_back(WlanIoctlOp{IEEE80211_IOC_APPIE,
            static_cast<std::int16_t>(ie.frameType),
            static_cast<std::uint16_t>(ie.data.size()), ie.data,
            "app-ie frame-type " + std::to_string(ie.frameType)});
    }
    return ops;
}

namespace {

std::uint32_t channelWidth(const ieee80211_channel& channel)
{
    if (IEEE80211_IS_CHAN_VHT160(&channel)) return 160;
    if (IEEE80211_IS_CHAN_VHT80P80(&channel)) return 160;
    if (IEEE80211_IS_CHAN_VHT80(&channel)) return 80;
    if (IEEE80211_IS_CHAN_HT40(&channel) || IEEE80211_IS_CHAN_VHT40(&channel)) {
        return 40;
    }
    if (IEEE80211_IS_CHAN_HALF(&channel)) return 10;
    if (IEEE80211_IS_CHAN_QUARTER(&channel)) return 5;
    return 20;
}

bool channelModeMatches(const ieee80211_channel& channel,
    const std::string& mode)
{
    if (mode.empty()) return true;
    if (mode == "a") return IEEE80211_IS_CHAN_A(&channel);
    if (mode == "b") return IEEE80211_IS_CHAN_B(&channel);
    if (mode == "g") return IEEE80211_IS_CHAN_ANYG(&channel);
    if (mode == "n") return IEEE80211_IS_CHAN_HT(&channel);
    if (mode == "vht") return IEEE80211_IS_CHAN_VHT(&channel);
    if (mode == "turbo") return IEEE80211_IS_CHAN_DTURBO(&channel);
    if (mode == "sturbo") return IEEE80211_IS_CHAN_STURBO(&channel);
    if (mode == "half") return IEEE80211_IS_CHAN_HALF(&channel);
    if (mode == "quarter") return IEEE80211_IS_CHAN_QUARTER(&channel);
    return false;
}

Result<> applyDesiredChannel(const std::string& interface,
    const WlanLongTailConfig::DesiredChannel& desired)
{
    // Resolve against the kernel channel table, like ifconfig
    // mapchan/mapfreq: exact frequency/channel + width + mode.
    std::vector<std::uint8_t> buffer(sizeof(ieee80211req_chaninfo)
        + 512 * sizeof(ieee80211_channel));
    auto info = request(interface, IEEE80211_IOC_CHANINFO, false, 0,
        buffer.data(), static_cast<std::uint16_t>(
                           std::min<std::size_t>(buffer.size(), 32767)));
    if (!info) {
        return std::unexpected(info.error());
    }
    ieee80211req_chaninfo header{};
    std::memcpy(&header, buffer.data(), sizeof(header));
    const std::size_t available = std::min<std::size_t>(header.ic_nchans,
        (buffer.size() - offsetof(ieee80211req_chaninfo, ic_chans))
            / sizeof(ieee80211_channel));
    for (std::size_t i = 0; i < available; ++i) {
        ieee80211_channel channel{};
        std::memcpy(&channel,
            buffer.data() + offsetof(ieee80211req_chaninfo, ic_chans)
                + i * sizeof(channel),
            sizeof(channel));
        const bool freqOk = desired.frequencyMhz == 0
            || channel.ic_freq == desired.frequencyMhz;
        const bool chanOk = desired.channel == 0
            || channel.ic_ieee == desired.channel;
        const bool widthOk = desired.widthMhz == 0
            || channelWidth(channel) == desired.widthMhz;
        if (freqOk && chanOk && widthOk
            && channelModeMatches(channel, desired.mode)) {
            if (auto res = request(interface, IEEE80211_IOC_CURCHAN, true, 0,
                    &channel, sizeof(channel));
                !res) {
                return std::unexpected(res.error());
            }
            return {};
        }
    }
    return fail("wlan long-tail desired-channel (frequency "
        + std::to_string(desired.frequencyMhz) + " channel "
        + std::to_string(desired.channel) + " width "
        + std::to_string(desired.widthMhz) + " mode '" + desired.mode
        + "') is not offered by " + interface
        + "'s channel table; no nearest channel was substituted");
}

Result<> applyVht(const std::string& interface,
    const WlanLongTailConfig& config)
{
    const std::pair<const std::optional<bool>*, std::uint32_t> bits[] = {
        {&config.vht, IEEE80211_FVHT_VHT},
        {&config.vht40, IEEE80211_FVHT_USEVHT40},
        {&config.vht80, IEEE80211_FVHT_USEVHT80},
        {&config.vht160, IEEE80211_FVHT_USEVHT160},
        {&config.vht80p80, IEEE80211_FVHT_USEVHT80P80},
        {&config.vhtStbcTx, IEEE80211_FVHT_STBC_TX},
        {&config.vhtStbcRx, IEEE80211_FVHT_STBC_RX},
    };
    bool any = false;
    for (const auto& [value, bit] : bits) {
        any = any || value->has_value();
    }
    if (!any) {
        return {};
    }
    auto current = request(interface, IEEE80211_IOC_VHTCONF, false);
    if (!current) {
        return std::unexpected(current.error());
    }
    std::int32_t value = current->i_val;
    for (const auto& [leaf, bit] : bits) {
        if (*leaf) {
            value = **leaf ? value | static_cast<std::int32_t>(bit)
                           : value & ~static_cast<std::int32_t>(bit);
        }
    }
    if (auto res = request(interface, IEEE80211_IOC_VHTCONF, true,
            static_cast<std::int16_t>(value));
        !res) {
        return std::unexpected(res.error());
    }
    return {};
}

std::uint8_t encodeRate(const std::optional<double>& rateMbps,
    const std::optional<std::uint32_t>& mcs)
{
    if (mcs) {
        return static_cast<std::uint8_t>(*mcs | IEEE80211_RATE_MCS);
    }
    return static_cast<std::uint8_t>(std::round(*rateMbps * 2));
}

Result<> applyTxRoam(const std::string& interface,
    const WlanLongTailConfig& config)
{
    if (!config.txParams.empty()) {
        ieee80211_txparams_req table{};
        if (auto res = request(interface, IEEE80211_IOC_TXPARAMS, false, 0,
                &table, sizeof(table));
            !res) {
            return std::unexpected(res.error());
        }
        for (const auto& params : config.txParams) {
            auto& entry = table.params[wlanPhyModeIndex(params.mode)];
            if (params.unicastRateMbps || params.unicastMcs) {
                entry.ucastrate
                    = encodeRate(params.unicastRateMbps, params.unicastMcs);
            }
            if (params.multicastRateMbps) {
                entry.mcastrate = encodeRate(params.multicastRateMbps, {});
            }
            if (params.managementRateMbps) {
                entry.mgmtrate = encodeRate(params.managementRateMbps, {});
            }
            if (params.maxRetry) {
                entry.maxretry = static_cast<std::uint8_t>(*params.maxRetry);
            }
        }
        if (auto res = request(interface, IEEE80211_IOC_TXPARAMS, true, 0,
                &table, sizeof(table));
            !res) {
            return std::unexpected(res.error());
        }
    }
    if (!config.roamParams.empty()) {
        ieee80211_roamparams_req table{};
        if (auto res = request(interface, IEEE80211_IOC_ROAM, false, 0,
                &table, sizeof(table));
            !res) {
            return std::unexpected(res.error());
        }
        for (const auto& params : config.roamParams) {
            auto& entry = table.params[wlanPhyModeIndex(params.mode)];
            if (params.rssiDbm) {
                entry.rssi = static_cast<std::int8_t>(
                    std::round(*params.rssiDbm * 2));
            }
            if (params.rateMbps || params.rateMcs) {
                entry.rate = encodeRate(params.rateMbps, params.rateMcs);
            }
        }
        if (auto res = request(interface, IEEE80211_IOC_ROAM, true, 0,
                &table, sizeof(table));
            !res) {
            return std::unexpected(res.error());
        }
    }
    return {};
}

Result<std::vector<std::string>> readMacAcl(const std::string& interface)
{
    // Two-step, as ifconfig list mac: i_len 0 asks the size,
    // then the buffer is fetched at exactly that length.
    auto size = request(interface, IEEE80211_IOC_MACCMD, false,
        IEEE80211_MACCMD_LIST, nullptr, 0);
    if (!size) {
        return std::unexpected(size.error());
    }
    std::vector<ieee80211req_maclist> entries(
        size->i_len / sizeof(ieee80211req_maclist));
    if (!entries.empty()) {
        auto res = request(interface, IEEE80211_IOC_MACCMD, false,
            IEEE80211_MACCMD_LIST, entries.data(),
            static_cast<std::uint16_t>(size->i_len));
        if (!res) {
            return std::unexpected(res.error());
        }
    }
    std::vector<std::string> macs;
    const std::size_t count = entries.size();
    for (std::size_t i = 0; i < count; ++i) {
        macs.push_back(formatMac(entries[i].ml_macaddr));
    }
    return macs;
}

Result<> reconcileMacAcl(const std::string& interface,
    const std::vector<std::string>& desired)
{
    auto current = readMacAcl(interface);
    if (!current) {
        return std::unexpected(current.error());
    }
    const std::set<std::string> desiredSet(desired.begin(), desired.end());
    const std::set<std::string> currentSet(current->begin(), current->end());
    for (const std::string& entry : *current) {
        if (!desiredSet.contains(entry)) {
            std::array<std::uint8_t, 6> mac{};
            parseMac(entry, mac);
            if (auto res = request(interface, IEEE80211_IOC_DELMAC, true, 0,
                    mac.data(), IEEE80211_ADDR_LEN);
                !res) {
                return std::unexpected(res.error());
            }
        }
    }
    for (const std::string& entry : desired) {
        if (!currentSet.contains(entry)) {
            std::array<std::uint8_t, 6> mac{};
            parseMac(entry, mac);
            if (auto res = request(interface, IEEE80211_IOC_ADDMAC, true, 0,
                    mac.data(), IEEE80211_ADDR_LEN);
                !res) {
                return std::unexpected(res.error());
            }
        }
    }
    return {};
}

} // namespace

Result<> applyWlanLongTail(const std::string& interface,
    const WlanLongTailConfig& config)
{
    auto plan = planWlanLongTail(config);
    if (!plan) {
        return std::unexpected(plan.error());
    }
    for (auto& op : *plan) {
        void* data = op.data.empty() ? nullptr : op.data.data();
        if (auto res = request(interface, op.type, true, op.value, data,
                op.length);
            !res) {
            return fail("wlan long-tail " + op.description + " on "
                + interface + ": " + res.error().message);
        }
    }
    if (auto res = applyVht(interface, config); !res) {
        return fail("wlan long-tail vht on " + interface + ": "
            + res.error().message);
    }
    if (auto res = applyTxRoam(interface, config); !res) {
        return fail("wlan long-tail tx/roam-params on " + interface + ": "
            + res.error().message);
    }
    if (config.macAclEntries) {
        if (auto res = reconcileMacAcl(interface, *config.macAclEntries);
            !res) {
            return fail("wlan long-tail mac-acl on " + interface + ": "
                + res.error().message);
        }
    }
    if (config.desiredChannel) {
        if (auto res = applyDesiredChannel(interface, *config.desiredChannel);
            !res) {
            return res;
        }
    }
    return {};
}

Result<WlanLongTailState> readWlanLongTail(const std::string& interface)
{
    // The interface must answer net80211 at all.
    if (auto probe = request(interface, IEEE80211_IOC_IC_NAME, false, 0,
            nullptr, 0);
        !probe && probe.error().code != EINVAL) {
        // IC_NAME wants a buffer; EINVAL still proves net80211.
        std::array<char, IFNAMSIZ> name{};
        if (auto retry = request(interface, IEEE80211_IOC_IC_NAME, false, 0,
                name.data(), static_cast<std::uint16_t>(name.size()));
            !retry) {
            return std::unexpected(retry.error());
        }
    }
    WlanLongTailState state;
    auto& values = state.values;
    const auto get = [&interface](std::uint16_t type,
                         std::int16_t value = 0, void* data = nullptr,
                         std::uint16_t length = 0)
        -> std::optional<ieee80211req> {
        auto res = request(interface, type, false, value, data, length);
        if (!res) {
            return std::nullopt;
        }
        return *res;
    };
    const auto boolean = [&get](std::uint16_t type,
                             std::optional<bool>& out) {
        if (auto res = get(type)) {
            out = res->i_val != 0;
        }
    };
    const auto number = [&get](std::uint16_t type,
                            std::optional<std::uint32_t>& out) {
        if (auto res = get(type)) {
            out = static_cast<std::uint32_t>(res->i_val);
        }
    };
    if (auto res = get(IEEE80211_IOC_AMPDU)) {
        values.ampduTx = (res->i_val & 1) != 0;
        values.ampduRx = (res->i_val & 2) != 0;
    }
    if (auto res = get(IEEE80211_IOC_AMPDU_DENSITY)) {
        values.ampduDensityUs
            = ampduDensityUs(static_cast<std::uint32_t>(res->i_val));
    }
    if (auto res = get(IEEE80211_IOC_AMPDU_LIMIT)) {
        values.ampduLimitBytes
            = ampduLimitBytes(static_cast<std::uint32_t>(res->i_val));
    }
    if (auto res = get(IEEE80211_IOC_AMSDU)) {
        values.amsduTx = (res->i_val & 1) != 0;
        values.amsduRx = (res->i_val & 2) != 0;
    }
    number(IEEE80211_IOC_AMSDU_LIMIT, values.amsduLimitBytes);
    if (auto res = get(IEEE80211_IOC_HTCONF)) {
        values.htConf = res->i_val == 0 ? "off"
            : res->i_val == 1           ? "ht20"
                                        : "ht40";
    }
    if (auto res = get(IEEE80211_IOC_VHTCONF)) {
        values.vht = (res->i_val & IEEE80211_FVHT_VHT) != 0;
        values.vht40 = (res->i_val & IEEE80211_FVHT_USEVHT40) != 0;
        values.vht80 = (res->i_val & IEEE80211_FVHT_USEVHT80) != 0;
        values.vht160 = (res->i_val & IEEE80211_FVHT_USEVHT160) != 0;
        values.vht80p80 = (res->i_val & IEEE80211_FVHT_USEVHT80P80) != 0;
        values.vhtStbcTx = (res->i_val & IEEE80211_FVHT_STBC_TX) != 0;
        values.vhtStbcRx = (res->i_val & IEEE80211_FVHT_STBC_RX) != 0;
    }
    boolean(IEEE80211_IOC_HTCOMPAT, values.htCompat);
    boolean(IEEE80211_IOC_SHORTGI, values.shortGi);
    boolean(IEEE80211_IOC_RIFS, values.rifs);
    boolean(IEEE80211_IOC_GREENFIELD, values.greenfield);
    boolean(IEEE80211_IOC_STBC, values.stbc);
    boolean(IEEE80211_IOC_LDPC, values.ldpc);
    boolean(IEEE80211_IOC_UAPSD, values.uapsd);
    if (auto res = get(IEEE80211_IOC_SMPS)) {
        values.smps = res->i_val == IEEE80211_HTCAP_SMPS_OFF ? "off"
            : res->i_val == IEEE80211_HTCAP_SMPS_ENA         ? "static"
                                                             : "dynamic";
    }
    if (auto res = get(IEEE80211_IOC_HTPROTMODE)) {
        values.htProtMode
            = res->i_val == IEEE80211_PROTMODE_OFF ? "off" : "rts";
    }
    if (auto res = get(IEEE80211_IOC_PROTMODE)) {
        values.protMode = res->i_val == IEEE80211_PROTMODE_OFF ? "off"
            : res->i_val == IEEE80211_PROTMODE_CTS             ? "cts"
                                                               : "rtscts";
    }
    boolean(IEEE80211_IOC_PUREG, values.pureG);
    boolean(IEEE80211_IOC_PUREN, values.pureN);
    boolean(IEEE80211_IOC_APBRIDGE, values.apBridge);
    boolean(IEEE80211_IOC_HIDESSID, values.hideSsid);
    boolean(IEEE80211_IOC_INACTIVITY, values.inactivity);
    boolean(IEEE80211_IOC_TSN, values.tsn);
    boolean(IEEE80211_IOC_DWDS, values.dwds);
    boolean(IEEE80211_IOC_BURST, values.burst);
    boolean(IEEE80211_IOC_FF, values.fastFrames);
    boolean(IEEE80211_IOC_TURBOP, values.dynamicTurbo);
    boolean(IEEE80211_IOC_DFS, values.dfs);
    boolean(IEEE80211_IOC_DOTD, values.dotd);
    boolean(IEEE80211_IOC_DOTH, values.doth);
    boolean(IEEE80211_IOC_WPS, values.wps);
    boolean(IEEE80211_IOC_QUIET, values.quiet);
    if (auto res = get(IEEE80211_IOC_AUTHMODE)) {
        static constexpr const char* kModes[] = {"none", "open", "shared",
            "8021x", "auto", "wpa"};
        if (res->i_val >= 0 && res->i_val <= 5 && res->i_val != 4) {
            values.authMode = kModes[res->i_val];
        }
    }
    {
        std::array<char, 33> name{};
        if (auto res = get(IEEE80211_IOC_STATIONNAME, 0, name.data(),
                static_cast<std::uint16_t>(name.size()));
            res && res->i_len > 0) {
            values.stationName = std::string(name.data(),
                std::min<std::size_t>(res->i_len, name.size()));
        }
    }
    {
        ieee80211_channel channel{};
        if (auto res = get(IEEE80211_IOC_CURCHAN, 0, &channel,
                sizeof(channel))) {
            WlanLongTailConfig::DesiredChannel current;
            current.frequencyMhz = channel.ic_freq;
            current.channel = channel.ic_ieee;
            current.widthMhz = channelWidth(channel);
            state.currentChannel = current;
        }
    }
    {
        ieee80211req_chanlist chanlist{};
        if (auto res = get(IEEE80211_IOC_CHANLIST, 0, &chanlist,
                sizeof(chanlist))) {
            std::array<std::uint8_t, 32> bits{};
            std::memcpy(bits.data(), chanlist.ic_channels, bits.size());
            values.chanList = decodeChanList(bits);
        }
    }
    number(IEEE80211_IOC_BEACON_INTERVAL, values.beaconIntervalTu);
    number(IEEE80211_IOC_DTIM_PERIOD, values.dtimPeriod);
    number(IEEE80211_IOC_BMISSTHRESHOLD, values.bmissThreshold);
    number(IEEE80211_IOC_BGSCAN_IDLE, values.bgscanIdleMs);
    number(IEEE80211_IOC_BGSCAN_INTERVAL, values.bgscanIntervalSec);
    number(IEEE80211_IOC_SCANVALID, values.scanValidSec);
    number(IEEE80211_IOC_FRAGTHRESHOLD, values.fragThresholdBytes);
    number(IEEE80211_IOC_RTSTHRESHOLD, values.rtsThresholdBytes);
    number(IEEE80211_IOC_POWERSAVESLEEP, values.powersaveSleepTu);
    number(IEEE80211_IOC_QUIET_PERIOD, values.quietPeriod);
    number(IEEE80211_IOC_QUIET_COUNT, values.quietCount);
    number(IEEE80211_IOC_QUIET_OFFSET, values.quietOffsetTu);
    number(IEEE80211_IOC_QUIET_DUR, values.quietDurationTu);
    if (auto res = get(IEEE80211_IOC_TXPOWER)) {
        values.txPowerDbm = res->i_val / 2.0;
    }
    {
        ieee80211_txparams_req table{};
        if (get(IEEE80211_IOC_TXPARAMS, 0, &table, sizeof(table))) {
            for (int mode = 1; mode < IEEE80211_MODE_MAX; ++mode) {
                const auto& entry = table.params[mode];
                WlanLongTailConfig::TxParams params;
                params.mode = wlanPhyModeName(mode);
                if ((entry.ucastrate & IEEE80211_RATE_MCS) != 0) {
                    params.unicastMcs = entry.ucastrate & ~IEEE80211_RATE_MCS;
                } else {
                    params.unicastRateMbps = entry.ucastrate / 2.0;
                }
                params.multicastRateMbps = entry.mcastrate / 2.0;
                params.managementRateMbps = entry.mgmtrate / 2.0;
                params.maxRetry = entry.maxretry;
                values.txParams.push_back(params);
            }
        }
        ieee80211_roamparams_req roam{};
        if (get(IEEE80211_IOC_ROAM, 0, &roam, sizeof(roam))) {
            for (int mode = 1; mode < IEEE80211_MODE_MAX; ++mode) {
                const auto& entry = roam.params[mode];
                WlanLongTailConfig::RoamParams params;
                params.mode = wlanPhyModeName(mode);
                params.rssiDbm = entry.rssi / 2.0;
                if ((entry.rate & IEEE80211_RATE_MCS) != 0) {
                    params.rateMcs = entry.rate & ~IEEE80211_RATE_MCS;
                } else {
                    params.rateMbps = entry.rate / 2.0;
                }
                values.roamParams.push_back(params);
            }
        }
    }
    if (auto res = get(IEEE80211_IOC_WEP)) {
        if (res->i_val == IEEE80211_WEP_OFF) {
            values.wepMode = "off";
        } else if (res->i_val == IEEE80211_WEP_ON) {
            values.wepMode = "on";
        } else if (res->i_val == IEEE80211_WEP_MIXED) {
            values.wepMode = "mixed";
        } else {
            values.wepMode = std::nullopt;
        }
    }
    if (auto res = get(IEEE80211_IOC_WEPTXKEY)) {
        values.wepTxKey = res->i_val < 0
            ? 0
            : static_cast<std::uint32_t>(res->i_val + 1);
    }
    number(IEEE80211_IOC_NUMWEPKEYS, state.numWepKeys);
    boolean(IEEE80211_IOC_WME, values.wme);
    for (const char* acName : {"BE", "BK", "VI", "VO"}) {
        WlanLongTailConfig::WmeAc ac;
        ac.ac = acName;
        const auto index = static_cast<std::int16_t>(wlanWmeAcIndex(acName));
        const auto wmeGet = [&get, index](std::uint16_t type, bool bss)
            -> std::optional<std::uint32_t> {
            // AC (and the BSS flag) travel in i_len, value
            // returns in i_val -- as ifconfig get80211wme does.
            auto res = get(type, 0, nullptr,
                static_cast<std::uint16_t>(
                    index | (bss ? IEEE80211_WMEPARAM_BSS : 0)));
            if (!res) {
                return std::nullopt;
            }
            return static_cast<std::uint32_t>(res->i_val);
        };
        if (auto ack = wmeGet(IEEE80211_IOC_WME_ACKPOLICY, false)) {
            ac.ackPolicy = *ack != 0;
        }
        if (auto acm = wmeGet(IEEE80211_IOC_WME_ACM, false)) {
            ac.acm = *acm != 0;
        }
        ac.aifs = wmeGet(IEEE80211_IOC_WME_AIFS, false);
        ac.cwMinLog2 = wmeGet(IEEE80211_IOC_WME_CWMIN, false);
        ac.cwMaxLog2 = wmeGet(IEEE80211_IOC_WME_CWMAX, false);
        ac.txopLimitMs = wmeGet(IEEE80211_IOC_WME_TXOPLIMIT, false);
        ac.bssAifs = wmeGet(IEEE80211_IOC_WME_AIFS, true);
        ac.bssCwMinLog2 = wmeGet(IEEE80211_IOC_WME_CWMIN, true);
        ac.bssCwMaxLog2 = wmeGet(IEEE80211_IOC_WME_CWMAX, true);
        ac.bssTxopLimitMs = wmeGet(IEEE80211_IOC_WME_TXOPLIMIT, true);
        if (ac.ackPolicy || ac.aifs || ac.cwMinLog2) {
            values.wmeAcs.push_back(ac);
        }
    }
    if (auto res = get(IEEE80211_IOC_MACCMD, IEEE80211_MACCMD_POLICY)) {
        if (res->i_val == IEEE80211_MACCMD_POLICY_OPEN) {
            values.macAclPolicy = "open";
        } else if (res->i_val == IEEE80211_MACCMD_POLICY_ALLOW) {
            values.macAclPolicy = "allow";
        } else if (res->i_val == IEEE80211_MACCMD_POLICY_DENY) {
            values.macAclPolicy = "deny";
        } else if (res->i_val == IEEE80211_MACCMD_POLICY_RADIUS) {
            values.macAclPolicy = "radius";
        } else {
            values.macAclPolicy = std::nullopt;
        }
    }
    if (auto entries = readMacAcl(interface)) {
        values.macAclEntries = *entries;
    }
    {
        std::array<char, 32> meshId{};
        if (auto res = get(IEEE80211_IOC_MESH_ID, 0, meshId.data(),
                static_cast<std::uint16_t>(meshId.size()));
            res && res->i_len > 0) {
            values.meshId = std::string(meshId.data(),
                std::min<std::size_t>(res->i_len, meshId.size()));
        }
    }
    number(IEEE80211_IOC_MESH_TTL, values.meshTtl);
    boolean(IEEE80211_IOC_MESH_AP, values.meshPeering);
    boolean(IEEE80211_IOC_MESH_FWRD, values.meshForward);
    boolean(IEEE80211_IOC_MESH_GATE, values.meshGate);
    const auto meshProto = [&get](std::uint16_t type,
                               std::optional<std::string>& out) {
        std::array<char, 12> buffer{};
        if (get(type, 0, buffer.data(),
                static_cast<std::uint16_t>(buffer.size()))) {
            std::string name(buffer.data(),
                ::strnlen(buffer.data(), buffer.size()));
            if (!name.empty()) {
                out = name;
            }
        }
    };
    meshProto(IEEE80211_IOC_MESH_PR_METRIC, values.meshMetric);
    meshProto(IEEE80211_IOC_MESH_PR_PATH, values.meshPath);
    if (auto res = get(IEEE80211_IOC_HWMP_ROOTMODE)) {
        static constexpr const char* kModes[] = {"disabled", "normal",
            "proactive", "rann"};
        if (res->i_val >= 0 && res->i_val <= 3) {
            values.hwmpRootMode = kModes[res->i_val];
        }
    }
    number(IEEE80211_IOC_HWMP_MAXHOPS, values.hwmpMaxHops);
    number(IEEE80211_IOC_HWMP_TTL, values.hwmpTtl);
    {
        std::vector<ieee80211req_mesh_route> routes(256);
        if (auto res = get(IEEE80211_IOC_MESH_RTCMD,
                IEEE80211_MESH_RTCMD_LIST, routes.data(),
                static_cast<std::uint16_t>(
                    routes.size() * sizeof(routes[0])))) {
            const std::size_t count = std::min<std::size_t>(
                res->i_len / sizeof(ieee80211req_mesh_route), routes.size());
            for (std::size_t i = 0; i < count; ++i) {
                WlanLongTailState::MeshRoute route;
                route.destination = formatMac(routes[i].imr_dest);
                route.nextHop = formatMac(routes[i].imr_nexthop);
                route.hops = routes[i].imr_nhops;
                route.metric = routes[i].imr_metric;
                route.lifetimeSec = routes[i].imr_lifetime;
                route.valid
                    = (routes[i].imr_flags & IEEE80211_MESHRT_FLAGS_VALID) != 0;
                route.gate
                    = (routes[i].imr_flags & IEEE80211_MESHRT_FLAGS_GATE) != 0;
                route.proxy
                    = (routes[i].imr_flags & IEEE80211_MESHRT_FLAGS_PROXY) != 0;
                state.meshRoutes.push_back(route);
            }
        }
    }
    number(IEEE80211_IOC_TDMA_SLOT, values.tdmaSlot);
    number(IEEE80211_IOC_TDMA_SLOTCNT, values.tdmaSlotCount);
    number(IEEE80211_IOC_TDMA_SLOTLEN, values.tdmaSlotLengthUs);
    number(IEEE80211_IOC_TDMA_BINTERVAL, values.tdmaBeaconInterval);
    return state;
}

Result<> kickWlanStation(const std::string& interface,
    const std::string& macAddress)
{
    std::array<std::uint8_t, 6> mac{};
    if (!parseMac(macAddress, mac)) {
        return fail("invalid MAC address '" + macAddress + "'");
    }
    ieee80211req_mlme mlme{};
    mlme.im_op = IEEE80211_MLME_DEAUTH;
    mlme.im_reason = IEEE80211_REASON_AUTH_EXPIRE;
    std::memcpy(mlme.im_macaddr, mac.data(), mac.size());
    if (auto res = request(interface, IEEE80211_IOC_MLME, true, 0, &mlme,
            sizeof(mlme));
        !res) {
        return std::unexpected(res.error());
    }
    return {};
}

Result<> flushWlanMacAcl(const std::string& interface)
{
    if (auto res = request(interface, IEEE80211_IOC_MACCMD, true,
            IEEE80211_MACCMD_FLUSH);
        !res) {
        return std::unexpected(res.error());
    }
    return {};
}

Result<> flushWlanMeshRoutes(const std::string& interface)
{
    if (auto res = request(interface, IEEE80211_IOC_MESH_RTCMD, true,
            IEEE80211_MESH_RTCMD_FLUSH);
        !res) {
        return std::unexpected(res.error());
    }
    return {};
}

} // namespace stelleri::kernel
