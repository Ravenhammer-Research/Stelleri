#include "kernel/WlanLongTail.hpp"

#include <format>
#include <gtest/gtest.h>
#include <net/if.h>
#include <net80211/ieee80211_ioctl.h>

using namespace stelleri::kernel;

namespace {

const WlanIoctlOp* findOp(const std::vector<WlanIoctlOp>& ops,
    std::uint16_t type)
{
    for (const auto& op : ops) {
        if (op.type == type) {
            return &op;
        }
    }
    return nullptr;
}

} // namespace

TEST(WlanLongTail, EmptyConfigPlansNothing)
{
    auto plan = planWlanLongTail(WlanLongTailConfig{});
    ASSERT_TRUE(plan.has_value());
    EXPECT_TRUE(plan->empty());
    EXPECT_TRUE(WlanLongTailConfig{}.empty());
}

TEST(WlanLongTail, AmpduAmsduDirectionBitsAndLimits)
{
    WlanLongTailConfig config;
    config.ampduTx = true;
    config.ampduRx = false;
    config.ampduDensityUs = 0.5;
    config.ampduLimitBytes = 32768;
    config.amsduTx = false;
    config.amsduRx = true;
    config.amsduLimitBytes = 7935;
    auto plan = planWlanLongTail(config);
    ASSERT_TRUE(plan.has_value()) << plan.error().message;
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_AMPDU)->value, 1);
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_AMPDU_DENSITY)->value, 2);
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_AMPDU_LIMIT)->value, 2);
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_AMSDU)->value, 2);
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_AMSDU_LIMIT)->value, 7935);
}

TEST(WlanLongTail, PartialDirectionPairRejected)
{
    WlanLongTailConfig config;
    config.ampduTx = true;
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
    config = {};
    config.amsduRx = true;
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
}

TEST(WlanLongTail, DensityAndLimitCodecs)
{
    EXPECT_EQ(ampduDensityCode(0), 0u);
    EXPECT_EQ(ampduDensityCode(16), 7u);
    EXPECT_FALSE(ampduDensityCode(3).has_value());
    EXPECT_EQ(ampduDensityUs(1), 0.25);
    EXPECT_FALSE(ampduDensityUs(8).has_value());
    EXPECT_EQ(ampduLimitCode(65536), 3u);
    EXPECT_FALSE(ampduLimitCode(1000).has_value());
    EXPECT_EQ(ampduLimitBytes(0), 8192u);
    EXPECT_FALSE(ampduLimitBytes(4).has_value());
}

TEST(WlanLongTail, HtSmpsProtEnums)
{
    WlanLongTailConfig config;
    config.htConf = "ht40";
    config.smps = "dynamic";
    config.htProtMode = "rts";
    config.protMode = "cts";
    config.authMode = "8021x";
    auto plan = planWlanLongTail(config);
    ASSERT_TRUE(plan.has_value());
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_HTCONF)->value, 3);
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_SMPS)->value,
        IEEE80211_HTCAP_SMPS_DYNAMIC);
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_HTPROTMODE)->value,
        IEEE80211_PROTMODE_RTSCTS);
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_PROTMODE)->value,
        IEEE80211_PROTMODE_CTS);
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_AUTHMODE)->value,
        IEEE80211_AUTH_8021X);
    config.htConf = "ht80";
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
}

TEST(WlanLongTail, RangesEnforced)
{
    WlanLongTailConfig config;
    config.dtimPeriod = 16;
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
    config = {};
    config.bgscanIdleMs = 50;
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
    config = {};
    config.fragThresholdBytes = 255;
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
    config = {};
    config.tdmaSlot = 2;
    config.tdmaSlotCount = 2;
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
    config = {};
    config.txPowerDbm = 10.3;
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
    config.txPowerDbm = 10.5;
    EXPECT_TRUE(validateWlanLongTail(config).has_value());
}

TEST(WlanLongTail, ChanListCodec)
{
    auto bits = encodeChanList({1, 6, 11, 36, 255});
    ASSERT_TRUE(bits.has_value());
    EXPECT_EQ(decodeChanList(*bits),
        (std::vector<std::uint32_t>{1, 6, 11, 36, 255}));
    EXPECT_FALSE(encodeChanList({0}).has_value());
    EXPECT_FALSE(encodeChanList({256}).has_value());
    WlanLongTailConfig config;
    config.chanList = std::vector<std::uint32_t>{};
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
    config.chanList = std::vector<std::uint32_t>{6, 6};
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
}

TEST(WlanLongTail, WepKeysAndTxKey)
{
    WlanLongTailConfig config;
    config.wepMode = "mixed";
    config.wepKeys = {{1, "12345"}, {2, ""}};
    config.wepTxKey = 1;
    auto plan = planWlanLongTail(config);
    ASSERT_TRUE(plan.has_value());
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_WEP)->value, IEEE80211_WEP_MIXED);
    const auto* key = findOp(*plan, IEEE80211_IOC_WEPKEY);
    ASSERT_NE(key, nullptr);
    EXPECT_EQ(key->value, 0); // 1-based leaf, 0-based ioctl
    EXPECT_EQ(key->data, "12345");
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_WEPTXKEY)->value, 0);
    config.wepKeys = {{1, "1234"}};
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
    config.wepKeys = {{1, "12345"}, {1, "12345"}};
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
}

TEST(WlanLongTail, WmeAcEncoding)
{
    WlanLongTailConfig config;
    config.wme = true;
    WlanLongTailConfig::WmeAc vo;
    vo.ac = "VO";
    vo.aifs = 2;
    vo.cwMinLog2 = 2;
    vo.cwMaxLog2 = 3;
    vo.txopLimitMs = 2;
    vo.bssAifs = 2;
    config.wmeAcs = {vo};
    auto plan = planWlanLongTail(config);
    ASSERT_TRUE(plan.has_value());
    const auto* cwmin = findOp(*plan, IEEE80211_IOC_WME_CWMIN);
    ASSERT_NE(cwmin, nullptr);
    EXPECT_EQ(cwmin->value, 2);
    EXPECT_EQ(cwmin->length, WME_AC_VO);
    // The BSS AIFS op carries the BSS flag in i_len.
    bool sawBss = false;
    for (const auto& op : *plan) {
        if (op.type == IEEE80211_IOC_WME_AIFS
            && (op.length & IEEE80211_WMEPARAM_BSS) != 0) {
            sawBss = true;
            EXPECT_EQ(op.length & IEEE80211_WMEPARAM_VAL, WME_AC_VO);
        }
    }
    EXPECT_TRUE(sawBss);
    config.wmeAcs[0].cwMinLog2 = 9;
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
}

TEST(WlanLongTail, MeshAndTdmaPlan)
{
    WlanLongTailConfig config;
    config.meshId = "stelleri-mesh";
    config.meshTtl = 31;
    config.meshPeering = true;
    config.meshMetric = "AIRTIME";
    config.hwmpRootMode = "rann";
    config.tdmaSlot = 0;
    config.tdmaSlotCount = 2;
    config.tdmaSlotLengthUs = 10000;
    config.tdmaBeaconInterval = 5;
    auto plan = planWlanLongTail(config);
    ASSERT_TRUE(plan.has_value()) << plan.error().message;
    const auto* meshId = findOp(*plan, IEEE80211_IOC_MESH_ID);
    ASSERT_NE(meshId, nullptr);
    EXPECT_EQ(meshId->data, "stelleri-mesh");
    EXPECT_EQ(meshId->length, 13);
    const auto* metric = findOp(*plan, IEEE80211_IOC_MESH_PR_METRIC);
    ASSERT_NE(metric, nullptr);
    EXPECT_EQ(metric->data.size(), 12u); // fixed buffer, i_len 0
    EXPECT_EQ(metric->length, 0);
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_HWMP_ROOTMODE)->value,
        IEEE80211_HWMP_ROOTMODE_RANN);
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_TDMA_SLOTLEN)->value, 10000);
    config.meshMetric = "WAYTOOLONGNAME";
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
}

TEST(WlanLongTail, MacAclPolicyAndEntriesValidated)
{
    WlanLongTailConfig config;
    config.macAclPolicy = "allow";
    config.macAclEntries = std::vector<std::string>{"aa:bb:cc:dd:ee:ff"};
    auto plan = planWlanLongTail(config);
    ASSERT_TRUE(plan.has_value());
    // Entries reconcile against the kernel list at apply time,
    // so only the policy is in the direct plan.
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_MACCMD)->value,
        IEEE80211_MACCMD_POLICY_ALLOW);
    EXPECT_EQ(findOp(*plan, IEEE80211_IOC_ADDMAC), nullptr);
    config.macAclEntries = std::vector<std::string>{"not-a-mac"};
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
}

TEST(WlanLongTail, TxRoamParamsValidated)
{
    WlanLongTailConfig config;
    WlanLongTailConfig::TxParams tx;
    tx.mode = "11ng";
    tx.unicastMcs = 7;
    tx.maxRetry = 6;
    config.txParams = {tx};
    WlanLongTailConfig::RoamParams roam;
    roam.mode = "11a";
    roam.rssiDbm = 7;
    roam.rateMbps = 12;
    config.roamParams = {roam};
    EXPECT_TRUE(validateWlanLongTail(config).has_value());
    EXPECT_EQ(wlanPhyModeIndex("11ng"), IEEE80211_MODE_11NG);
    EXPECT_EQ(wlanPhyModeName(IEEE80211_MODE_VHT_5GHZ), "11ac");
    config.txParams[0].unicastRateMbps = 54;
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
    config.txParams[0].unicastRateMbps.reset();
    config.txParams[0].mode = "auto";
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
}

TEST(WlanLongTail, AppIeValidatedAndPlanned)
{
    WlanLongTailConfig config;
    config.appIes = {{0x80, std::string("\xdd\x03\x01\x02\x03", 5)}};
    auto plan = planWlanLongTail(config);
    ASSERT_TRUE(plan.has_value());
    const auto* op = findOp(*plan, IEEE80211_IOC_APPIE);
    ASSERT_NE(op, nullptr);
    EXPECT_EQ(op->value, 0x80);
    EXPECT_EQ(op->length, 5);
    config.appIes = {{0x80, std::string(2000, 'x')}};
    EXPECT_FALSE(validateWlanLongTail(config).has_value());
}
