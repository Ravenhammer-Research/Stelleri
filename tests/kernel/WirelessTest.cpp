#include "kernel/Wireless.hpp"

#include <gtest/gtest.h>
#include <net80211/ieee80211_ioctl.h>
#include <net80211/ieee80211_var.h>

#include <cstring>
#include <map>

using namespace stelleri::kernel;

namespace {

std::map<std::string, std::string> fieldMap(const WirelessNetwork& network)
{
    auto fields = wpaNetworkFields(network);
    EXPECT_TRUE(fields.has_value()) << (fields ? "" : fields.error().message);
    std::map<std::string, std::string> result;
    if (fields) {
        for (const auto& [name, value] : *fields) {
            result[name] = value;
        }
    }
    return result;
}

WirelessNetwork personalNetwork(const std::string& security)
{
    WirelessNetwork network;
    network.ssid = "Home Net";
    network.security = security;
    network.passphrase = "correct horse";
    return network;
}

} // namespace

TEST(WirelessTest, Wpa2PersonalFields)
{
    const auto fields = fieldMap(personalNetwork("WPA2_PERSONAL"));
    EXPECT_EQ(fields.at("ssid"), "\"Home Net\"");
    EXPECT_EQ(fields.at("key_mgmt"), "WPA-PSK");
    EXPECT_EQ(fields.at("proto"), "RSN");
    EXPECT_EQ(fields.at("pairwise"), "CCMP");
    EXPECT_EQ(fields.at("psk"), "\"correct horse\"");
    EXPECT_EQ(fields.at("ieee80211w"), "0");
    EXPECT_EQ(fields.count("sae_password"), 0U);
}

TEST(WirelessTest, Wpa3SaeAndTransitionFields)
{
    const auto sae = fieldMap(personalNetwork("WPA3_SAE"));
    EXPECT_EQ(sae.at("key_mgmt"), "SAE");
    EXPECT_EQ(sae.at("ieee80211w"), "2");
    EXPECT_EQ(sae.at("sae_password"), "\"correct horse\"");

    const auto transition = fieldMap(personalNetwork("WPA3_2_SAE_TRANSITION"));
    EXPECT_EQ(transition.at("key_mgmt"), "SAE WPA-PSK");
    EXPECT_EQ(transition.at("ieee80211w"), "2");
}

TEST(WirelessTest, OpenAndEnhancedOpenFields)
{
    WirelessNetwork open;
    open.ssid = "Cafe";
    open.security = "OPEN";
    EXPECT_EQ(fieldMap(open).at("key_mgmt"), "NONE");

    WirelessNetwork owe;
    owe.ssid = "Cafe";
    owe.security = "ENHANCED_OPEN";
    const auto fields = fieldMap(owe);
    EXPECT_EQ(fields.at("key_mgmt"), "OWE");
    EXPECT_EQ(fields.at("ieee80211w"), "2");
}

TEST(WirelessTest, EnterprisePeapFields)
{
    WirelessNetwork network;
    network.ssid = "Corp";
    network.security = "WPA2_ENTERPRISE";
    network.eapMethod = "PEAP";
    network.identity = "user@example.com";
    network.anonymousIdentity = "anonymous@example.com";
    network.password = "secret";
    network.caCertificate = "/etc/ssl/corp-ca.pem";
    const auto fields = fieldMap(network);
    EXPECT_EQ(fields.at("key_mgmt"), "WPA-EAP");
    EXPECT_EQ(fields.at("eap"), "PEAP");
    EXPECT_EQ(fields.at("identity"), "\"user@example.com\"");
    EXPECT_EQ(fields.at("anonymous_identity"), "\"anonymous@example.com\"");
    EXPECT_EQ(fields.at("phase2"), "\"auth=MSCHAPV2\"");
    EXPECT_EQ(fields.at("ca_cert"), "\"/etc/ssl/corp-ca.pem\"");
    EXPECT_EQ(fields.at("ieee80211w"), "1");
}

TEST(WirelessTest, EnterpriseTlsNeedsCertificates)
{
    WirelessNetwork network;
    network.ssid = "Corp";
    network.security = "WPA3_ENTERPRISE";
    network.eapMethod = "TLS";
    network.identity = "host.example.com";
    EXPECT_FALSE(wpaNetworkFields(network).has_value());
    network.clientCertificate = "/etc/ssl/host.pem";
    network.privateKey = "/etc/ssl/host.key";
    const auto fields = fieldMap(network);
    EXPECT_EQ(fields.at("client_cert"), "\"/etc/ssl/host.pem\"");
    EXPECT_EQ(fields.at("private_key"), "\"/etc/ssl/host.key\"");
    EXPECT_EQ(fields.count("password"), 0U);
    EXPECT_EQ(fields.at("ieee80211w"), "2");
}

TEST(WirelessTest, InvalidNetworksRejected)
{
    WirelessNetwork shortPassphrase = personalNetwork("WPA2_PERSONAL");
    shortPassphrase.passphrase = "short";
    EXPECT_FALSE(wpaNetworkFields(shortPassphrase).has_value());

    WirelessNetwork eapOnPersonal = personalNetwork("WPA2_PERSONAL");
    eapOnPersonal.eapMethod = "PEAP";
    EXPECT_FALSE(wpaNetworkFields(eapOnPersonal).has_value());

    WirelessNetwork passphraseOnOpen;
    passphraseOnOpen.ssid = "Cafe";
    passphraseOnOpen.security = "OPEN";
    passphraseOnOpen.passphrase = "correct horse";
    EXPECT_FALSE(wpaNetworkFields(passphraseOnOpen).has_value());

    WirelessNetwork newlineSsid = personalNetwork("WPA2_PERSONAL");
    newlineSsid.ssid = "Home\nNet";
    EXPECT_FALSE(wpaNetworkFields(newlineSsid).has_value());

    WirelessNetwork badBssid = personalNetwork("WPA2_PERSONAL");
    badBssid.bssid = "not-a-mac";
    EXPECT_FALSE(wpaNetworkFields(badBssid).has_value());

    WirelessNetwork unknown = personalNetwork("WEP");
    EXPECT_FALSE(wpaNetworkFields(unknown).has_value());
}

TEST(WirelessTest, QuoteEscapes)
{
    EXPECT_EQ(wpaQuote("plain"), "\"plain\"");
    EXPECT_EQ(wpaQuote("a\"b\\c"), "\"a\\\"b\\\\c\"");
}

TEST(WirelessTest, ParseStatusCompleted)
{
    auto state = parseWpaStatus(
        "bssid=aa:bb:cc:dd:ee:ff\n"
        "freq=5180\n"
        "ssid=Home Net\n"
        "id=0\n"
        "mode=station\n"
        "pairwise_cipher=CCMP\n"
        "group_cipher=CCMP\n"
        "key_mgmt=WPA2-PSK\n"
        "wpa_state=COMPLETED\n"
        "address=11:22:33:44:55:66\n");
    ASSERT_TRUE(state.has_value());
    EXPECT_TRUE(state->wpaSupplicantAvailable);
    EXPECT_EQ(state->clientState, "AUTHENTICATED");
    EXPECT_EQ(state->ssid.value_or(""), "Home Net");
    EXPECT_EQ(state->bssid.value_or(""), "aa:bb:cc:dd:ee:ff");
    EXPECT_EQ(state->frequency, 5180U);
    EXPECT_EQ(state->channel, 36U);
    EXPECT_EQ(state->operatingFrequency, "FREQ_5GHZ");
    EXPECT_EQ(state->keyManagement, "WPA2-PSK");
}

TEST(WirelessTest, ParseStatusDisconnectedClearsAssociation)
{
    auto state = parseWpaStatus(
        "ssid=Home Net\nwpa_state=DISCONNECTED\n");
    ASSERT_TRUE(state.has_value());
    EXPECT_EQ(state->clientState, "INACTIVE");
    EXPECT_FALSE(state->ssid.has_value());
    EXPECT_FALSE(parseWpaStatus("ssid=Home\n").has_value());
}

TEST(WirelessTest, ParseWpaScanResults)
{
    auto results = parseWpaScanResults(
        "bssid / frequency / signal level / flags / ssid\n"
        "aa:bb:cc:dd:ee:ff\t5180\t-52\t[WPA2-PSK-CCMP][ESS]\tHome Net\n"
        "aa:bb:cc:dd:ee:00\t2412\t-70\t[RSN-SAE-CCMP][ESS]\tHome3\n"
        "aa:bb:cc:dd:ee:01\t2437\t-80\t[WPA2-PSK-CCMP][RSN-SAE-CCMP]"
        "[ESS]\tTransition\n"
        "aa:bb:cc:dd:ee:02\t2462\t-60\t[ESS]\tCafe\n"
        "aa:bb:cc:dd:ee:03\t2462\t-60\t[WEP][ESS]\tOld\n"
        "aa:bb:cc:dd:ee:04\t5180\t-65\t[WPA2-EAP-CCMP][ESS]\tCorp\n");
    ASSERT_TRUE(results.has_value());
    ASSERT_EQ(results->size(), 6U);
    EXPECT_EQ(results->at(0).security, "WPA2_PERSONAL");
    EXPECT_EQ(results->at(0).signalDb.value_or(0), -52);
    EXPECT_EQ(results->at(0).channel, 36U);
    EXPECT_EQ(results->at(1).security, "WPA3_SAE");
    EXPECT_EQ(results->at(1).operatingFrequency, "FREQ_2GHZ");
    EXPECT_EQ(results->at(2).security, "WPA3_2_SAE_TRANSITION");
    EXPECT_EQ(results->at(3).security, "OPEN");
    EXPECT_EQ(results->at(4).security, ""); // WEP is not mislabeled
    EXPECT_EQ(results->at(5).security, "WPA2_ENTERPRISE");
}

TEST(WirelessTest, SecurityFromRsnIe)
{
    // RSN IE: version, group CCMP, pairwise CCMP, AKM PSK.
    const std::vector<std::uint8_t> rsnPsk = {
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00,
        0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02,
        0x00, 0x00};
    auto [security, akms] = securityFromIes(true, rsnPsk, {});
    EXPECT_EQ(security, "WPA2_PERSONAL");
    ASSERT_EQ(akms.size(), 1U);
    EXPECT_EQ(akms[0], "PSK");

    // AKM SAE + PSK: transition mode.
    const std::vector<std::uint8_t> rsnTransition = {
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00,
        0x00, 0x0f, 0xac, 0x04, 0x02, 0x00, 0x00, 0x0f, 0xac, 0x08,
        0x00, 0x0f, 0xac, 0x02, 0x0c, 0x00};
    std::tie(security, akms) = securityFromIes(true, rsnTransition, {});
    EXPECT_EQ(security, "WPA3_2_SAE_TRANSITION");
    EXPECT_EQ(akms.size(), 2U);

    std::tie(security, akms) = securityFromIes(false, {}, {});
    EXPECT_EQ(security, "OPEN");
    std::tie(security, akms) = securityFromIes(true, {}, {});
    EXPECT_EQ(security, ""); // privacy, no RSN/WPA: WEP, unmapped
}

TEST(WirelessTest, ParseNet80211ScanResults)
{
    // One record: SSID "Home", RSN-PSK IE, 5 GHz, rssi -52.
    const std::uint8_t rsnIe[] = {48, 20, 0x01, 0x00, 0x00, 0x0f, 0xac,
        0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00,
        0x0f, 0xac, 0x02, 0x00, 0x00};
    std::vector<std::uint8_t> buffer(
        sizeof(ieee80211req_scan_result) + 4 + sizeof(rsnIe) + 4, 0);
    ieee80211req_scan_result record{};
    record.isr_ie_off = sizeof(ieee80211req_scan_result);
    record.isr_ie_len = sizeof(rsnIe);
    record.isr_freq = 5180;
    record.isr_flags = IEEE80211_CHAN_5GHZ;
    record.isr_rssi = -52;
    record.isr_noise = -95;
    record.isr_intval = 100;
    record.isr_capinfo = IEEE80211_CAPINFO_ESS | IEEE80211_CAPINFO_PRIVACY;
    const std::uint8_t bssid[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    std::memcpy(record.isr_bssid, bssid, sizeof(bssid));
    record.isr_ssid_len = 4;
    record.isr_len = static_cast<std::uint16_t>(
        (sizeof(ieee80211req_scan_result) + 4 + sizeof(rsnIe) + 3) & ~3U);
    std::memcpy(buffer.data(), &record, sizeof(record));
    std::memcpy(buffer.data() + record.isr_ie_off, "Home", 4);
    std::memcpy(buffer.data() + record.isr_ie_off + 4, rsnIe, sizeof(rsnIe));

    const auto results
        = parseNet80211ScanResults(buffer.data(), record.isr_len);
    ASSERT_EQ(results.size(), 1U);
    EXPECT_EQ(results[0].bssid, "aa:bb:cc:dd:ee:ff");
    EXPECT_EQ(results[0].ssid.value_or(""), "Home");
    EXPECT_EQ(results[0].frequency, 5180U);
    EXPECT_EQ(results[0].channel, 36U);
    EXPECT_EQ(results[0].operatingFrequency, "FREQ_5GHZ");
    EXPECT_EQ(results[0].signalDb.value_or(0), -52);
    EXPECT_EQ(results[0].noiseDb.value_or(0), -95);
    EXPECT_EQ(results[0].security, "WPA2_PERSONAL");
    EXPECT_TRUE(results[0].privacy);

    // Truncated buffer decodes nothing, does not crash.
    EXPECT_TRUE(parseNet80211ScanResults(buffer.data(), 8).empty());
}

TEST(WirelessTest, ChannelAndBand)
{
    EXPECT_EQ(channelForFrequency(2412), 1U);
    EXPECT_EQ(channelForFrequency(2484), 14U);
    EXPECT_EQ(channelForFrequency(5180), 36U);
    EXPECT_EQ(channelForFrequency(5955), 1U);
    EXPECT_EQ(channelForFrequency(1234), 0U);
    EXPECT_EQ(operatingFrequencyFor(2437), "FREQ_2GHZ");
    EXPECT_EQ(operatingFrequencyFor(5180), "FREQ_5GHZ");
    EXPECT_EQ(operatingFrequencyFor(6100), "FREQ_6GHZ");
    EXPECT_EQ(operatingFrequencyFor(900), "");
}

TEST(WirelessTest, FastTransitionAndFilsFields)
{
    auto personal = personalNetwork("WPA2_PERSONAL");
    personal.fastTransition = true;
    EXPECT_EQ(fieldMap(personal).at("key_mgmt"), "WPA-PSK FT-PSK");

    WirelessNetwork enterprise;
    enterprise.ssid = "Corp";
    enterprise.security = "WPA3_ENTERPRISE";
    enterprise.eapMethod = "PEAP";
    enterprise.identity = "user@example.com";
    enterprise.password = "secret";
    enterprise.fastTransition = true;
    enterprise.fils = true;
    const auto fields = fieldMap(enterprise);
    EXPECT_EQ(fields.at("key_mgmt"), "FT-FILS-SHA256 FILS-SHA256 WPA-EAP");
    EXPECT_EQ(fields.at("erp"), "1");

    auto filsPersonal = personalNetwork("WPA3_SAE");
    filsPersonal.fils = true;
    EXPECT_FALSE(wpaNetworkFields(filsPersonal).has_value());
}

TEST(WirelessTest, EapSimAkaFastFields)
{
    WirelessNetwork sim;
    sim.ssid = "Carrier";
    sim.security = "WPA2_ENTERPRISE";
    sim.eapMethod = "AKA_PRIME";
    sim.identity = "0user@carrier.example";
    sim.pin = "1234";
    const auto simFields = fieldMap(sim);
    EXPECT_EQ(simFields.at("eap"), "AKA'");
    EXPECT_EQ(simFields.at("pin"), "\"1234\"");
    EXPECT_EQ(simFields.count("password"), 0U);

    WirelessNetwork fast;
    fast.ssid = "Corp";
    fast.security = "WPA2_ENTERPRISE";
    fast.eapMethod = "FAST";
    fast.identity = "user@example.com";
    fast.phase1 = "fast_provisioning=2";
    fast.pacFile = "/var/run/stelleri/fast.pac";
    const auto fastFields = fieldMap(fast);
    EXPECT_EQ(fastFields.at("eap"), "FAST");
    EXPECT_EQ(fastFields.at("phase1"), "\"fast_provisioning=2\"");
    EXPECT_EQ(fastFields.at("pac_file"), "\"/var/run/stelleri/fast.pac\"");
    EXPECT_EQ(fastFields.count("password"), 0U);
}

TEST(WirelessTest, IbssMeshMonitorModes)
{
    WirelessNetwork ibss;
    ibss.ssid = "adhoc";
    ibss.security = "OPEN";
    ibss.frequencies = {2437};
    auto fields = wpaNetworkFields(ibss, "ibss");
    ASSERT_TRUE(fields.has_value());
    std::map<std::string, std::string> map(fields->begin(), fields->end());
    EXPECT_EQ(map.at("mode"), "1");
    EXPECT_EQ(map.at("frequency"), "2437");

    WirelessNetwork mesh;
    mesh.ssid = "meshnet";
    mesh.security = "WPA3_SAE";
    mesh.passphrase = "correct horse";
    EXPECT_FALSE(wpaNetworkFields(mesh, "mesh").has_value()); // no frequency
    mesh.frequencies = {5180};
    fields = wpaNetworkFields(mesh, "mesh");
    ASSERT_TRUE(fields.has_value());
    map = std::map<std::string, std::string>(fields->begin(), fields->end());
    EXPECT_EQ(map.at("mode"), "5");

    // adhoc is the ifconfig spelling of the same IBSS mode.
    fields = wpaNetworkFields(ibss, "adhoc");
    ASSERT_TRUE(fields.has_value());
    map = std::map<std::string, std::string>(fields->begin(), fields->end());
    EXPECT_EQ(map.at("mode"), "1");

    // Monitor/hostap/wds take no wpa_supplicant network block.
    EXPECT_FALSE(wpaNetworkFields(ibss, "monitor").has_value());
    EXPECT_FALSE(wpaNetworkFields(ibss, "hostap").has_value());
    EXPECT_FALSE(wpaNetworkFields(ibss, "wds").has_value());
    EXPECT_FALSE(wpaNetworkFields(ibss, "bogus").has_value());
}

TEST(WirelessTest, UnresolvedKeystoreRefRejected)
{
    auto network = personalNetwork("WPA2_PERSONAL");
    network.passphrase.reset();
    network.passphraseKeystoreRef = "home-psk";
    auto fields = wpaNetworkFields(network);
    ASSERT_FALSE(fields.has_value());
    EXPECT_NE(fields.error().message.find("home-psk"), std::string::npos);
}

TEST(WirelessTest, SupplicantConfigGeneration)
{
    WirelessConfig config;
    config.country = "US";
    config.scanIntervalSeconds = 15;
    config.bgscanThresholdDb = -70;
    config.networks.push_back(personalNetwork("WPA2_PERSONAL"));
    auto text = wpaSupplicantConfig("wlan0", config);
    ASSERT_TRUE(text.has_value()) << text.error().message;
    EXPECT_NE(text->find("ctrl_interface=/var/run/wpa_supplicant"),
        std::string::npos);
    EXPECT_NE(text->find("country=US"), std::string::npos);
    EXPECT_NE(text->find("scan_interval=15"), std::string::npos);
    EXPECT_NE(text->find("network={"), std::string::npos);
    EXPECT_NE(text->find("bgscan=\"simple:30:-70:300\""), std::string::npos);
    EXPECT_FALSE(wpaSupplicantConfig("wlan/0", config).has_value());
}

TEST(WirelessTest, ParseWlanDevices)
{
    EXPECT_EQ(parseWlanDevices("iwlwifi0 ath0\n"),
        (std::vector<std::string>{"iwlwifi0", "ath0"}));
    EXPECT_EQ(parseWlanDevices(""), std::vector<std::string>{});
    EXPECT_EQ(parseWlanDevices("  rtwn0  rtwn0 iwn0 "),
        (std::vector<std::string>{"rtwn0", "iwn0"}));
    EXPECT_EQ(wirelessDriverName("iwlwifi0"), "iwlwifi");
    EXPECT_EQ(wirelessDriverName("ath0"), "ath");
    EXPECT_EQ(wirelessDriverName("urtwn1"), "urtwn");
}

TEST(WirelessTest, RadioCapabilityDecoding)
{
    const std::uint32_t caps = IEEE80211_C_STA | IEEE80211_C_IBSS
        | IEEE80211_C_HOSTAP | IEEE80211_C_MONITOR;
    EXPECT_EQ(wirelessSupportedModes(caps),
        (std::vector<std::string>{"station", "adhoc", "monitor",
            "hostap"}));
    EXPECT_TRUE(wirelessSupportedModes(0).empty());
#ifdef IEEE80211_C_BGSCAN
    EXPECT_EQ(wirelessCapabilities(IEEE80211_C_BGSCAN),
        (std::vector<std::string>{"background-scan"}));
#endif
#ifdef IEEE80211_CRYPTO_AES_CCM
    EXPECT_EQ(wirelessCryptoCapabilities(IEEE80211_CRYPTO_AES_CCM),
        (std::vector<std::string>{"aes-ccm"}));
#endif
}

TEST(WirelessTest, RadioConfigValidation)
{
    WirelessRadioConfig config;
    EXPECT_TRUE(validateWirelessRadioConfig("iwlwifi0", config)
                    .has_value());
    config.country = "US";
    config.regdomain = "FCC";
    config.txPowerMaxDb = 15.5;
    EXPECT_TRUE(validateWirelessRadioConfig("iwlwifi0", config)
                    .has_value());

    config.country = "usa";
    EXPECT_FALSE(validateWirelessRadioConfig("iwlwifi0", config)
                     .has_value());
    config.country = "US";
    config.regdomain = "fcc";
    EXPECT_FALSE(validateWirelessRadioConfig("iwlwifi0", config)
                     .has_value());
    config.regdomain = "FCC";
    config.txPowerMaxDb = 15.3; // not a .5 dB step
    EXPECT_FALSE(validateWirelessRadioConfig("iwlwifi0", config)
                     .has_value());
    config.txPowerMaxDb = 40.0;
    EXPECT_FALSE(validateWirelessRadioConfig("iwlwifi0", config)
                     .has_value());
    EXPECT_FALSE(validateWirelessRadioConfig("", WirelessRadioConfig{})
                     .has_value());
    // Empty desired config applies as a no-op (no kernel unset).
    EXPECT_TRUE(applyWirelessRadio("iwlwifi0", WirelessRadioConfig{},
                    WirelessRadioConfig{})
                    .has_value());
}

TEST(WirelessTest, NonUtf8SsidHexEncoding)
{
    WirelessNetwork network;
    network.ssid = "placeholder";
    network.ssidOctets = std::string("\xff\xfe" "A", 3);
    network.security = "OPEN";
    EXPECT_EQ(effectiveSsid(network), std::string("\xff\xfe" "A", 3));
    // Unquoted hex: the form wpa_supplicant/hostapd accept for
    // arbitrary SSID octets.
    EXPECT_EQ(fieldMap(network).at("ssid"), "fffe41");

    WirelessConfig config;
    config.mode = "hostap";
    config.networks.push_back(network);
    auto text = hostapdConfig("wlan0", config);
    ASSERT_TRUE(text.has_value()) << text.error().message;
    EXPECT_NE(text->find("ssid2=fffe41\n"), std::string::npos);

    // Oversize octets are rejected, not truncated.
    network.ssidOctets = std::string(33, 'x');
    EXPECT_FALSE(wpaNetworkFields(network).has_value());
}

TEST(WirelessTest, PemEncodeAndUnresolvedAsymmetricRef)
{
    EXPECT_EQ(pemEncode("PRIVATE KEY", std::string("\x30\x03\x02\x01\x01", 5)),
        "-----BEGIN PRIVATE KEY-----\nMAMCAQE=\n"
        "-----END PRIVATE KEY-----\n");

    WirelessNetwork network;
    network.ssid = "Corp";
    network.security = "WPA2_ENTERPRISE";
    network.eapMethod = "TLS";
    network.identity = "host.example.com";
    network.asymmetricKeyRef = "host-key";
    network.certificateRef = "host-cert";
    auto fields = wpaNetworkFields(network);
    ASSERT_FALSE(fields.has_value());
    EXPECT_NE(fields.error().message.find("host-key"),
        std::string::npos);

    // Resolved PEM without materialized paths is also an error:
    // PEM never goes over the control socket inline.
    network.privateKeyPem = "pem";
    network.clientCertificatePem = "pem";
    EXPECT_FALSE(wpaNetworkFields(network).has_value());
    network.privateKey = "/var/run/stelleri/wlan0-net0-private-key.pem";
    network.clientCertificate
        = "/var/run/stelleri/wlan0-net0-client-cert.pem";
    const auto resolved = fieldMap(network);
    EXPECT_EQ(resolved.at("private_key"),
        "\"/var/run/stelleri/wlan0-net0-private-key.pem\"");
}

TEST(WirelessTest, HostapdConfigGeneration)
{
    WirelessConfig config;
    config.mode = "hostap";
    config.country = "US";
    WirelessNetwork network;
    network.ssid = "Home AP";
    network.security = "WPA3_2_SAE_TRANSITION";
    network.passphrase = "correct horse";
    network.hidden = true;
    config.networks.push_back(network);
    config.hostap = WirelessHostapConfig{};
    config.hostap->channel = 36;
    config.hostap->maxNumSta = 16;
    auto text = hostapdConfig("wlan0", config);
    ASSERT_TRUE(text.has_value()) << text.error().message;
    EXPECT_NE(text->find("interface=wlan0\n"), std::string::npos);
    EXPECT_NE(text->find("driver=bsd\n"), std::string::npos);
    EXPECT_NE(text->find("ctrl_interface=/var/run/hostapd\n"),
        std::string::npos);
    EXPECT_NE(text->find("ssid2=\"Home AP\"\n"), std::string::npos);
    EXPECT_NE(text->find("hw_mode=a\n"), std::string::npos);
    EXPECT_NE(text->find("channel=36\n"), std::string::npos);
    EXPECT_NE(text->find("country_code=US\n"), std::string::npos);
    EXPECT_NE(text->find("ieee80211n=1\n"), std::string::npos);
    EXPECT_NE(text->find("ieee80211ac=1\n"), std::string::npos);
    EXPECT_NE(text->find("ignore_broadcast_ssid=1\n"),
        std::string::npos);
    EXPECT_NE(text->find("max_num_sta=16\n"), std::string::npos);
    EXPECT_NE(text->find("wpa_key_mgmt=WPA-PSK SAE\n"),
        std::string::npos);
    EXPECT_NE(text->find("wpa_passphrase=correct horse\n"),
        std::string::npos);
    EXPECT_NE(text->find("sae_password=correct horse\n"),
        std::string::npos);
    EXPECT_NE(text->find("ieee80211w=2\n"), std::string::npos);

    // Enterprise authenticator needs RADIUS server + secret.
    config.networks[0].security = "WPA2_ENTERPRISE";
    config.networks[0].passphrase.reset();
    EXPECT_FALSE(hostapdConfig("wlan0", config).has_value());
    config.hostap->radiusAuthServer = "192.0.2.1";
    config.hostap->radiusAuthSecret = "radius-secret";
    text = hostapdConfig("wlan0", config);
    ASSERT_TRUE(text.has_value()) << text.error().message;
    EXPECT_NE(text->find("wpa_key_mgmt=WPA-EAP\n"), std::string::npos);
    EXPECT_NE(text->find("ieee8021x=1\n"), std::string::npos);
    EXPECT_NE(text->find("auth_server_addr=192.0.2.1\n"),
        std::string::npos);
    EXPECT_NE(text->find("auth_server_port=1812\n"),
        std::string::npos);

    // Exactly one BSS; station mode and multi-network rejected.
    config.networks.push_back(config.networks[0]);
    EXPECT_FALSE(hostapdConfig("wlan0", config).has_value());
    config.networks.pop_back();
    config.mode = "station";
    EXPECT_FALSE(hostapdConfig("wlan0", config).has_value());

    // Open AP carries no wpa lines.
    config.mode = "hostap";
    config.networks[0].security = "OPEN";
    config.hostap->radiusAuthServer.reset();
    config.hostap->radiusAuthSecret.reset();
    text = hostapdConfig("wlan0", config);
    ASSERT_TRUE(text.has_value()) << text.error().message;
    EXPECT_EQ(text->find("wpa="), std::string::npos);
}

TEST(WirelessTest, ScanResultSsidOctets)
{
    auto results = parseWpaScanResults(
        "bssid / frequency / signal level / flags / ssid\n"
        "aa:bb:cc:dd:ee:ff\t5180\t-52\t[ESS]\tHome\n");
    ASSERT_TRUE(results.has_value());
    ASSERT_EQ(results->size(), 1U);
    EXPECT_EQ(results->at(0).ssidOctets.value_or(""), "Home");
    EXPECT_EQ(results->at(0).ssid.value_or(""), "Home");
}
