#include "client/Lldp.hpp"
#include "client/Netconf.hpp"

#include <libyang/log.h>
#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include <format>
#include <stdexcept>

namespace py = pybind11;

namespace {

// A subtree filter is [(path, value_or_None), ...] (a bare path
// string is a containment/selection node). Structured nodes only;
// never XML text.
std::vector<stelleri::client::SubtreeFilterNode> subtreeFilterFromList(
    const py::handle& value, const char* name)
{
    std::vector<stelleri::client::SubtreeFilterNode> result;
    for (const auto& item : py::cast<py::list>(value)) {
        stelleri::client::SubtreeFilterNode node;
        if (py::isinstance<py::str>(item)) {
            node.path = py::cast<std::string>(item);
        } else {
            auto tuple = py::cast<py::tuple>(item);
            if (tuple.size() < 1 || tuple.size() > 2) {
                throw std::runtime_error(std::format("{} entries must be (path[, value_or_None])", std::string(name)));
            }
            node.path = py::cast<std::string>(tuple[0]);
            if (tuple.size() == 2 && !tuple[1].is_none()) {
                node.value = py::cast<std::string>(tuple[1]);
            }
        }
        result.push_back(std::move(node));
    }
    return result;
}

stelleri::client::SubscriptionRequest subscriptionRequestFromKwargs(const py::kwargs& kwargs)
{
    stelleri::client::SubscriptionRequest request;
    auto text = [&kwargs](const char* name) -> std::optional<std::string> {
        if (!kwargs.contains(name) || kwargs[name].is_none()) {
            return std::nullopt;
        }
        return py::cast<std::string>(kwargs[name]);
    };
    auto number32 = [&kwargs](const char* name) -> std::optional<std::uint32_t> {
        if (!kwargs.contains(name) || kwargs[name].is_none()) {
            return std::nullopt;
        }
        return py::cast<std::uint32_t>(kwargs[name]);
    };
    auto number8 = [&kwargs](const char* name) -> std::optional<std::uint8_t> {
        if (!kwargs.contains(name) || kwargs[name].is_none()) {
            return std::nullopt;
        }
        return py::cast<std::uint8_t>(kwargs[name]);
    };
    request.stream = text("stream");
    request.replayStartTime = text("replay_start_time");
    request.streamFilterName = text("stream_filter_name");
    request.streamXpathFilter = text("stream_xpath_filter");
    if (kwargs.contains("stream_subtree_filter")
        && !kwargs["stream_subtree_filter"].is_none()) {
        request.streamSubtreeFilter = subtreeFilterFromList(
            kwargs["stream_subtree_filter"], "stream_subtree_filter");
    }
    request.datastore = text("datastore");
    request.selectionFilterRef = text("selection_filter_ref");
    request.datastoreXpathFilter = text("datastore_xpath_filter");
    if (kwargs.contains("datastore_subtree_filter")
        && !kwargs["datastore_subtree_filter"].is_none()) {
        request.datastoreSubtreeFilter = subtreeFilterFromList(
            kwargs["datastore_subtree_filter"], "datastore_subtree_filter");
    }
    request.stopTime = text("stop_time");
    request.encoding = text("encoding");
    request.dscp = number8("dscp");
    request.weighting = number8("weighting");
    request.dependency = number32("dependency");
    const auto trigger = text("trigger");
    if (trigger) {
        if (*trigger == "periodic") {
            request.trigger.kind = stelleri::client::YangPushTrigger::Kind::Periodic;
        } else if (*trigger == "on-change") {
            request.trigger.kind = stelleri::client::YangPushTrigger::Kind::OnChange;
        } else {
            throw std::runtime_error("trigger must be 'periodic' or 'on-change'");
        }
    }
    request.trigger.periodCentiseconds = number32("period_centiseconds");
    request.trigger.anchorTime = text("anchor_time");
    request.trigger.dampeningPeriodCentiseconds = number32("dampening_period_centiseconds");
    if (kwargs.contains("sync_on_start") && !kwargs["sync_on_start"].is_none()) {
        request.trigger.syncOnStart = py::cast<bool>(kwargs["sync_on_start"]);
    }
    if (kwargs.contains("excluded_changes") && !kwargs["excluded_changes"].is_none()) {
        request.trigger.excludedChanges
            = py::cast<std::vector<std::string>>(kwargs["excluded_changes"]);
    }
    return request;
}

bool kwBool(const py::kwargs& kwargs, const char* name, bool fallback)
{
    return kwargs.contains(name) && !kwargs[name].is_none()
        ? py::cast<bool>(kwargs[name])
        : fallback;
}

template <typename T>
std::optional<T> kwOpt(const py::dict& dict, const char* name)
{
    if (!dict.contains(name) || dict[name].is_none()) {
        return std::nullopt;
    }
    return py::cast<T>(dict[name]);
}

std::vector<std::string> kwList(const py::dict& dict, const char* name)
{
    if (!dict.contains(name) || dict[name].is_none()) {
        return {};
    }
    return py::cast<std::vector<std::string>>(dict[name]);
}

std::vector<stelleri::client::LeafEdit> leafEditsFromList(const py::list& edits)
{
    std::vector<stelleri::client::LeafEdit> result;
    for (const auto& item : edits) {
        auto tuple = py::cast<py::tuple>(item);
        if (tuple.size() < 2 || tuple.size() > 3) {
            throw std::runtime_error("leaf edit must be (path, value_or_None[, operation])");
        }
        stelleri::client::LeafEdit edit;
        edit.path = py::cast<std::string>(tuple[0]);
        if (!tuple[1].is_none()) {
            edit.value = py::cast<std::string>(tuple[1]);
        }
        if (tuple.size() == 3) {
            edit.operation = py::cast<std::string>(tuple[2]);
        }
        result.push_back(std::move(edit));
    }
    return result;
}

stelleri::client::SystemEdit systemEditFromDict(const py::dict& kwargs)
{
    stelleri::client::SystemEdit edit;
    edit.contact = kwOpt<std::string>(kwargs, "contact");
    edit.hostname = kwOpt<std::string>(kwargs, "hostname");
    edit.location = kwOpt<std::string>(kwargs, "location");
    edit.timezoneName = kwOpt<std::string>(kwargs, "timezone_name");
    edit.timezoneUtcOffset = kwOpt<std::int32_t>(kwargs, "timezone_utc_offset");
    edit.ntpEnabled = kwOpt<bool>(kwargs, "ntp_enabled");
    edit.dnsSearch = kwList(kwargs, "dns_search");
    edit.removeDnsSearch = kwList(kwargs, "remove_dns_search");
    edit.dnsTimeout = kwOpt<std::uint32_t>(kwargs, "dns_timeout");
    edit.dnsAttempts = kwOpt<std::uint32_t>(kwargs, "dns_attempts");
    edit.removeFields = kwList(kwargs, "remove_fields");
    if (kwargs.contains("ntp_servers") && !kwargs["ntp_servers"].is_none()) {
        for (const auto& item : py::cast<py::list>(kwargs["ntp_servers"])) {
            auto dict = py::cast<py::dict>(item);
            stelleri::client::SystemEdit::NtpServer server;
            server.name = py::cast<std::string>(dict["name"]);
            server.address = kwOpt<std::string>(dict, "address");
            server.associationType = kwOpt<std::string>(dict, "association_type");
            server.iburst = kwOpt<bool>(dict, "iburst");
            server.prefer = kwOpt<bool>(dict, "prefer");
            server.remove = kwOpt<bool>(dict, "remove").value_or(false);
            edit.ntpServers.push_back(std::move(server));
        }
    }
    if (kwargs.contains("dns_servers") && !kwargs["dns_servers"].is_none()) {
        for (const auto& item : py::cast<py::list>(kwargs["dns_servers"])) {
            auto dict = py::cast<py::dict>(item);
            stelleri::client::SystemEdit::DnsServer server;
            server.name = py::cast<std::string>(dict["name"]);
            server.address = kwOpt<std::string>(dict, "address");
            server.remove = kwOpt<bool>(dict, "remove").value_or(false);
            edit.dnsServers.push_back(std::move(server));
        }
    }
    if (kwargs.contains("gps_devices") && !kwargs["gps_devices"].is_none()) {
        for (const auto& item : py::cast<py::list>(kwargs["gps_devices"])) {
            auto dict = py::cast<py::dict>(item);
            stelleri::client::SystemEdit::GpsDevice device;
            device.name = py::cast<std::string>(dict["name"]);
            device.path = kwOpt<std::string>(dict, "path");
            device.remove = kwOpt<bool>(dict, "remove").value_or(false);
            edit.gpsDevices.push_back(std::move(device));
        }
    }
    return edit;
}

stelleri::client::NacmEdit nacmEditFromDict(const py::dict& kwargs)
{
    stelleri::client::NacmEdit edit;
    edit.enableNacm = kwOpt<bool>(kwargs, "enable_nacm");
    edit.readDefault = kwOpt<std::string>(kwargs, "read_default");
    edit.writeDefault = kwOpt<std::string>(kwargs, "write_default");
    edit.execDefault = kwOpt<std::string>(kwargs, "exec_default");
    edit.enableExternalGroups = kwOpt<bool>(kwargs, "enable_external_groups");
    edit.removeFields = kwList(kwargs, "remove_fields");
    if (kwargs.contains("groups") && !kwargs["groups"].is_none()) {
        for (const auto& item : py::cast<py::list>(kwargs["groups"])) {
            auto dict = py::cast<py::dict>(item);
            stelleri::client::NacmEdit::Group group;
            group.name = py::cast<std::string>(dict["name"]);
            group.userNames = kwList(dict, "user_names");
            group.removeUserNames = kwList(dict, "remove_user_names");
            group.remove = kwOpt<bool>(dict, "remove").value_or(false);
            edit.groups.push_back(std::move(group));
        }
    }
    if (kwargs.contains("rule_lists") && !kwargs["rule_lists"].is_none()) {
        for (const auto& item : py::cast<py::list>(kwargs["rule_lists"])) {
            auto dict = py::cast<py::dict>(item);
            stelleri::client::NacmEdit::RuleList list;
            list.name = py::cast<std::string>(dict["name"]);
            list.groups = kwList(dict, "groups");
            list.removeGroups = kwList(dict, "remove_groups");
            list.remove = kwOpt<bool>(dict, "remove").value_or(false);
            if (dict.contains("rules") && !dict["rules"].is_none()) {
                for (const auto& ruleItem : py::cast<py::list>(dict["rules"])) {
                    auto ruleDict = py::cast<py::dict>(ruleItem);
                    stelleri::client::NacmEdit::Rule rule;
                    rule.name = py::cast<std::string>(ruleDict["name"]);
                    rule.moduleName = kwOpt<std::string>(ruleDict, "module_name");
                    rule.rpcName = kwOpt<std::string>(ruleDict, "rpc_name");
                    rule.notificationName = kwOpt<std::string>(ruleDict, "notification_name");
                    rule.path = kwOpt<std::string>(ruleDict, "path");
                    rule.accessOperations = kwOpt<std::string>(ruleDict, "access_operations");
                    rule.action = kwOpt<std::string>(ruleDict, "action");
                    rule.comment = kwOpt<std::string>(ruleDict, "comment");
                    rule.remove = kwOpt<bool>(ruleDict, "remove").value_or(false);
                    list.rules.push_back(std::move(rule));
                }
            }
            edit.ruleLists.push_back(std::move(list));
        }
    }
    return edit;
}

stelleri::client::IpfwEdit ipfwEditFromDict(const py::dict& kwargs)
{
    stelleri::client::IpfwEdit edit;
    if (kwargs.contains("nat44") && !kwargs["nat44"].is_none()) {
        for (const auto& item : py::cast<py::list>(kwargs["nat44"])) {
            auto dict = py::cast<py::dict>(item);
            stelleri::client::IpfwEdit::Nat44Instance instance;
            instance.instance = py::cast<std::uint16_t>(dict["instance"]);
            instance.address = kwOpt<std::string>(dict, "address");
            instance.interface = kwOpt<std::string>(dict, "interface");
            instance.remove = kwOpt<bool>(dict, "remove").value_or(false);
            edit.nat44.push_back(std::move(instance));
        }
    }
    if (kwargs.contains("pipes") && !kwargs["pipes"].is_none()) {
        for (const auto& item : py::cast<py::list>(kwargs["pipes"])) {
            auto dict = py::cast<py::dict>(item);
            stelleri::client::IpfwEdit::Pipe pipe;
            pipe.pipe = py::cast<std::uint16_t>(dict["pipe"]);
            pipe.bandwidth = kwOpt<std::uint32_t>(dict, "bandwidth");
            pipe.delay = kwOpt<std::uint32_t>(dict, "delay");
            pipe.burst = kwOpt<std::uint64_t>(dict, "burst");
            pipe.queueSlots = kwOpt<std::uint32_t>(dict, "queue_slots");
            pipe.queueBytes = kwOpt<std::uint32_t>(dict, "queue_bytes");
            pipe.packetLossRate = kwOpt<std::string>(dict, "packet_loss_rate");
            pipe.noerror = kwOpt<bool>(dict, "noerror");
            pipe.removeFields = kwList(dict, "remove_fields");
            pipe.remove = kwOpt<bool>(dict, "remove").value_or(false);
            edit.pipes.push_back(std::move(pipe));
        }
    }
    if (kwargs.contains("queues") && !kwargs["queues"].is_none()) {
        for (const auto& item : py::cast<py::list>(kwargs["queues"])) {
            auto dict = py::cast<py::dict>(item);
            stelleri::client::IpfwEdit::Queue queue;
            queue.queue = py::cast<std::uint16_t>(dict["queue"]);
            queue.pipe = kwOpt<std::uint16_t>(dict, "pipe");
            queue.weight = kwOpt<std::uint32_t>(dict, "weight");
            queue.queueSlots = kwOpt<std::uint32_t>(dict, "queue_slots");
            queue.queueBytes = kwOpt<std::uint32_t>(dict, "queue_bytes");
            queue.buckets = kwOpt<std::uint32_t>(dict, "buckets");
            queue.removeFields = kwList(dict, "remove_fields");
            queue.remove = kwOpt<bool>(dict, "remove").value_or(false);
            edit.queues.push_back(std::move(queue));
        }
    }
    return edit;
}


// Dict parsers for every typed edit: the single-domain apply_*
// methods and apply_edit_batch share them, so a domain edit means
// the same dict in both. Keys are the apply_* keyword names.
stelleri::client::InterfaceEdit interfaceEditFromDict(const py::dict& dict)
{
    stelleri::client::InterfaceEdit edit;
    edit.name = kwOpt<std::string>(dict, "name").value_or("");
    edit.type = kwOpt<std::string>(dict, "type");
    edit.description = kwOpt<std::string>(dict, "description");
    edit.enabled = kwOpt<bool>(dict, "enabled");
    edit.mtu = kwOpt<std::uint32_t>(dict, "mtu");
    edit.media = kwOpt<std::string>(dict, "media");
    edit.mediaOptions = kwList(dict, "media_options");
    edit.capabilities = kwList(dict, "capabilities");
    edit.networkInstance = kwOpt<std::string>(dict, "network_instance");
    edit.managed = kwOpt<bool>(dict, "managed");
    edit.cloneType = kwOpt<std::string>(dict, "clone_type");
    edit.parentInterface = kwOpt<std::string>(dict, "parent_interface");
    edit.vlanId = kwOpt<std::uint32_t>(dict, "vlan_id");
    edit.removeFields = kwList(dict, "remove_fields");
    edit.removeMediaOptions = kwList(dict, "remove_media_options");
    edit.removeCapabilities = kwList(dict, "remove_capabilities");
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    edit.linkUpDownTrapEnable = kwOpt<bool>(dict, "link_up_down_trap_enable");
    edit.memberInterfaces = kwList(dict, "member_interfaces");
    edit.removeMemberInterfaces = kwList(dict, "remove_member_interfaces");
    edit.laggProtocol = kwOpt<std::string>(dict, "lagg_protocol");
    edit.tunnelSource = kwOpt<std::string>(dict, "tunnel_source");
    edit.tunnelDestination = kwOpt<std::string>(dict, "tunnel_destination");
    edit.tunnelNetworkInstance = kwOpt<std::string>(dict, "tunnel_network_instance");
    edit.ipv4Enabled = kwOpt<bool>(dict, "ipv4_enabled");
    edit.ipv4Forwarding = kwOpt<bool>(dict, "ipv4_forwarding");
    edit.ipv6Enabled = kwOpt<bool>(dict, "ipv6_enabled");
    edit.ipv6Forwarding = kwOpt<bool>(dict, "ipv6_forwarding");
    edit.ipv6Mtu = kwOpt<std::uint32_t>(dict, "ipv6_mtu");
    edit.ipv4NetworkInstance = kwOpt<std::string>(dict, "ipv4_network_instance");
    edit.ipv6NetworkInstance = kwOpt<std::string>(dict, "ipv6_network_instance");
    edit.dupAddrDetectTransmits = kwOpt<std::uint32_t>(dict, "dup_addr_detect_transmits");
    edit.autoconfCreateGlobalAddresses
        = kwOpt<bool>(dict, "autoconf_create_global_addresses");
    edit.autoconfCreateTemporaryAddresses
        = kwOpt<bool>(dict, "autoconf_create_temporary_addresses");
    edit.temporaryValidLifetime = kwOpt<std::uint32_t>(dict, "temporary_valid_lifetime");
    edit.temporaryPreferredLifetime
        = kwOpt<std::uint32_t>(dict, "temporary_preferred_lifetime");
    auto stringMap = [&dict](const char* key) {
        std::map<std::string, std::string> result;
        if (dict.contains(key) && !dict[key].is_none()) {
            for (const auto& [k, v] : py::cast<py::dict>(dict[key])) {
                result[py::cast<std::string>(k)] = py::cast<std::string>(v);
            }
        }
        return result;
    };
    auto stringListMap = [&dict](const char* key) {
        std::map<std::string, std::vector<std::string>> result;
        if (dict.contains(key) && !dict[key].is_none()) {
            for (const auto& [k, v] : py::cast<py::dict>(dict[key])) {
                result[py::cast<std::string>(k)]
                    = py::cast<std::vector<std::string>>(v);
            }
        }
        return result;
    };
    edit.localLeaves = stringMap("local_leaves");
    edit.localLeafLists = stringListMap("local_leaf_lists");
    edit.removeLocalLeaves = stringMap("remove_local_leaves");
    edit.removeLocalLeafLists = stringListMap("remove_local_leaf_lists");
    return edit;
}

stelleri::client::LldpEdit lldpEditFromDict(const py::dict& dict)
{
    stelleri::client::LldpEdit edit;
    edit.enabled = kwOpt<bool>(dict, "enabled");
    edit.systemName = kwOpt<std::string>(dict, "system_name");
    edit.systemDescription = kwOpt<std::string>(dict, "system_description");
    edit.helloTimer = kwOpt<std::uint32_t>(dict, "hello_timer");
    edit.ttl = kwOpt<std::uint32_t>(dict, "ttl");
    edit.interfaceName = kwOpt<std::string>(dict, "interface_name");
    edit.interfaceEnabled = kwOpt<bool>(dict, "interface_enabled");
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    edit.chassisId = kwOpt<std::string>(dict, "chassis_id");
    edit.chassisIdType = kwOpt<std::string>(dict, "chassis_id_type");
    edit.managementInterface = kwOpt<std::string>(dict, "management_interface");
    edit.suppressTlvAdvertisement = kwList(dict, "suppress_tlv_advertisement");
    edit.removeSuppressTlvAdvertisement = kwList(dict, "remove_suppress_tlv_advertisement");
    edit.interfacePortDescription = kwOpt<std::string>(dict, "interface_port_description");
    edit.interfaceCustomTlvNames = kwList(dict, "interface_custom_tlv_names");
    edit.removeInterfaceCustomTlvNames
        = kwList(dict, "remove_interface_custom_tlv_names");
    if (dict.contains("custom_tlvs") && !dict["custom_tlvs"].is_none()) {
        for (const auto& item : py::cast<py::list>(dict["custom_tlvs"])) {
            auto tlvDict = py::cast<py::dict>(item);
            stelleri::client::LldpEdit::CustomTlv tlv;
            tlv.name = py::cast<std::string>(tlvDict["name"]);
            tlv.type = kwOpt<std::uint32_t>(tlvDict, "type");
            tlv.oui = kwOpt<std::string>(tlvDict, "oui");
            tlv.ouiSubtype = kwOpt<std::uint32_t>(tlvDict, "oui_subtype");
            tlv.value = kwOpt<std::string>(tlvDict, "value");
            tlv.remove = kwOpt<bool>(tlvDict, "remove").value_or(false);
            edit.customTlvs.push_back(std::move(tlv));
        }
    }
    return edit;
}

stelleri::client::WirelessEdit wirelessEditFromDict(const py::dict& dict)
{
    stelleri::client::WirelessEdit edit;
    edit.interface = kwOpt<std::string>(dict, "interface").value_or("");
    edit.ssid = kwOpt<std::string>(dict, "ssid").value_or("");
    edit.security = kwOpt<std::string>(dict, "security");
    edit.enabled = kwOpt<bool>(dict, "enabled");
    edit.priority = kwOpt<std::int32_t>(dict, "priority");
    edit.hidden = kwOpt<bool>(dict, "hidden");
    edit.bssid = kwOpt<std::string>(dict, "bssid");
    if (dict.contains("frequencies") && !dict["frequencies"].is_none()) {
        edit.frequencies = py::cast<std::vector<std::uint32_t>>(dict["frequencies"]);
    }
    edit.passphrase = kwOpt<std::string>(dict, "passphrase");
    edit.managementFrameProtection = kwOpt<std::string>(dict, "management_frame_protection");
    edit.eapMethod = kwOpt<std::string>(dict, "eap_method");
    edit.identity = kwOpt<std::string>(dict, "identity");
    edit.anonymousIdentity = kwOpt<std::string>(dict, "anonymous_identity");
    edit.password = kwOpt<std::string>(dict, "password");
    edit.phase2 = kwOpt<std::string>(dict, "phase2");
    edit.caCertificate = kwOpt<std::string>(dict, "ca_certificate");
    edit.clientCertificate = kwOpt<std::string>(dict, "client_certificate");
    edit.privateKey = kwOpt<std::string>(dict, "private_key");
    edit.privateKeyPassphrase = kwOpt<std::string>(dict, "private_key_passphrase");
    edit.domainSuffixMatch = kwOpt<std::string>(dict, "domain_suffix_match");
    edit.passwordKeystoreRef = kwOpt<std::string>(dict, "password_keystore_ref");
    edit.pin = kwOpt<std::string>(dict, "pin");
    edit.phase1 = kwOpt<std::string>(dict, "phase1");
    edit.pacFile = kwOpt<std::string>(dict, "pac_file");
    edit.keyId = kwOpt<std::string>(dict, "key_id");
    edit.passphraseKeystoreRef = kwOpt<std::string>(dict, "passphrase_keystore_ref");
    edit.fastTransition = kwOpt<bool>(dict, "fast_transition");
    edit.proactiveKeyCaching = kwOpt<bool>(dict, "proactive_key_caching");
    edit.fils = kwOpt<bool>(dict, "fils");
    edit.wpsDisabled = kwOpt<bool>(dict, "wps_disabled");
    edit.dppConnector = kwOpt<std::string>(dict, "dpp_connector");
    edit.dppCsign = kwOpt<std::string>(dict, "dpp_csign");
    edit.dppNetAccessKey = kwOpt<std::string>(dict, "dpp_netaccesskey");
    edit.mode = kwOpt<std::string>(dict, "mode");
    edit.parentDevice = kwOpt<std::string>(dict, "parent_device");
    edit.macAddress = kwOpt<std::string>(dict, "mac_address");
    edit.uniqueBssid = kwOpt<bool>(dict, "unique_bssid");
    edit.vapBssid = kwOpt<std::string>(dict, "vap_bssid");
    edit.beacons = kwOpt<bool>(dict, "beacons");
    edit.country = kwOpt<std::string>(dict, "country");
    edit.roaming = kwOpt<std::string>(dict, "roaming");
    edit.powerSave = kwOpt<bool>(dict, "power_save");
    edit.backgroundScan = kwOpt<bool>(dict, "background_scan");
    edit.scanIntervalSeconds = kwOpt<std::uint32_t>(dict, "scan_interval");
    edit.bgscanThresholdDb = kwOpt<std::int32_t>(dict, "signal_threshold_db");
    edit.bgscanShortIntervalSeconds = kwOpt<std::uint32_t>(dict, "short_interval");
    edit.bgscanLongIntervalSeconds = kwOpt<std::uint32_t>(dict, "long_interval");
    edit.relativeRssi = kwOpt<std::int32_t>(dict, "relative_rssi");
    if (dict.contains("long_tail") && !dict["long_tail"].is_none()) {
        edit.longTail = py::cast<std::map<std::string, std::string>>(
            dict["long_tail"]);
    }
    if (dict.contains("long_tail_lists")
        && !dict["long_tail_lists"].is_none()) {
        edit.longTailLists = py::cast<
            std::map<std::string, std::vector<std::string>>>(
            dict["long_tail_lists"]);
    }
    if (dict.contains("remove_long_tail_fields")
        && !dict["remove_long_tail_fields"].is_none()) {
        edit.removeLongTailFields = py::cast<std::vector<std::string>>(
            dict["remove_long_tail_fields"]);
    }
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    return edit;
}

stelleri::client::WirelessRadioEdit wirelessRadioEditFromDict(const py::dict& dict)
{
    stelleri::client::WirelessRadioEdit edit;
    edit.name = kwOpt<std::string>(dict, "name").value_or("");
    edit.country = kwOpt<std::string>(dict, "country");
    edit.regdomain = kwOpt<std::string>(dict, "regdomain");
    edit.txPowerMaxDb = kwOpt<double>(dict, "tx_power_max");
    if (dict.contains("remove_fields") && !dict["remove_fields"].is_none()) {
        edit.removeFields
            = py::cast<std::vector<std::string>>(dict["remove_fields"]);
    }
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    return edit;
}


stelleri::client::NetgraphEdit netgraphEditFromDict(const py::dict& dict)
{
    stelleri::client::NetgraphEdit edit;
    edit.name = kwOpt<std::string>(dict, "name").value_or("");
    edit.type = kwOpt<std::string>(dict, "type");
    edit.managed = kwOpt<bool>(dict, "managed");
    edit.manageHooks = kwOpt<bool>(dict, "manage_hooks");
    edit.description = kwOpt<std::string>(dict, "description");
    edit.interface = kwOpt<std::string>(dict, "interface");
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    if (dict.contains("remove_fields") && !dict["remove_fields"].is_none()) {
        edit.removeFields
            = py::cast<std::vector<std::string>>(dict["remove_fields"]);
    }
    if (dict.contains("remove_values") && !dict["remove_values"].is_none()) {
        edit.removeValues
            = py::cast<std::vector<std::string>>(dict["remove_values"]);
    }
    edit.hook = kwOpt<std::string>(dict, "hook").value_or("");
    edit.peerNode = kwOpt<std::string>(dict, "peer_node").value_or("");
    edit.peerHook = kwOpt<std::string>(dict, "peer_hook").value_or("");
    edit.etherPromiscuous = kwOpt<bool>(dict, "ether_promiscuous");
    edit.etherAutoSource = kwOpt<bool>(dict, "ether_auto_source");
    edit.etherAddress = kwOpt<std::string>(dict, "ether_address");
    if (dict.contains("ether_multicast") && !dict["ether_multicast"].is_none()) {
        edit.etherMulticast
            = py::cast<std::vector<std::string>>(dict["ether_multicast"]);
    }
    edit.ifacePointToPoint = kwOpt<bool>(dict, "iface_point_to_point");
    edit.bridgeDebugLevel = kwOpt<std::uint32_t>(dict, "bridge_debug_level");
    edit.bridgeLoopTimeout = kwOpt<std::uint32_t>(dict, "bridge_loop_timeout");
    edit.bridgeMaxStaleness = kwOpt<std::uint32_t>(dict, "bridge_max_staleness");
    edit.bridgeMinStableAge = kwOpt<std::uint32_t>(dict, "bridge_min_stable_age");
    edit.bridgePersistent = kwOpt<bool>(dict, "bridge_persistent");
    edit.vlanEncapFromFilter = kwOpt<bool>(dict, "vlan_encap_from_filter");
    edit.vlanEncapFromNomatch = kwOpt<bool>(dict, "vlan_encap_from_nomatch");
    if (dict.contains("vlan_filters") && !dict["vlan_filters"].is_none()) {
        for (const auto& item : py::cast<py::list>(dict["vlan_filters"])) {
            auto filterDict = py::cast<py::dict>(item);
            stelleri::client::NetgraphVlanFilterEdit filter;
            filter.vid = kwOpt<std::uint16_t>(filterDict, "vid").value_or(0);
            filter.hook = kwOpt<std::string>(filterDict, "hook").value_or("");
            filter.pcp = kwOpt<std::uint8_t>(filterDict, "pcp");
            filter.cfi = kwOpt<std::uint8_t>(filterDict, "cfi");
            filter.remove = kwOpt<bool>(filterDict, "remove").value_or(false);
            edit.vlanFilters.push_back(filter);
        }
    }
    edit.pppoeMode = kwOpt<std::string>(dict, "pppoe_mode");
    edit.pppoeAddress = kwOpt<std::string>(dict, "pppoe_address");
    if (dict.contains("pppoe_sessions") && !dict["pppoe_sessions"].is_none()) {
        for (const auto& item : py::cast<py::list>(dict["pppoe_sessions"])) {
            auto sessionDict = py::cast<py::dict>(item);
            stelleri::client::NetgraphPppoeSessionEdit session;
            session.hook = kwOpt<std::string>(sessionDict, "hook").value_or("");
            session.role = kwOpt<std::string>(sessionDict, "role").value_or("");
            session.serviceName = kwOpt<std::string>(sessionDict, "service_name");
            session.remove = kwOpt<bool>(sessionDict, "remove").value_or(false);
            edit.pppoeSessions.push_back(session);
        }
    }
    edit.socketLinger = kwOpt<bool>(dict, "socket_linger");
    edit.ksocketFamily = kwOpt<std::uint32_t>(dict, "ksocket_family");
    edit.ksocketType = kwOpt<std::uint32_t>(dict, "ksocket_type");
    edit.ksocketProtocol = kwOpt<std::uint32_t>(dict, "ksocket_protocol");
    edit.ksocketBindAddress = kwOpt<std::string>(dict, "ksocket_bind_address");
    edit.ksocketBindPort = kwOpt<std::uint32_t>(dict, "ksocket_bind_port");
    edit.ksocketConnectAddress
        = kwOpt<std::string>(dict, "ksocket_connect_address");
    edit.ksocketConnectPort = kwOpt<std::uint32_t>(dict, "ksocket_connect_port");
    edit.ksocketListenBacklog
        = kwOpt<std::uint32_t>(dict, "ksocket_listen_backlog");
    if (dict.contains("bpf_programs") && !dict["bpf_programs"].is_none()) {
        for (const auto& item : py::cast<py::list>(dict["bpf_programs"])) {
            auto programDict = py::cast<py::dict>(item);
            stelleri::client::NetgraphBpfProgramEdit program;
            program.hook = kwOpt<std::string>(programDict, "hook").value_or("");
            program.matchHook = kwOpt<std::string>(programDict, "match_hook");
            program.notMatchHook
                = kwOpt<std::string>(programDict, "not_match_hook");
            program.remove = kwOpt<bool>(programDict, "remove").value_or(false);
            if (programDict.contains("instructions")
                && !programDict["instructions"].is_none()) {
                for (const auto& insnItem :
                     py::cast<py::list>(programDict["instructions"])) {
                    auto insnDict = py::cast<py::dict>(insnItem);
                    stelleri::client::NetgraphBpfInstructionEdit instruction;
                    instruction.index
                        = kwOpt<std::uint32_t>(insnDict, "index").value_or(0);
                    instruction.code
                        = kwOpt<std::uint16_t>(insnDict, "code").value_or(0);
                    instruction.jt = kwOpt<std::uint8_t>(insnDict, "jt");
                    instruction.jf = kwOpt<std::uint8_t>(insnDict, "jf");
                    instruction.k = kwOpt<std::uint32_t>(insnDict, "k");
                    program.instructions.push_back(instruction);
                }
            }
            edit.bpfPrograms.push_back(program);
        }
    }
    edit.one2manyTransmitAlgorithm
        = kwOpt<std::string>(dict, "one2many_transmit_algorithm");
    edit.one2manyFailureAlgorithm
        = kwOpt<std::string>(dict, "one2many_failure_algorithm");
    if (dict.contains("one2many_enabled_links")
        && !dict["one2many_enabled_links"].is_none()) {
        edit.one2manyEnabledLinks = py::cast<std::vector<std::uint32_t>>(
            dict["one2many_enabled_links"]);
    }
    // leaf_edits: {node-relative path: value or None} for typed
    // containers without a dedicated field (ppp session, atm
    // cpcs, pipe, tcpmss, l2tp initial-sequence, ...).
    if (dict.contains("leaf_edits") && !dict["leaf_edits"].is_none()) {
        for (const auto& [k, v] : py::cast<py::dict>(dict["leaf_edits"])) {
            stelleri::client::NetgraphLeafEdit leafEdit;
            leafEdit.path = py::cast<std::string>(k);
            if (!v.is_none())
                leafEdit.value = py::cast<std::string>(v);
            edit.leafEdits.push_back(std::move(leafEdit));
        }
    }
    return edit;
}

stelleri::client::AddressEdit addressEditFromDict(const py::dict& dict)
{
    stelleri::client::AddressEdit edit;
    edit.interface = kwOpt<std::string>(dict, "interface").value_or("");
    edit.family = kwOpt<std::string>(dict, "family").value_or("");
    edit.ip = kwOpt<std::string>(dict, "ip").value_or("");
    edit.prefixLength = kwOpt<std::uint32_t>(dict, "prefix_length").value_or(0);
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    if (dict.contains("local_leaves") && !dict["local_leaves"].is_none()) {
        for (const auto& [k, v]
             : py::cast<py::dict>(dict["local_leaves"])) {
            edit.localLeaves[py::cast<std::string>(k)]
                = py::cast<std::string>(v);
        }
    }
    return edit;
}

stelleri::client::NeighborEdit neighborEditFromDict(const py::dict& dict)
{
    stelleri::client::NeighborEdit edit;
    edit.interface = kwOpt<std::string>(dict, "interface").value_or("");
    edit.family = kwOpt<std::string>(dict, "family").value_or("");
    edit.ip = kwOpt<std::string>(dict, "ip").value_or("");
    edit.linkLayerAddress = kwOpt<std::string>(dict, "link_layer_address");
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    return edit;
}

stelleri::client::StaticRouteEdit staticRouteEditFromDict(const py::dict& dict)
{
    stelleri::client::StaticRouteEdit edit;
    edit.protocolName = kwOpt<std::string>(dict, "protocol_name").value_or("static1");
    edit.family = kwOpt<std::string>(dict, "family").value_or("ipv4");
    edit.destinationPrefix = kwOpt<std::string>(dict, "destination_prefix").value_or("");
    edit.gateway = kwOpt<std::string>(dict, "gateway");
    edit.outgoingInterface = kwOpt<std::string>(dict, "outgoing_interface");
    edit.specialNextHop = kwOpt<std::string>(dict, "special_next_hop");
    edit.networkInstance = kwOpt<std::string>(dict, "network_instance");
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    edit.description = kwOpt<std::string>(dict, "description");
    edit.protocolDescription = kwOpt<std::string>(dict, "protocol_description");
    if (dict.contains("next_hops") && !dict["next_hops"].is_none()) {
        for (const auto& item : py::cast<py::list>(dict["next_hops"])) {
            auto pair = py::cast<py::tuple>(item);
            std::optional<std::string> gateway;
            std::optional<std::string> outgoing;
            if (!pair[0].is_none()) {
                gateway = py::cast<std::string>(pair[0]);
            }
            if (pair.size() > 1 && !pair[1].is_none()) {
                outgoing = py::cast<std::string>(pair[1]);
            }
            edit.nextHops.emplace_back(gateway, outgoing);
        }
    }
    return edit;
}

stelleri::client::NetworkInstanceEdit networkInstanceEditFromDict(const py::dict& dict)
{
    stelleri::client::NetworkInstanceEdit edit;
    edit.name = kwOpt<std::string>(dict, "name").value_or("");
    edit.fib = kwOpt<std::uint32_t>(dict, "fib");
    edit.firewallSet = kwOpt<std::uint16_t>(dict, "firewall_set");
    edit.enabled = kwOpt<bool>(dict, "enabled");
    edit.rootType = kwOpt<std::string>(dict, "root_type").value_or("vrf-root");
    edit.removeFields = kwList(dict, "remove_fields");
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    edit.description = kwOpt<std::string>(dict, "description");
    return edit;
}

stelleri::client::AclEdit aclEditFromDict(const py::dict& dict)
{
    stelleri::client::AclEdit edit;
    edit.name = kwOpt<std::string>(dict, "name").value_or("");
    // apply_acl_edit's positional is `type`; shrike's batch dicts use
    // `acl_type`. Accept either, `type` first.
    edit.type = kwOpt<std::string>(dict, "type");
    if (!edit.type) {
        edit.type = kwOpt<std::string>(dict, "acl_type");
    }
    edit.ipfwSet = kwOpt<std::uint16_t>(dict, "ipfw_set");
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    if (dict.contains("aces") && !dict["aces"].is_none()) {
        for (const auto& item : py::cast<py::list>(dict["aces"])) {
            auto tuple = py::cast<py::tuple>(item);
            if (tuple.size() != 6 && tuple.size() != 10) {
                throw std::runtime_error(
                    "ace must be (name, family, protocol, source, destination, " "forwarding[, remove, nat_instance, pipe, queue])");
            }
            stelleri::client::AceEdit ace;
            ace.name = py::cast<std::string>(tuple[0]);
            ace.family = py::cast<std::string>(tuple[1]);
            if (!tuple[2].is_none()) ace.protocol = py::cast<std::uint16_t>(tuple[2]);
            if (!tuple[3].is_none()) ace.sourceNetwork = py::cast<std::string>(tuple[3]);
            if (!tuple[4].is_none()) ace.destinationNetwork = py::cast<std::string>(tuple[4]);
            if (!tuple[5].is_none()) ace.forwarding = py::cast<std::string>(tuple[5]);
            if (tuple.size() == 10) {
                ace.remove = py::cast<bool>(tuple[6]);
                if (!tuple[7].is_none()) ace.natInstance = py::cast<std::uint16_t>(tuple[7]);
                if (!tuple[8].is_none()) ace.pipe = py::cast<std::uint16_t>(tuple[8]);
                if (!tuple[9].is_none()) ace.queue = py::cast<std::uint16_t>(tuple[9]);
            }
            edit.aces.push_back(std::move(ace));
        }
    }
    if (dict.contains("ace_details") && !dict["ace_details"].is_none()) {
        for (const auto& item : py::cast<py::list>(dict["ace_details"])) {
            auto detail = py::cast<py::dict>(item);
            const auto aceName = py::cast<std::string>(detail["name"]);
            stelleri::client::AceEdit* ace = nullptr;
            for (auto& candidate : edit.aces) {
                if (candidate.name == aceName) {
                    ace = &candidate;
                }
            }
            if (!ace) {
                edit.aces.push_back(stelleri::client::AceEdit{});
                ace = &edit.aces.back();
                ace->name = aceName;
                ace->family = kwOpt<std::string>(detail, "family").value_or("ipv4");
            }
            ace->logging = kwOpt<bool>(detail, "logging");
            ace->ingressInterface = kwOpt<std::string>(detail, "ingress_interface");
            ace->egressInterface = kwOpt<std::string>(detail, "egress_interface");
            ace->dscp = kwOpt<std::uint32_t>(detail, "dscp");
            ace->ecn = kwOpt<std::uint32_t>(detail, "ecn");
            ace->length = kwOpt<std::uint32_t>(detail, "length");
            ace->ttl = kwOpt<std::uint32_t>(detail, "ttl");
            ace->flowLabel = kwOpt<std::uint32_t>(detail, "flow_label");
            ace->ihl = kwOpt<std::uint32_t>(detail, "ihl");
            ace->ipv4Flags = kwOpt<std::string>(detail, "ipv4_flags");
            ace->offset = kwOpt<std::uint32_t>(detail, "offset");
            ace->identification = kwOpt<std::uint32_t>(detail, "identification");
            ace->l4 = kwOpt<std::string>(detail, "l4").value_or(ace->l4);
            ace->sourcePort = kwOpt<std::string>(detail, "source_port");
            ace->destinationPort = kwOpt<std::string>(detail, "destination_port");
            ace->icmpType = kwOpt<std::uint32_t>(detail, "icmp_type");
            ace->icmpCode = kwOpt<std::uint32_t>(detail, "icmp_code");
            ace->icmpRestOfHeader = kwOpt<std::uint32_t>(detail, "icmp_rest_of_header");
            ace->tcpSequenceNumber = kwOpt<std::uint32_t>(detail, "tcp_sequence_number");
            ace->tcpAcknowledgementNumber
                = kwOpt<std::uint32_t>(detail, "tcp_acknowledgement_number");
            ace->tcpDataOffset = kwOpt<std::uint32_t>(detail, "tcp_data_offset");
            ace->tcpReserved = kwOpt<std::uint32_t>(detail, "tcp_reserved");
            ace->tcpFlags = kwOpt<std::string>(detail, "tcp_flags");
            ace->tcpWindowSize = kwOpt<std::uint32_t>(detail, "tcp_window_size");
            ace->tcpUrgentPointer = kwOpt<std::uint32_t>(detail, "tcp_urgent_pointer");
            ace->tcpOptions = kwOpt<std::string>(detail, "tcp_options");
            ace->udpLength = kwOpt<std::uint32_t>(detail, "udp_length");
            ace->ethSourceMac = kwOpt<std::string>(detail, "eth_source_mac");
            ace->ethSourceMacMask
                = kwOpt<std::string>(detail, "eth_source_mac_mask");
            ace->ethDestinationMac
                = kwOpt<std::string>(detail, "eth_destination_mac");
            ace->ethDestinationMacMask
                = kwOpt<std::string>(detail, "eth_destination_mac_mask");
            ace->ethertype = kwOpt<std::string>(detail, "ethertype");
        }
    }
    return edit;
}

stelleri::client::VnetJailEdit vnetJailEditFromDict(const py::dict& dict)
{
    stelleri::client::VnetJailEdit edit;
    edit.name = kwOpt<std::string>(dict, "name").value_or("");
    edit.enabled = kwOpt<bool>(dict, "enabled");
    if (dict.contains("interfaces") && !dict["interfaces"].is_none()) {
        edit.interfaces
            = py::cast<std::vector<std::string>>(dict["interfaces"]);
    }
    if (dict.contains("remove_interfaces")
        && !dict["remove_interfaces"].is_none()) {
        edit.removeInterfaces
            = py::cast<std::vector<std::string>>(dict["remove_interfaces"]);
    }
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    return edit;
}

stelleri::client::EpairPairEdit epairPairEditFromDict(const py::dict& dict)
{
    stelleri::client::EpairPairEdit edit;
    edit.name = kwOpt<std::string>(dict, "name").value_or("");
    edit.aJail = kwOpt<std::string>(dict, "a_jail");
    edit.bJail = kwOpt<std::string>(dict, "b_jail");
    if (dict.contains("remove_fields") && !dict["remove_fields"].is_none()) {
        edit.removeFields
            = py::cast<std::vector<std::string>>(dict["remove_fields"]);
    }
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    return edit;
}

// Jail/VM/ZFS edits: {name, fields={relative leaf path: value},
// lists={relative leaf-list path: [values]}, remove_fields=[...],
// remove=bool}. Relative paths are validated against the domain
// allowlist in the client library.
stelleri::client::DomainFieldEdit domainFieldEditFromDict(const py::dict& dict)
{
    stelleri::client::DomainFieldEdit edit;
    edit.name = kwOpt<std::string>(dict, "name").value_or("");
    if (dict.contains("fields") && !dict["fields"].is_none()) {
        edit.fields = py::cast<std::map<std::string, std::string>>(
            dict["fields"]);
    }
    if (dict.contains("lists") && !dict["lists"].is_none()) {
        edit.lists = py::cast<
            std::map<std::string, std::vector<std::string>>>(dict["lists"]);
    }
    if (dict.contains("remove_fields") && !dict["remove_fields"].is_none()) {
        edit.removeFields
            = py::cast<std::vector<std::string>>(dict["remove_fields"]);
    }
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    return edit;
}

stelleri::client::SymmetricKeyEdit symmetricKeyEditFromDict(const py::dict& dict)
{
    stelleri::client::SymmetricKeyEdit edit;
    edit.name = kwOpt<std::string>(dict, "name").value_or("");
    edit.keyFormat = kwOpt<std::string>(dict, "key_format");
    edit.cleartextKey = kwOpt<std::string>(dict, "cleartext_key");
    edit.hidden = kwOpt<bool>(dict, "hidden").value_or(false);
    edit.encryptedValue = kwOpt<std::string>(dict, "encrypted_value");
    edit.encryptedValueFormat
        = kwOpt<std::string>(dict, "encrypted_value_format");
    edit.encryptedBySymmetricKeyRef
        = kwOpt<std::string>(dict, "encrypted_by_symmetric_key_ref");
    edit.encryptedByAsymmetricKeyRef
        = kwOpt<std::string>(dict, "encrypted_by_asymmetric_key_ref");
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    return edit;
}

stelleri::client::AsymmetricKeyEdit asymmetricKeyEditFromDict(const py::dict& dict)
{
    stelleri::client::AsymmetricKeyEdit edit;
    edit.name = kwOpt<std::string>(dict, "name").value_or("");
    edit.publicKeyFormat = kwOpt<std::string>(dict, "public_key_format");
    edit.publicKey = kwOpt<std::string>(dict, "public_key");
    edit.privateKeyFormat = kwOpt<std::string>(dict, "private_key_format");
    edit.cleartextPrivateKey
        = kwOpt<std::string>(dict, "cleartext_private_key");
    edit.hiddenPrivateKey
        = kwOpt<bool>(dict, "hidden_private_key").value_or(false);
    edit.encryptedPrivateKey
        = kwOpt<std::string>(dict, "encrypted_private_key");
    edit.encryptedValueFormat
        = kwOpt<std::string>(dict, "encrypted_value_format");
    edit.encryptedBySymmetricKeyRef
        = kwOpt<std::string>(dict, "encrypted_by_symmetric_key_ref");
    edit.encryptedByAsymmetricKeyRef
        = kwOpt<std::string>(dict, "encrypted_by_asymmetric_key_ref");
    if (dict.contains("certificates") && !dict["certificates"].is_none()) {
        for (const auto& item : py::cast<py::list>(dict["certificates"])) {
            auto certDict = py::cast<py::dict>(item);
            stelleri::client::AsymmetricKeyEdit::Certificate cert;
            cert.name = kwOpt<std::string>(certDict, "name").value_or("");
            cert.certData = kwOpt<std::string>(certDict, "cert_data");
            cert.remove = kwOpt<bool>(certDict, "remove").value_or(false);
            edit.certificates.push_back(std::move(cert));
        }
    }
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    return edit;
}

stelleri::client::TruststoreCertificateEdit truststoreCertificateEditFromDict(
    const py::dict& dict)
{
    stelleri::client::TruststoreCertificateEdit edit;
    edit.bag = kwOpt<std::string>(dict, "bag").value_or("");
    edit.bagDescription = kwOpt<std::string>(dict, "bag_description");
    edit.name = kwOpt<std::string>(dict, "name").value_or("");
    edit.certData = kwOpt<std::string>(dict, "cert_data");
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    edit.removeBag = kwOpt<bool>(dict, "remove_bag").value_or(false);
    return edit;
}

stelleri::client::TruststorePublicKeyEdit truststorePublicKeyEditFromDict(
    const py::dict& dict)
{
    stelleri::client::TruststorePublicKeyEdit edit;
    edit.bag = kwOpt<std::string>(dict, "bag").value_or("");
    edit.bagDescription = kwOpt<std::string>(dict, "bag_description");
    edit.name = kwOpt<std::string>(dict, "name").value_or("");
    edit.publicKeyFormat = kwOpt<std::string>(dict, "public_key_format");
    edit.publicKey = kwOpt<std::string>(dict, "public_key");
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    edit.removeBag = kwOpt<bool>(dict, "remove_bag").value_or(false);
    return edit;
}

stelleri::client::AclAttachmentEdit aclAttachmentEditFromDict(const py::dict& dict)
{
    stelleri::client::AclAttachmentEdit edit;
    edit.interface = kwOpt<std::string>(dict, "interface").value_or("");
    edit.direction = kwOpt<std::string>(dict, "direction").value_or("ingress");
    edit.aclName = kwOpt<std::string>(dict, "acl_name").value_or("");
    edit.remove = kwOpt<bool>(dict, "remove").value_or(false);
    return edit;
}

// One batched multi-domain edit (apply_edit_batch): a dict of domain
// name -> list of edit dicts (the apply_* keyword dicts), plus
// "leaf_edits" as [(path, value_or_None[, operation])]. Unknown
// domains are an error, never silently dropped.
stelleri::client::EditBatch editBatchFromDict(const py::dict& dict)
{
    stelleri::client::EditBatch batch;
    for (const auto& item : dict) {
        const auto domain = py::cast<std::string>(item.first);
        if (item.second.is_none()) {
            continue;
        }
        if (domain == "leaf_edits") {
            batch.leaves = leafEditsFromList(py::cast<py::list>(item.second));
            continue;
        }
        for (const auto& entry : py::cast<py::list>(item.second)) {
            auto editDict = py::cast<py::dict>(entry);
            if (domain == "interfaces") {
                batch.interfaces.push_back(interfaceEditFromDict(editDict));
            } else if (domain == "addresses") {
                batch.addresses.push_back(addressEditFromDict(editDict));
            } else if (domain == "neighbors") {
                batch.neighbors.push_back(neighborEditFromDict(editDict));
            } else if (domain == "static_routes") {
                batch.staticRoutes.push_back(staticRouteEditFromDict(editDict));
            } else if (domain == "network_instances") {
                batch.networkInstances.push_back(networkInstanceEditFromDict(editDict));
            } else if (domain == "lldp") {
                batch.lldp.push_back(lldpEditFromDict(editDict));
            } else if (domain == "acls") {
                batch.acls.push_back(aclEditFromDict(editDict));
            } else if (domain == "acl_attachments") {
                batch.aclAttachments.push_back(aclAttachmentEditFromDict(editDict));
            } else if (domain == "wireless") {
                batch.wireless.push_back(wirelessEditFromDict(editDict));
            } else if (domain == "wireless_radios") {
                batch.wirelessRadios.push_back(
                    wirelessRadioEditFromDict(editDict));
            } else if (domain == "netgraph") {
                batch.netgraph.push_back(netgraphEditFromDict(editDict));
            } else if (domain == "vnet_jails") {
                batch.vnetJails.push_back(vnetJailEditFromDict(editDict));
            } else if (domain == "epair_pairs") {
                batch.epairPairs.push_back(epairPairEditFromDict(editDict));
            } else if (domain == "jails") {
                batch.jails.push_back(domainFieldEditFromDict(editDict));
            } else if (domain == "virtual_machines") {
                batch.virtualMachines.push_back(
                    domainFieldEditFromDict(editDict));
            } else if (domain == "zfs_pools") {
                batch.zfsPools.push_back(domainFieldEditFromDict(editDict));
            } else if (domain == "system") {
                batch.system.push_back(systemEditFromDict(editDict));
            } else if (domain == "nacm") {
                batch.nacm.push_back(nacmEditFromDict(editDict));
            } else if (domain == "ipfw") {
                batch.ipfw.push_back(ipfwEditFromDict(editDict));
            } else if (domain == "symmetric_keys") {
                batch.symmetricKeys.push_back(symmetricKeyEditFromDict(editDict));
            } else if (domain == "asymmetric_keys") {
                batch.asymmetricKeys.push_back(asymmetricKeyEditFromDict(editDict));
            } else if (domain == "truststore_certificates") {
                batch.truststoreCertificates.push_back(
                    truststoreCertificateEditFromDict(editDict));
            } else if (domain == "truststore_public_keys") {
                batch.truststorePublicKeys.push_back(
                    truststorePublicKeyEditFromDict(editDict));
            } else {
                throw std::runtime_error(std::format("unknown edit batch domain '{}' (want interfaces/addresses/neighbors/static_routes/" "network_instances/lldp/acls/acl_attachments/wireless/" "wireless_radios/netgraph/vnet_jails/epair_pairs/jails/" "virtual_machines/zfs_pools/system/nacm/" "ipfw/symmetric_keys/asymmetric_keys/" "truststore_certificates/truststore_public_keys/" "leaf_edits)", domain));
            }
        }
    }
    return batch;
}

// Packs apply_* positional arguments plus extra keywords into the
// edit dict the FromDict parsers consume.
py::dict editDict(const py::kwargs& extra)
{
    py::dict dict;
    for (const auto& item : extra) {
        dict[item.first] = item.second;
    }
    return dict;
}

} // namespace

PYBIND11_MODULE(stelleri, module)
{
    module.doc() = "Stelleri client library bindings";

    // Keep libyang's diagnostics queryable (context getErrors) instead of
    // printing them to the terminal: the bundled IETF modules produce schema
    // warnings that would otherwise pollute every CLI session.
    ly_log_options(LY_LOSTORE);

    py::class_<stelleri::client::Instance>(module, "Instance")
        .def_readonly("name", &stelleri::client::Instance::name)
        .def_readonly("description", &stelleri::client::Instance::description)
        .def_readonly("chassis_id", &stelleri::client::Instance::chassisId)
        .def_readonly("management_addresses",
            &stelleri::client::Instance::managementAddresses)
        .def("__repr__", [](const stelleri::client::Instance& instance) {
            return std::format("Instance(name='{}', addresses={})", instance.name, instance.managementAddresses.size());
        });

    module.def("looks_like_stelleri", &stelleri::client::looksLikeStelleri,
        py::arg("name"), py::arg("description"),
        "True when an LLDP neighbor looks like a Stelleri instance.");
    // The LLDP-discovery exception to the NETCONF-only client rule:
    // module-level, no session -- it queries the local lldpd directly.
    module.def(
        "discover_instances",
        []() {
            auto instances = stelleri::client::discoverInstances();
            if (!instances) {
                throw std::runtime_error(instances.error().message);
            }
            return *instances;
        },
        "Find Stelleri instances through LLDP (local lldpd).");

    py::class_<stelleri::client::Interface>(module, "Interface")
        .def_readonly("name", &stelleri::client::Interface::name)
        .def_readonly("type", &stelleri::client::Interface::type)
        .def_readonly("oper_status", &stelleri::client::Interface::operStatus)
        .def_readonly("phys_address", &stelleri::client::Interface::physAddress)
        .def_readonly("if_index", &stelleri::client::Interface::ifIndex)
        .def_readonly("speed", &stelleri::client::Interface::speed)
        .def_readonly("media", &stelleri::client::Interface::media)
        .def_readonly("network_instance", &stelleri::client::Interface::networkInstance)
        .def_readonly("managed", &stelleri::client::Interface::managed)
        .def_readonly("addresses", &stelleri::client::Interface::addresses)
        .def_readonly("media_active", &stelleri::client::Interface::mediaActive)
        .def_readonly("media_supported", &stelleri::client::Interface::mediaSupported)
        .def_readonly("capabilities_enabled", &stelleri::client::Interface::capabilitiesEnabled)
        .def_readonly("capabilities_supported", &stelleri::client::Interface::capabilitiesSupported)
        .def_readonly("in_octets", &stelleri::client::Interface::inOctets)
        .def_readonly("out_octets", &stelleri::client::Interface::outOctets)
        .def_readonly("in_packets", &stelleri::client::Interface::inPackets)
        .def_readonly("out_packets", &stelleri::client::Interface::outPackets)
        .def_readonly("in_multicast", &stelleri::client::Interface::inMulticast)
        .def_readonly("out_multicast", &stelleri::client::Interface::outMulticast)
        .def_readonly("in_errors", &stelleri::client::Interface::inErrors)
        .def_readonly("out_errors", &stelleri::client::Interface::outErrors)
        .def_readonly("in_drops", &stelleri::client::Interface::inDrops)
        .def_readonly("out_drops", &stelleri::client::Interface::outDrops)
        .def_readonly("description", &stelleri::client::Interface::description)
        .def_readonly("admin_status", &stelleri::client::Interface::adminStatus)
        .def_readonly("enabled", &stelleri::client::Interface::enabled)
        .def_readonly("clone_type", &stelleri::client::Interface::cloneType)
        .def_readonly("parent_interface", &stelleri::client::Interface::parentInterface)
        .def_readonly("vlan_id", &stelleri::client::Interface::vlanId)
        .def_readonly("member_interfaces", &stelleri::client::Interface::memberInterfaces)
        .def_readonly("lagg_protocol", &stelleri::client::Interface::laggProtocol)
        .def_readonly("tunnel_source", &stelleri::client::Interface::tunnelSource)
        .def_readonly("tunnel_destination", &stelleri::client::Interface::tunnelDestination)
        .def_readonly("tunnel_network_instance", &stelleri::client::Interface::tunnelNetworkInstance)
        .def_readonly("tunnel_fib", &stelleri::client::Interface::tunnelFib)
        .def_readonly("media_options", &stelleri::client::Interface::mediaOptions)
        .def_readonly("capabilities", &stelleri::client::Interface::capabilities)
        .def_readonly("entries", &stelleri::client::Interface::entries);

    py::class_<stelleri::client::Route>(module, "Route")
        .def(py::init<>())
        .def_readonly("fib", &stelleri::client::Route::fib)
        .def_readonly("family", &stelleri::client::Route::family)
        .def_readonly("destination", &stelleri::client::Route::destination)
        .def_readonly("prefix_length", &stelleri::client::Route::prefixLength)
        .def_readonly("destination_prefix", &stelleri::client::Route::destinationPrefix)
        .def_readonly("gateway", &stelleri::client::Route::gateway)
        .def_readonly("interface", &stelleri::client::Route::interface)
        .def_readonly("flags", &stelleri::client::Route::flags)
        .def_readonly("network_instance", &stelleri::client::Route::networkInstance)
        .def_readonly("rib", &stelleri::client::Route::rib)
        .def_readonly("address_family", &stelleri::client::Route::addressFamily)
        .def_readonly("source_protocol", &stelleri::client::Route::sourceProtocol)
        .def_readonly("route_preference", &stelleri::client::Route::routePreference)
        .def_readonly("special_next_hop", &stelleri::client::Route::specialNextHop)
        .def_readonly("next_hops", &stelleri::client::Route::nextHops);

    py::class_<stelleri::client::NetworkInstance>(module, "NetworkInstance")
        .def(py::init<>())
        .def_readonly("name", &stelleri::client::NetworkInstance::name)
        .def_readonly("fib", &stelleri::client::NetworkInstance::fib)
        .def_readonly("enabled", &stelleri::client::NetworkInstance::enabled)
        .def_readonly("description", &stelleri::client::NetworkInstance::description)
        .def_readonly("root_type", &stelleri::client::NetworkInstance::rootType)
        .def_readonly("firewall_set", &stelleri::client::NetworkInstance::firewallSet);

    py::class_<stelleri::client::Neighbor>(module, "Neighbor")
        .def_readonly("interface", &stelleri::client::Neighbor::interface)
        .def_readonly("family", &stelleri::client::Neighbor::family)
        .def_readonly("ip", &stelleri::client::Neighbor::ip)
        .def_readonly("link_layer_address", &stelleri::client::Neighbor::linkLayerAddress);

    py::class_<stelleri::client::Ace>(module, "Ace")
        .def_readonly("name", &stelleri::client::Ace::name)
        .def_readonly("family", &stelleri::client::Ace::family)
        .def_readonly("protocol", &stelleri::client::Ace::protocol)
        .def_readonly("source_network", &stelleri::client::Ace::sourceNetwork)
        .def_readonly("destination_network",
            &stelleri::client::Ace::destinationNetwork)
        .def_readonly("forwarding", &stelleri::client::Ace::forwarding)
        .def_readonly("eth_source_mac", &stelleri::client::Ace::ethSourceMac)
        .def_readonly("eth_source_mac_mask",
            &stelleri::client::Ace::ethSourceMacMask)
        .def_readonly("eth_destination_mac",
            &stelleri::client::Ace::ethDestinationMac)
        .def_readonly("eth_destination_mac_mask",
            &stelleri::client::Ace::ethDestinationMacMask)
        .def_readonly("ethertype", &stelleri::client::Ace::ethertype);

    // Masked show structs: no secret material fields exist here.
    py::class_<stelleri::client::SymmetricKey>(module, "SymmetricKey")
        .def_readonly("name", &stelleri::client::SymmetricKey::name)
        .def_readonly("key_format", &stelleri::client::SymmetricKey::keyFormat)
        .def_readonly("key_type", &stelleri::client::SymmetricKey::keyType)
        .def_readonly("encrypted_value_format",
            &stelleri::client::SymmetricKey::encryptedValueFormat)
        .def_readonly("encrypted_by_symmetric_key_ref",
            &stelleri::client::SymmetricKey::encryptedBySymmetricKeyRef)
        .def_readonly("encrypted_by_asymmetric_key_ref",
            &stelleri::client::SymmetricKey::encryptedByAsymmetricKeyRef);

    py::class_<stelleri::client::AsymmetricKey>(module, "AsymmetricKey")
        .def_readonly("name", &stelleri::client::AsymmetricKey::name)
        .def_readonly("public_key_format",
            &stelleri::client::AsymmetricKey::publicKeyFormat)
        .def_readonly("has_public_key",
            &stelleri::client::AsymmetricKey::hasPublicKey)
        .def_readonly("private_key_format",
            &stelleri::client::AsymmetricKey::privateKeyFormat)
        .def_readonly("private_key_type",
            &stelleri::client::AsymmetricKey::privateKeyType)
        .def_readonly("encrypted_value_format",
            &stelleri::client::AsymmetricKey::encryptedValueFormat)
        .def_readonly("encrypted_by_symmetric_key_ref",
            &stelleri::client::AsymmetricKey::encryptedBySymmetricKeyRef)
        .def_readonly("encrypted_by_asymmetric_key_ref",
            &stelleri::client::AsymmetricKey::encryptedByAsymmetricKeyRef)
        .def_readonly("certificates",
            &stelleri::client::AsymmetricKey::certificates);

    py::class_<stelleri::client::Keystore>(module, "Keystore")
        .def_readonly("symmetric_keys",
            &stelleri::client::Keystore::symmetricKeys)
        .def_readonly("asymmetric_keys",
            &stelleri::client::Keystore::asymmetricKeys);

    py::class_<stelleri::client::TruststoreCertificate>(
        module, "TruststoreCertificate")
        .def_readonly("bag", &stelleri::client::TruststoreCertificate::bag)
        .def_readonly("bag_description",
            &stelleri::client::TruststoreCertificate::bagDescription)
        .def_readonly("name", &stelleri::client::TruststoreCertificate::name)
        .def_readonly("has_cert_data",
            &stelleri::client::TruststoreCertificate::hasCertData);

    py::class_<stelleri::client::TruststorePublicKey>(
        module, "TruststorePublicKey")
        .def_readonly("bag", &stelleri::client::TruststorePublicKey::bag)
        .def_readonly("bag_description",
            &stelleri::client::TruststorePublicKey::bagDescription)
        .def_readonly("name", &stelleri::client::TruststorePublicKey::name)
        .def_readonly("public_key_format",
            &stelleri::client::TruststorePublicKey::publicKeyFormat)
        .def_readonly("has_public_key",
            &stelleri::client::TruststorePublicKey::hasPublicKey);

    py::class_<stelleri::client::Truststore>(module, "Truststore")
        .def_readonly("certificates",
            &stelleri::client::Truststore::certificates)
        .def_readonly("public_keys", &stelleri::client::Truststore::publicKeys);

    py::class_<stelleri::client::Acl>(module, "Acl")
        .def_readonly("name", &stelleri::client::Acl::name)
        .def_readonly("type", &stelleri::client::Acl::type)
        .def_readonly("ipfw_set", &stelleri::client::Acl::ipfwSet)
        .def_readonly("aces", &stelleri::client::Acl::aces)
        .def_readonly("ace_summaries", &stelleri::client::Acl::aceSummaries)
        .def_readonly("ace_details", &stelleri::client::Acl::aceDetails);

    py::class_<stelleri::client::LldpInterfaceState>(module, "LldpInterfaceState")
        .def_readonly("name", &stelleri::client::LldpInterfaceState::name)
        .def_readonly("enabled", &stelleri::client::LldpInterfaceState::enabled);

    py::class_<stelleri::client::LldpNeighbor>(module, "LldpNeighbor")
        .def_readonly("interface", &stelleri::client::LldpNeighbor::interface)
        .def_readonly("id", &stelleri::client::LldpNeighbor::id)
        .def_readonly("port_id", &stelleri::client::LldpNeighbor::portId)
        .def_readonly("port_description", &stelleri::client::LldpNeighbor::portDescription)
        .def_readonly("chassis_id", &stelleri::client::LldpNeighbor::chassisId)
        .def_readonly("system_name", &stelleri::client::LldpNeighbor::systemName)
        .def_readonly("system_description", &stelleri::client::LldpNeighbor::systemDescription)
        .def_readonly("management_addresses",
            &stelleri::client::LldpNeighbor::managementAddresses)
        .def_readonly("ttl", &stelleri::client::LldpNeighbor::ttl)
        .def_readonly("age", &stelleri::client::LldpNeighbor::age);

    py::class_<stelleri::client::LldpState>(module, "LldpState")
        .def_readonly("available", &stelleri::client::LldpState::available)
        .def_readonly("enabled", &stelleri::client::LldpState::enabled)
        .def_readonly("hello_timer", &stelleri::client::LldpState::helloTimer)
        .def_readonly("ttl", &stelleri::client::LldpState::ttl)
        .def_readonly("system_name", &stelleri::client::LldpState::systemName)
        .def_readonly("system_description", &stelleri::client::LldpState::systemDescription)
        .def_readonly("interfaces", &stelleri::client::LldpState::interfaces);

    py::class_<stelleri::client::WirelessNetwork>(module, "WirelessNetwork")
        .def_readonly("interface", &stelleri::client::WirelessNetwork::interface)
        .def_readonly("ssid", &stelleri::client::WirelessNetwork::ssid)
        .def_readonly("security", &stelleri::client::WirelessNetwork::security)
        .def_readonly("enabled", &stelleri::client::WirelessNetwork::enabled)
        .def_readonly("priority", &stelleri::client::WirelessNetwork::priority)
        .def_readonly("hidden", &stelleri::client::WirelessNetwork::hidden)
        .def_readonly("bssid", &stelleri::client::WirelessNetwork::bssid)
        .def_readonly("frequencies", &stelleri::client::WirelessNetwork::frequencies)
        .def_readonly("eap_method", &stelleri::client::WirelessNetwork::eapMethod)
        .def_readonly("identity", &stelleri::client::WirelessNetwork::identity);

    py::class_<stelleri::client::WirelessScanResult>(module, "WirelessScanResult")
        .def_readonly("interface", &stelleri::client::WirelessScanResult::interface)
        .def_readonly("bssid", &stelleri::client::WirelessScanResult::bssid)
        .def_readonly("ssid", &stelleri::client::WirelessScanResult::ssid)
        .def_readonly("frequency", &stelleri::client::WirelessScanResult::frequency)
        .def_readonly("channel", &stelleri::client::WirelessScanResult::channel)
        .def_readonly("operating_frequency",
            &stelleri::client::WirelessScanResult::operatingFrequency)
        .def_readonly("signal_db", &stelleri::client::WirelessScanResult::signalDb)
        .def_readonly("noise_db", &stelleri::client::WirelessScanResult::noiseDb)
        .def_readonly("security", &stelleri::client::WirelessScanResult::security)
        .def_readonly("key_management",
            &stelleri::client::WirelessScanResult::keyManagement)
        .def_readonly("privacy", &stelleri::client::WirelessScanResult::privacy)
        .def_readonly("beacon_interval_ms",
            &stelleri::client::WirelessScanResult::beaconIntervalMs);

    py::class_<stelleri::client::WirelessState>(module, "WirelessState")
        .def_readonly("interface", &stelleri::client::WirelessState::interface)
        .def_readonly("available", &stelleri::client::WirelessState::available)
        .def_readonly("wpa_supplicant_available",
            &stelleri::client::WirelessState::wpaSupplicantAvailable)
        .def_readonly("client_state", &stelleri::client::WirelessState::clientState)
        .def_readonly("wpa_state", &stelleri::client::WirelessState::wpaState)
        .def_readonly("ssid", &stelleri::client::WirelessState::ssid)
        .def_readonly("bssid", &stelleri::client::WirelessState::bssid)
        .def_readonly("frequency", &stelleri::client::WirelessState::frequency)
        .def_readonly("channel", &stelleri::client::WirelessState::channel)
        .def_readonly("operating_frequency",
            &stelleri::client::WirelessState::operatingFrequency)
        .def_readonly("signal_db", &stelleri::client::WirelessState::signalDb)
        .def_readonly("noise_db", &stelleri::client::WirelessState::noiseDb)
        .def_readonly("tx_rate_mbps", &stelleri::client::WirelessState::txRateMbps)
        .def_readonly("key_management",
            &stelleri::client::WirelessState::keyManagement)
        .def_readonly("pairwise_cipher",
            &stelleri::client::WirelessState::pairwiseCipher)
        .def_readonly("group_cipher", &stelleri::client::WirelessState::groupCipher)
        .def_readonly("parent_device",
            &stelleri::client::WirelessState::parentDevice)
        .def_readonly("operating_mode",
            &stelleri::client::WirelessState::operatingMode)
        .def_readonly("country", &stelleri::client::WirelessState::country)
        .def_readonly("regdomain_sku",
            &stelleri::client::WirelessState::regdomainSku)
        .def_readonly("scan_results",
            &stelleri::client::WirelessState::scanResults)
        .def_readonly("long_tail",
            &stelleri::client::WirelessState::longTail);

    py::class_<stelleri::client::WirelessRadioChannel>(module, "WirelessRadioChannel")
        .def_readonly("frequency", &stelleri::client::WirelessRadioChannel::frequency)
        .def_readonly("channel", &stelleri::client::WirelessRadioChannel::channel)
        .def_readonly("flags", &stelleri::client::WirelessRadioChannel::flags)
        .def_readonly("operating_frequency",
            &stelleri::client::WirelessRadioChannel::operatingFrequency)
        .def_readonly("width_mhz", &stelleri::client::WirelessRadioChannel::widthMhz)
        .def_readonly("max_tx_power_db",
            &stelleri::client::WirelessRadioChannel::maxTxPowerDb);

    py::class_<stelleri::client::WirelessRadio>(module, "WirelessRadio")
        .def_readonly("name", &stelleri::client::WirelessRadio::name)
        .def_readonly("driver", &stelleri::client::WirelessRadio::driver)
        .def_readonly("present", &stelleri::client::WirelessRadio::present)
        .def_readonly("vaps", &stelleri::client::WirelessRadio::vaps)
        .def_readonly("supported_modes",
            &stelleri::client::WirelessRadio::supportedModes)
        .def_readonly("bands", &stelleri::client::WirelessRadio::bands)
        .def_readonly("capabilities",
            &stelleri::client::WirelessRadio::capabilities)
        .def_readonly("crypto_capabilities",
            &stelleri::client::WirelessRadio::cryptoCapabilities)
        .def_readonly("driver_caps", &stelleri::client::WirelessRadio::driverCaps)
        .def_readonly("crypto_caps", &stelleri::client::WirelessRadio::cryptoCaps)
        .def_readonly("ht_caps", &stelleri::client::WirelessRadio::htCaps)
        .def_readonly("vht_caps", &stelleri::client::WirelessRadio::vhtCaps)
        .def_readonly("country", &stelleri::client::WirelessRadio::country)
        .def_readonly("regdomain_sku",
            &stelleri::client::WirelessRadio::regdomainSku)
        .def_readonly("tx_power_db", &stelleri::client::WirelessRadio::txPowerDb)
        .def_readonly("tx_power_max_db",
            &stelleri::client::WirelessRadio::txPowerMaxDb)
        .def_readonly("channels_truncated",
            &stelleri::client::WirelessRadio::channelsTruncated)
        .def_readonly("channels", &stelleri::client::WirelessRadio::channels)
        .def_readonly("configured_country",
            &stelleri::client::WirelessRadio::configuredCountry)
        .def_readonly("configured_regdomain",
            &stelleri::client::WirelessRadio::configuredRegdomain)
        .def_readonly("configured_tx_power_max_db",
            &stelleri::client::WirelessRadio::configuredTxPowerMaxDb);


    py::class_<stelleri::client::NetgraphHookState>(module, "NetgraphHookState")
        .def_readonly("name", &stelleri::client::NetgraphHookState::name)
        .def_readonly("peer_node", &stelleri::client::NetgraphHookState::peerNode)
        .def_readonly("peer_hook", &stelleri::client::NetgraphHookState::peerHook)
        .def_readonly("peer_id", &stelleri::client::NetgraphHookState::peerId)
        .def_readonly("peer_type", &stelleri::client::NetgraphHookState::peerType);

    py::class_<stelleri::client::NetgraphNodeState>(module, "NetgraphNodeState")
        .def_readonly("id", &stelleri::client::NetgraphNodeState::id)
        .def_readonly("name", &stelleri::client::NetgraphNodeState::name)
        .def_readonly("type", &stelleri::client::NetgraphNodeState::type)
        .def_readonly("hook_count",
            &stelleri::client::NetgraphNodeState::hookCount)
        .def_readonly("hooks", &stelleri::client::NetgraphNodeState::hooks);

    py::class_<stelleri::client::NetgraphTypeState>(module, "NetgraphTypeState")
        .def_readonly("name", &stelleri::client::NetgraphTypeState::name)
        .def_readonly("hook_count",
            &stelleri::client::NetgraphTypeState::hookCount);

    py::class_<stelleri::client::NetgraphConfiguredNode>(
        module, "NetgraphConfiguredNode")
        .def_readonly("name", &stelleri::client::NetgraphConfiguredNode::name)
        .def_readonly("type", &stelleri::client::NetgraphConfiguredNode::type)
        .def_readonly("managed",
            &stelleri::client::NetgraphConfiguredNode::managed)
        .def_readonly("manage_hooks",
            &stelleri::client::NetgraphConfiguredNode::manageHooks)
        .def_readonly("description",
            &stelleri::client::NetgraphConfiguredNode::description)
        .def_readonly("interface",
            &stelleri::client::NetgraphConfiguredNode::interface)
        .def_readonly("present",
            &stelleri::client::NetgraphConfiguredNode::present)
        .def_readonly("id", &stelleri::client::NetgraphConfiguredNode::id)
        .def_readonly("hook_count",
            &stelleri::client::NetgraphConfiguredNode::hookCount)
        .def_readonly("ppp_daemon_reachable",
            &stelleri::client::NetgraphConfiguredNode::pppDaemonReachable)
        .def_readonly("ppp_session_phase",
            &stelleri::client::NetgraphConfiguredNode::pppSessionPhase)
        .def_readonly("ppp_session_error",
            &stelleri::client::NetgraphConfiguredNode::pppSessionError)
        .def_readonly("ppp_bypass_node",
            &stelleri::client::NetgraphConfiguredNode::pppBypassNode)
        .def_readonly("ppp_local_address",
            &stelleri::client::NetgraphConfiguredNode::pppLocalAddress)
        .def_readonly("ppp_peer_address",
            &stelleri::client::NetgraphConfiguredNode::pppPeerAddress)
        .def_readonly("ppp_primary_dns",
            &stelleri::client::NetgraphConfiguredNode::pppPrimaryDns)
        .def_readonly("ppp_secondary_dns",
            &stelleri::client::NetgraphConfiguredNode::pppSecondaryDns)
        .def_readonly("ppp_compression",
            &stelleri::client::NetgraphConfiguredNode::pppCompression)
        .def_readonly("ppp_multilink_bundle",
            &stelleri::client::NetgraphConfiguredNode::pppMultilinkBundle)
        .def_readonly("ppp_links_up",
            &stelleri::client::NetgraphConfiguredNode::pppLinksUp);

    py::class_<stelleri::client::NetgraphConnection>(module,
        "NetgraphConnection")
        .def_readonly("node", &stelleri::client::NetgraphConnection::node)
        .def_readonly("hook", &stelleri::client::NetgraphConnection::hook)
        .def_readonly("peer_node",
            &stelleri::client::NetgraphConnection::peerNode)
        .def_readonly("peer_hook",
            &stelleri::client::NetgraphConnection::peerHook);

    py::class_<stelleri::client::NetgraphState>(module, "NetgraphState")
        .def_readonly("available", &stelleri::client::NetgraphState::available)
        .def_readonly("error", &stelleri::client::NetgraphState::error)
        .def_readonly("configured",
            &stelleri::client::NetgraphState::configured)
        .def_readonly("connections",
            &stelleri::client::NetgraphState::connections)
        .def_readonly("nodes", &stelleri::client::NetgraphState::nodes)
        .def_readonly("types", &stelleri::client::NetgraphState::types);

    py::class_<stelleri::client::VnetAssignedInterface>(module,
        "VnetAssignedInterface")
        .def(py::init<>())
        .def_readonly("name",
            &stelleri::client::VnetAssignedInterface::name)
        .def_readonly("location",
            &stelleri::client::VnetAssignedInterface::location);

    py::class_<stelleri::client::VnetJail>(module, "VnetJail")
        .def(py::init<>())
        .def_readonly("name", &stelleri::client::VnetJail::name)
        .def_readonly("enabled", &stelleri::client::VnetJail::enabled)
        .def_readonly("interfaces", &stelleri::client::VnetJail::interfaces)
        .def_readonly("present", &stelleri::client::VnetJail::present)
        .def_readonly("jid", &stelleri::client::VnetJail::jid)
        .def_readonly("vnet", &stelleri::client::VnetJail::vnet)
        .def_readonly("persist", &stelleri::client::VnetJail::persist)
        .def_readonly("path", &stelleri::client::VnetJail::path)
        .def_readonly("hostname", &stelleri::client::VnetJail::hostname)
        .def_readonly("interfaces_present",
            &stelleri::client::VnetJail::interfacesPresent)
        .def_readonly("present_error",
            &stelleri::client::VnetJail::presentError)
        .def_readonly("assigned", &stelleri::client::VnetJail::assigned);

    py::class_<stelleri::client::EpairPair>(module, "EpairPair")
        .def(py::init<>())
        .def_readonly("name", &stelleri::client::EpairPair::name)
        .def_readonly("a_interface", &stelleri::client::EpairPair::aInterface)
        .def_readonly("b_interface", &stelleri::client::EpairPair::bInterface)
        .def_readonly("a_jail", &stelleri::client::EpairPair::aJail)
        .def_readonly("b_jail", &stelleri::client::EpairPair::bJail)
        .def_readonly("a_location", &stelleri::client::EpairPair::aLocation)
        .def_readonly("b_location", &stelleri::client::EpairPair::bLocation);

    py::class_<stelleri::client::Jail>(module, "Jail")
        .def(py::init<>())
        .def_readonly("name", &stelleri::client::Jail::name)
        .def_readonly("enabled", &stelleri::client::Jail::enabled)
        .def_readonly("path", &stelleri::client::Jail::path)
        .def_readonly("dataset", &stelleri::client::Jail::dataset)
        .def_readonly("hostname", &stelleri::client::Jail::hostname)
        .def_readonly("vnet", &stelleri::client::Jail::vnet)
        .def_readonly("supervisor", &stelleri::client::Jail::supervisor)
        .def_readonly("jid", &stelleri::client::Jail::jid)
        .def_readonly("present", &stelleri::client::Jail::present)
        .def_readonly("error", &stelleri::client::Jail::error)
        .def_readonly("entries", &stelleri::client::Jail::entries);

    py::class_<stelleri::client::VirtualMachine>(module, "VirtualMachine")
        .def(py::init<>())
        .def_readonly("name", &stelleri::client::VirtualMachine::name)
        .def_readonly("enabled", &stelleri::client::VirtualMachine::enabled)
        .def_readonly("cpus", &stelleri::client::VirtualMachine::cpus)
        .def_readonly("memory_mib",
            &stelleri::client::VirtualMachine::memoryMib)
        .def_readonly("supervisor",
            &stelleri::client::VirtualMachine::supervisor)
        .def_readonly("pid", &stelleri::client::VirtualMachine::pid)
        .def_readonly("console_device",
            &stelleri::client::VirtualMachine::consoleDevice)
        .def_readonly("error", &stelleri::client::VirtualMachine::error)
        .def_readonly("entries", &stelleri::client::VirtualMachine::entries);

    py::class_<stelleri::client::ZfsDataset>(module, "ZfsDataset")
        .def(py::init<>())
        .def_readonly("name", &stelleri::client::ZfsDataset::name)
        .def_readonly("type", &stelleri::client::ZfsDataset::type)
        .def_readonly("mountpoint", &stelleri::client::ZfsDataset::mountpoint)
        .def_readonly("present", &stelleri::client::ZfsDataset::present)
        .def_readonly("used_bytes", &stelleri::client::ZfsDataset::usedBytes)
        .def_readonly("available_bytes",
            &stelleri::client::ZfsDataset::availableBytes)
        .def_readonly("error", &stelleri::client::ZfsDataset::error);

    py::class_<stelleri::client::ZfsSnapshot>(module, "ZfsSnapshot")
        .def(py::init<>())
        .def_readonly("name", &stelleri::client::ZfsSnapshot::name)
        .def_readonly("present", &stelleri::client::ZfsSnapshot::present)
        .def_readonly("creation", &stelleri::client::ZfsSnapshot::creation)
        .def_readonly("used_bytes", &stelleri::client::ZfsSnapshot::usedBytes)
        .def_readonly("error", &stelleri::client::ZfsSnapshot::error);

    py::class_<stelleri::client::ZfsPool>(module, "ZfsPool")
        .def(py::init<>())
        .def_readonly("name", &stelleri::client::ZfsPool::name)
        .def_readonly("enabled", &stelleri::client::ZfsPool::enabled)
        .def_readonly("supervisor", &stelleri::client::ZfsPool::supervisor)
        .def_readonly("health", &stelleri::client::ZfsPool::health)
        .def_readonly("size_bytes", &stelleri::client::ZfsPool::sizeBytes)
        .def_readonly("allocated_bytes",
            &stelleri::client::ZfsPool::allocatedBytes)
        .def_readonly("free_bytes", &stelleri::client::ZfsPool::freeBytes)
        .def_readonly("scrub_state", &stelleri::client::ZfsPool::scrubState)
        .def_readonly("error", &stelleri::client::ZfsPool::error)
        .def_readonly("datasets", &stelleri::client::ZfsPool::datasets)
        .def_readonly("snapshots", &stelleri::client::ZfsPool::snapshots)
        .def_readonly("entries", &stelleri::client::ZfsPool::entries);

    py::class_<stelleri::client::ConfigEntry>(module, "ConfigEntry")
        .def_readonly("path", &stelleri::client::ConfigEntry::path)
        .def_readonly("value", &stelleri::client::ConfigEntry::value);

    py::class_<stelleri::client::SystemConfig::NtpServer>(module, "SystemNtpServer")
        .def_readonly("name", &stelleri::client::SystemConfig::NtpServer::name)
        .def_readonly("address", &stelleri::client::SystemConfig::NtpServer::address)
        .def_readonly("association_type",
            &stelleri::client::SystemConfig::NtpServer::associationType)
        .def_readonly("iburst", &stelleri::client::SystemConfig::NtpServer::iburst)
        .def_readonly("prefer", &stelleri::client::SystemConfig::NtpServer::prefer);

    py::class_<stelleri::client::SystemConfig::DnsServer>(module, "SystemDnsServer")
        .def_readonly("name", &stelleri::client::SystemConfig::DnsServer::name)
        .def_readonly("address", &stelleri::client::SystemConfig::DnsServer::address);

    py::class_<stelleri::client::SystemConfig::GpsDevice>(module, "SystemGpsDevice")
        .def_readonly("name", &stelleri::client::SystemConfig::GpsDevice::name)
        .def_readonly("path", &stelleri::client::SystemConfig::GpsDevice::path);

    py::class_<stelleri::client::SystemState::GpsFix>(module, "SystemGpsFix")
        .def_readonly("fix_mode", &stelleri::client::SystemState::GpsFix::fixMode)
        .def_readonly("device", &stelleri::client::SystemState::GpsFix::device)
        .def_readonly("timestamp", &stelleri::client::SystemState::GpsFix::timestamp)
        .def_readonly("latitude", &stelleri::client::SystemState::GpsFix::latitude)
        .def_readonly("longitude", &stelleri::client::SystemState::GpsFix::longitude)
        .def_readonly("height", &stelleri::client::SystemState::GpsFix::height)
        .def_readonly("speed", &stelleri::client::SystemState::GpsFix::speed)
        .def_readonly("track", &stelleri::client::SystemState::GpsFix::track);

    module.def("interface_clone_types",
        &stelleri::client::interfaceCloneTypes,
        "Every FreeBSD clone driver stelleri can create, as " "(clone-type, ietf-interfaces:type identity) pairs: vlan, " "bridge, lagg, lo, epair, tap, tun, gif, gre, vxlan, wg, " "stf, ovpn, me, carp, disc, enc, pflog, pfsync, faith, " "ppp, sppp, wlan.");
    module.def("clone_type_identity",
        &stelleri::client::cloneTypeIdentity,
        py::arg("clone_type"),
        "The ietf-interfaces:type identity for a clone driver, or " "None for a driver stelleri does not know.");

    py::class_<stelleri::client::SystemConfig>(module, "SystemConfig")
        .def(py::init<>())
        .def_readonly("contact", &stelleri::client::SystemConfig::contact)
        .def_readonly("hostname", &stelleri::client::SystemConfig::hostname)
        .def_readonly("location", &stelleri::client::SystemConfig::location)
        .def_readonly("timezone_name", &stelleri::client::SystemConfig::timezoneName)
        .def_readonly("timezone_utc_offset",
            &stelleri::client::SystemConfig::timezoneUtcOffset)
        .def_readonly("ntp_enabled", &stelleri::client::SystemConfig::ntpEnabled)
        .def_readonly("ntp_servers", &stelleri::client::SystemConfig::ntpServers)
        .def_readonly("dns_search", &stelleri::client::SystemConfig::dnsSearch)
        .def_readonly("dns_servers", &stelleri::client::SystemConfig::dnsServers)
        .def_readonly("dns_timeout", &stelleri::client::SystemConfig::dnsTimeout)
        .def_readonly("dns_attempts", &stelleri::client::SystemConfig::dnsAttempts)
        .def_readonly("gps_devices", &stelleri::client::SystemConfig::gpsDevices)
        .def_readonly("entries", &stelleri::client::SystemConfig::entries);

    py::class_<stelleri::client::SystemState>(module, "SystemState")
        .def(py::init<>())
        .def_readonly("available", &stelleri::client::SystemState::available)
        .def_readonly("os_name", &stelleri::client::SystemState::osName)
        .def_readonly("os_release", &stelleri::client::SystemState::osRelease)
        .def_readonly("os_version", &stelleri::client::SystemState::osVersion)
        .def_readonly("machine", &stelleri::client::SystemState::machine)
        .def_readonly("current_datetime",
            &stelleri::client::SystemState::currentDatetime)
        .def_readonly("boot_datetime", &stelleri::client::SystemState::bootDatetime)
        .def_readonly("gps_fix", &stelleri::client::SystemState::gpsFix)
        .def_readonly("entries", &stelleri::client::SystemState::entries);

    py::class_<stelleri::client::SubscriptionEstablished>(module, "SubscriptionEstablished")
        .def_readonly("id", &stelleri::client::SubscriptionEstablished::id)
        .def_readonly("replay_start_time_revision",
            &stelleri::client::SubscriptionEstablished::replayStartTimeRevision);

    py::class_<stelleri::client::SubscriptionInfo>(module, "SubscriptionInfo")
        .def_readonly("id", &stelleri::client::SubscriptionInfo::id)
        .def_readonly("stream", &stelleri::client::SubscriptionInfo::stream)
        .def_readonly("datastore", &stelleri::client::SubscriptionInfo::datastore)
        .def_readonly("stream_xpath_filter",
            &stelleri::client::SubscriptionInfo::streamXpathFilter)
        .def_readonly("datastore_xpath_filter",
            &stelleri::client::SubscriptionInfo::datastoreXpathFilter)
        .def_readonly("stream_subtree_filter",
            &stelleri::client::SubscriptionInfo::streamSubtreeFilter)
        .def_readonly("datastore_subtree_filter",
            &stelleri::client::SubscriptionInfo::datastoreSubtreeFilter)
        .def_readonly("stop_time", &stelleri::client::SubscriptionInfo::stopTime)
        .def_readonly("encoding", &stelleri::client::SubscriptionInfo::encoding)
        .def_readonly("entries", &stelleri::client::SubscriptionInfo::entries);

    py::class_<stelleri::client::NotificationChange>(module, "NotificationChange")
        .def_readonly("edit_id", &stelleri::client::NotificationChange::editId)
        .def_readonly("operation", &stelleri::client::NotificationChange::operation)
        .def_readonly("target", &stelleri::client::NotificationChange::target)
        .def_readonly("entries", &stelleri::client::NotificationChange::entries);

    py::class_<stelleri::client::Notification>(module, "Notification")
        .def_readonly("module", &stelleri::client::Notification::module)
        .def_readonly("name", &stelleri::client::Notification::name)
        .def_readonly("event_time", &stelleri::client::Notification::eventTime)
        .def_readonly("subscription_id", &stelleri::client::Notification::subscriptionId)
        .def_readonly("reason", &stelleri::client::Notification::reason)
        .def_readonly("incomplete_update", &stelleri::client::Notification::incompleteUpdate)
        .def_readonly("entries", &stelleri::client::Notification::entries)
        .def_readonly("changes", &stelleri::client::Notification::changes);

    module.def(
        "parse_host_port",
        [](const std::string& target) {
            auto parsed = stelleri::client::NetconfSession::parseHostPort(target);
            if (!parsed) {
                throw std::runtime_error(parsed.error().message);
            }
            return *parsed;
        },
        py::arg("target"), "Parse a host:port (or [ipv6]:port) target.");

    py::class_<stelleri::client::NetconfSession>(module, "NetconfSession")
        .def_static(
            "connect_unix",
            [](const std::string& path, const std::string& yangDir) {
                auto session = stelleri::client::NetconfSession::connectUnix(path, yangDir);
                if (!session) {
                    throw std::runtime_error(session.error().message);
                }
                return std::make_unique<stelleri::client::NetconfSession>(std::move(*session));
            },
            py::arg("path"), py::arg("yang_dir") = std::string{},
            "Connect to a Stelleri instance over its UNIX socket.")
        .def_static(
            "connect_sctp_dtls",
            [](const std::string& host, uint16_t port, const std::string& certPath,
                const std::string& keyPath, const std::string& caPath, const std::string& yangDir,
                const std::string& username, const std::string& password) {
                auto session = stelleri::client::NetconfSession::connectSctpDtls(
                    host, port, certPath, keyPath, caPath, yangDir, username, password);
                if (!session) {
                    throw std::runtime_error(session.error().message);
                }
                return std::make_unique<stelleri::client::NetconfSession>(std::move(*session));
            },
            py::arg("host"), py::arg("port"), py::arg("cert_path"), py::arg("key_path"),
            py::arg("ca_path"), py::arg("yang_dir") = std::string{},
            py::arg("username") = std::string{}, py::arg("password") = std::string{},
            "Connect to a Stelleri instance over DTLS-on-SCTP.")
        .def("interfaces",
            [](stelleri::client::NetconfSession& session) {
                auto interfaces = session.interfaces();
                if (!interfaces) {
                    throw std::runtime_error(interfaces.error().message);
                }
                return *interfaces;
            },
            "Interfaces from the operational datastore.")
        .def("routes",
            [](stelleri::client::NetconfSession& session) {
                auto routes = session.routes();
                if (!routes) {
                    throw std::runtime_error(routes.error().message);
                }
                return *routes;
            },
            "Routes from the operational ietf-routing RIBs.")
        .def("network_instances",
            [](stelleri::client::NetconfSession& session) {
                auto instances = session.networkInstances();
                if (!instances) {
                    throw std::runtime_error(instances.error().message);
                }
                return *instances;
            },
            "Network instances from the operational datastore.")
        .def("neighbors",
            [](stelleri::client::NetconfSession& session) {
                auto neighbors = session.neighbors();
                if (!neighbors) {
                    throw std::runtime_error(neighbors.error().message);
                }
                return *neighbors;
            },
            "Neighbor entries from interface data.")
        .def("acls",
            [](stelleri::client::NetconfSession& session) {
                auto acls = session.acls();
                if (!acls) {
                    throw std::runtime_error(acls.error().message);
                }
                return *acls;
            },
            "ACLs from the running configuration.")
        .def("keystore",
            [](stelleri::client::NetconfSession& session) {
                auto store = session.keystore();
                if (!store) {
                    throw std::runtime_error(store.error().message);
                }
                return *store;
            },
            "Keystore keys from the running configuration, masked " "(names/formats/types only, never secret material).")
        .def("symmetric_keys",
            [](stelleri::client::NetconfSession& session) {
                auto keys = session.symmetricKeys();
                if (!keys) {
                    throw std::runtime_error(keys.error().message);
                }
                return *keys;
            },
            "Keystore symmetric keys, masked.")
        .def("asymmetric_keys",
            [](stelleri::client::NetconfSession& session) {
                auto keys = session.asymmetricKeys();
                if (!keys) {
                    throw std::runtime_error(keys.error().message);
                }
                return *keys;
            },
            "Keystore asymmetric keys, masked.")
        .def("truststore",
            [](stelleri::client::NetconfSession& session) {
                auto store = session.truststore();
                if (!store) {
                    throw std::runtime_error(store.error().message);
                }
                return *store;
            },
            "Truststore certificate/public-key bags, masked.")
        .def("truststore_certificates",
            [](stelleri::client::NetconfSession& session) {
                auto certs = session.truststoreCertificates();
                if (!certs) {
                    throw std::runtime_error(certs.error().message);
                }
                return *certs;
            },
            "Truststore certificates, masked.")
        .def("truststore_public_keys",
            [](stelleri::client::NetconfSession& session) {
                auto keys = session.truststorePublicKeys();
                if (!keys) {
                    throw std::runtime_error(keys.error().message);
                }
                return *keys;
            },
            "Truststore public keys, masked.")
        .def("lldp_state",
            [](stelleri::client::NetconfSession& session) {
                auto state = session.lldpState();
                if (!state) {
                    throw std::runtime_error(state.error().message);
                }
                return *state;
            },
            "LLDP operational state.")
        .def("lldp_neighbors",
            [](stelleri::client::NetconfSession& session) {
                auto neighbors = session.lldpNeighbors();
                if (!neighbors) {
                    throw std::runtime_error(neighbors.error().message);
                }
                return *neighbors;
            },
            "LLDP neighbors from the operational datastore.")
        .def("advertise_instance",
            [](stelleri::client::NetconfSession& session,
                const std::string& name, const std::string& description,
                const std::string& managementInterface) {
                if (auto result = session.advertiseInstance(
                        name, description, managementInterface);
                    !result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("name"), py::arg("description"),
            py::arg("management_interface") = std::string{},
            "Advertise this instance through LLDP by writing LLDP " "configuration over NETCONF.")
        .def("wireless_states",
            [](stelleri::client::NetconfSession& session) {
                auto states = session.wirelessStates();
                if (!states) {
                    throw std::runtime_error(states.error().message);
                }
                return *states;
            },
            "Wireless association/scan state per interface (operational).")
        .def("wireless_networks",
            [](stelleri::client::NetconfSession& session) {
                auto networks = session.wirelessNetworks();
                if (!networks) {
                    throw std::runtime_error(networks.error().message);
                }
                return *networks;
            },
            "Desired wireless networks from the running configuration.")
        .def("wireless_radios",
            [](stelleri::client::NetconfSession& session) {
                auto radios = session.wirelessRadios();
                if (!radios) {
                    throw std::runtime_error(radios.error().message);
                }
                return *radios;
            },
            "Parent wireless radios (configured + operational state).")
        .def("wireless_scan",
            [](stelleri::client::NetconfSession& session,
                const std::string& interface) {
                auto results = session.wirelessScan(interface);
                if (!results) {
                    throw std::runtime_error(results.error().message);
                }
                return *results;
            },
            py::arg("interface"),
            "stelleri-wireless wireless-scan RPC: trigger a scan and " "return the scan-cache snapshot.")
        .def("wps_push_button",
            [](stelleri::client::NetconfSession& session,
                const std::string& interface,
                std::optional<std::string> bssid) {
                auto result = session.wpsPushButton(interface, bssid);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("interface"), py::arg("bssid") = std::nullopt,
            "stelleri-wireless wps-push-button RPC.")
        .def("wps_pin",
            [](stelleri::client::NetconfSession& session,
                const std::string& interface,
                std::optional<std::string> bssid,
                std::optional<std::string> pin) {
                auto result = session.wpsPin(interface, bssid, pin);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
                return *result;
            },
            py::arg("interface"), py::arg("bssid") = std::nullopt,
            py::arg("pin") = std::nullopt,
            "stelleri-wireless wps-pin RPC; returns the PIN in use.")
        .def("dpp_bootstrap_qr_code",
            [](stelleri::client::NetconfSession& session,
                const std::string& interface, const std::string& uri) {
                auto result = session.dppBootstrapQrCode(interface, uri);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("interface"), py::arg("uri"),
            "stelleri-wireless dpp-bootstrap-qr-code RPC (DPP: URI).")
        .def("netgraph_state",
            [](stelleri::client::NetconfSession& session) {
                auto state = session.netgraphState();
                if (!state) {
                    throw std::runtime_error(state.error().message);
                }
                return *state;
            },
            "Netgraph configured nodes/connections plus operational " "topology (every kernel node and hook, installed types).")
        .def("vnet_jails",
            [](stelleri::client::NetconfSession& session) {
                auto jails = session.vnetJails();
                if (!jails) {
                    throw std::runtime_error(jails.error().message);
                }
                return *jails;
            },
            "Vnet jail bindings with kernel state (operational).")
        .def("epair_pairs",
            [](stelleri::client::NetconfSession& session) {
                auto pairs = session.epairPairs();
                if (!pairs) {
                    throw std::runtime_error(pairs.error().message);
                }
                return *pairs;
            },
            "Epair pairs with peer ends and locations (operational).")
        .def("jails",
            [](stelleri::client::NetconfSession& session) {
                auto jails = session.jails();
                if (!jails) {
                    throw std::runtime_error(jails.error().message);
                }
                return *jails;
            },
            "Jails with supervisor/kernel state (operational). " "Lifecycle is the server's commit through sparverius.")
        .def("virtual_machines",
            [](stelleri::client::NetconfSession& session) {
                auto vms = session.virtualMachines();
                if (!vms) {
                    throw std::runtime_error(vms.error().message);
                }
                return *vms;
            },
            "bhyve guests with supervisor state (operational).")
        .def("zfs_pools",
            [](stelleri::client::NetconfSession& session) {
                auto pools = session.zfsPools();
                if (!pools) {
                    throw std::runtime_error(pools.error().message);
                }
                return *pools;
            },
            "ZFS pools/datasets/snapshots with supervisor state " "(operational).")
        .def("running_config",
            [](stelleri::client::NetconfSession& session) {
                auto entries = session.runningConfig();
                if (!entries) {
                    throw std::runtime_error(entries.error().message);
                }
                return *entries;
            },
            "The running configuration as flattened leaf entries.")
        .def("system_config",
            [](stelleri::client::NetconfSession& session) {
                auto config = session.systemConfig();
                if (!config) {
                    throw std::runtime_error(config.error().message);
                }
                return *config;
            },
            "ietf-system configuration (hostname/timezone/DNS/NTP), structured.")
        .def("system_state",
            [](stelleri::client::NetconfSession& session) {
                auto state = session.systemState();
                if (!state) {
                    throw std::runtime_error(state.error().message);
                }
                return *state;
            },
            "ietf-system system-state (platform/clock), structured.")
        .def("apply_interface_edit",
            [](stelleri::client::NetconfSession& session, const std::string& name,
                std::optional<std::string> description, std::optional<bool> enabled,
                std::optional<std::uint32_t> mtu, std::optional<std::string> media,
                std::vector<std::string> media_options,
                std::vector<std::string> capabilities,
                std::optional<std::string> network_instance,
                std::optional<bool> managed, std::optional<std::string> type,
                std::optional<std::string> clone_type,
                std::optional<std::string> parent_interface,
                std::optional<std::uint32_t> vlan_id, bool remove,
                std::vector<std::string> remove_fields,
                std::vector<std::string> remove_media_options,
                std::vector<std::string> remove_capabilities, py::kwargs extra) {
                py::dict dict = editDict(extra);
                dict["name"] = name;
                dict["description"] = description;
                dict["enabled"] = enabled;
                dict["mtu"] = mtu;
                dict["media"] = media;
                dict["media_options"] = media_options;
                dict["capabilities"] = capabilities;
                dict["network_instance"] = network_instance;
                dict["managed"] = managed;
                dict["type"] = type;
                dict["clone_type"] = clone_type;
                dict["parent_interface"] = parent_interface;
                dict["vlan_id"] = vlan_id;
                dict["remove"] = remove;
                dict["remove_fields"] = remove_fields;
                dict["remove_media_options"] = remove_media_options;
                dict["remove_capabilities"] = remove_capabilities;
                auto result = session.applyInterfaceEdits({interfaceEditFromDict(dict)},
                    kwBool(extra, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("name"), py::arg("description") = std::nullopt,
            py::arg("enabled") = std::nullopt, py::arg("mtu") = std::nullopt,
            py::arg("media") = std::nullopt, py::arg("media_options") = std::vector<std::string>{},
            py::arg("capabilities") = std::vector<std::string>{},
            py::arg("network_instance") = std::nullopt, py::arg("managed") = std::nullopt,
            py::arg("type") = std::nullopt, py::arg("clone_type") = std::nullopt,
            py::arg("parent_interface") = std::nullopt, py::arg("vlan_id") = std::nullopt,
            py::arg("remove") = false,
            py::arg("remove_fields") = std::vector<std::string>{},
            py::arg("remove_media_options") = std::vector<std::string>{},
            py::arg("remove_capabilities") = std::vector<std::string>{},
            "Apply and commit interface settings.")
        .def("apply_lldp_edit",
            [](stelleri::client::NetconfSession& session, std::optional<bool> enabled,
                std::optional<std::string> system_name,
                std::optional<std::string> system_description,
                std::optional<std::uint32_t> hello_timer, std::optional<std::uint32_t> ttl,
                std::optional<std::string> interface_name,
                std::optional<bool> interface_enabled, bool remove, py::kwargs extra) {
                py::dict dict = editDict(extra);
                dict["enabled"] = enabled;
                dict["system_name"] = system_name;
                dict["system_description"] = system_description;
                dict["hello_timer"] = hello_timer;
                dict["ttl"] = ttl;
                dict["interface_name"] = interface_name;
                dict["interface_enabled"] = interface_enabled;
                dict["remove"] = remove;
                auto result = session.applyLldpEdits({lldpEditFromDict(dict)},
                    kwBool(extra, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("enabled") = std::nullopt, py::arg("system_name") = std::nullopt,
            py::arg("system_description") = std::nullopt,
            py::arg("hello_timer") = std::nullopt, py::arg("ttl") = std::nullopt,
            py::arg("interface_name") = std::nullopt,
            py::arg("interface_enabled") = std::nullopt, py::arg("remove") = false,
            "Apply and commit LLDP configuration.")
        .def("apply_wireless_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applyWirelessEdits({wirelessEditFromDict(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Apply a wireless network edit (keyword arguments).")
        .def("apply_wireless_radio_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applyWirelessRadioEdits(
                    {wirelessRadioEditFromDict(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Apply a parent wireless radio edit (keyword arguments: " "name, country, regdomain, tx_power_max, remove_fields, " "remove).")
        .def("apply_netgraph_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applyNetgraphEdits(
                    {netgraphEditFromDict(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Apply a netgraph node/connection edit (keyword arguments).")
        .def("apply_vnet_jail_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applyVnetEdits(
                    {vnetJailEditFromDict(kwargs)}, {},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Apply a vnet jail binding edit (keyword arguments: " "name, enabled, interfaces, remove_interfaces, remove). " "The jail definition itself is apply_jail_edit.")
        .def("apply_epair_pair_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applyVnetEdits({},
                    {epairPairEditFromDict(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Apply an epair pair edit (keyword arguments: name, " "a_jail, b_jail, remove_fields, remove).")
        .def("apply_jail_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applyJailEdits(
                    {domainFieldEditFromDict(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Apply a jail edit (keyword arguments: name, " "fields={relative leaf path: value}, " "lists={leaf-list path: [values]}, remove_fields, remove).")
        .def("apply_vm_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applyVmEdits(
                    {domainFieldEditFromDict(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Apply a virtual machine edit (same keyword shape as " "apply_jail_edit).")
        .def("apply_zfs_pool_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applyZfsEdits(
                    {domainFieldEditFromDict(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Apply a ZFS pool edit (same keyword shape as " "apply_jail_edit).")
        .def("apply_neighbor_edit",
            [](stelleri::client::NetconfSession& session, const std::string& interface,
                const std::string& family, const std::string& ip,
                std::optional<std::string> link_layer_address, bool remove, py::kwargs extra) {
                py::dict dict = editDict(extra);
                dict["interface"] = interface;
                dict["family"] = family;
                dict["ip"] = ip;
                dict["link_layer_address"] = link_layer_address;
                dict["remove"] = remove;
                auto result = session.applyNeighborEdits({neighborEditFromDict(dict)},
                    kwBool(extra, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("interface"), py::arg("family"), py::arg("ip"),
            py::arg("link_layer_address") = std::nullopt, py::arg("remove") = false,
            "Apply and commit a neighbor entry change.")
        .def("apply_address_edit",
            [](stelleri::client::NetconfSession& session, const std::string& interface,
                const std::string& family, const std::string& ip,
                std::uint32_t prefix_length, bool remove, py::kwargs extra) {
                py::dict dict = editDict(extra);
                dict["interface"] = interface;
                dict["family"] = family;
                dict["ip"] = ip;
                dict["prefix_length"] = prefix_length;
                dict["remove"] = remove;
                auto result = session.applyAddressEdits({addressEditFromDict(dict)},
                    kwBool(extra, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("interface"), py::arg("family"), py::arg("ip"),
            py::arg("prefix_length"), py::arg("remove") = false,
            "Apply and commit an interface address change.")
        .def("apply_static_route_edit",
            [](stelleri::client::NetconfSession& session, const std::string& protocol_name,
                const std::string& family, const std::string& destination_prefix,
                std::optional<std::string> gateway,
                std::optional<std::string> outgoing_interface,
                std::optional<std::string> special_next_hop, bool remove,
                std::optional<std::string> network_instance, py::kwargs extra) {
                py::dict dict = editDict(extra);
                dict["protocol_name"] = protocol_name;
                dict["family"] = family;
                dict["destination_prefix"] = destination_prefix;
                dict["gateway"] = gateway;
                dict["outgoing_interface"] = outgoing_interface;
                dict["special_next_hop"] = special_next_hop;
                dict["remove"] = remove;
                dict["network_instance"] = network_instance;
                auto result = session.applyStaticRouteEdits({staticRouteEditFromDict(dict)},
                    kwBool(extra, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("protocol_name"), py::arg("family"), py::arg("destination_prefix"),
            py::arg("gateway") = std::nullopt,
            py::arg("outgoing_interface") = std::nullopt,
            py::arg("special_next_hop") = std::nullopt, py::arg("remove") = false,
            py::arg("network_instance") = std::nullopt,
            "Apply and commit a static route change.")
        .def("apply_network_instance_edit",
            [](stelleri::client::NetconfSession& session, const std::string& name,
                std::optional<std::uint32_t> fib,
                std::optional<std::uint16_t> firewall_set,
                std::optional<bool> enabled, const std::string& root_type, bool remove,
                std::vector<std::string> remove_fields, py::kwargs extra) {
                py::dict dict = editDict(extra);
                dict["name"] = name;
                dict["fib"] = fib;
                dict["firewall_set"] = firewall_set;
                dict["enabled"] = enabled;
                dict["root_type"] = root_type;
                dict["remove"] = remove;
                dict["remove_fields"] = remove_fields;
                auto result = session.applyNetworkInstanceEdits(
                    {networkInstanceEditFromDict(dict)}, kwBool(extra, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("name"), py::arg("fib") = std::nullopt,
            py::arg("firewall_set") = std::nullopt, py::arg("enabled") = std::nullopt,
            py::arg("root_type") = "vrf-root", py::arg("remove") = false,
            py::arg("remove_fields") = std::vector<std::string>{},
            "Apply and commit a network-instance change.")
        .def("apply_acl_edit",
            [](stelleri::client::NetconfSession& session, const std::string& name,
                std::optional<std::string> type, std::optional<std::uint16_t> ipfw_set,
                py::list aces, bool remove, py::kwargs extra) {
                py::dict dict = editDict(extra);
                dict["name"] = name;
                dict["type"] = type;
                dict["ipfw_set"] = ipfw_set;
                dict["aces"] = aces;
                dict["remove"] = remove;
                auto result = session.applyAclEdits({aclEditFromDict(dict)},
                    kwBool(extra, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("name"), py::arg("type") = std::nullopt,
            py::arg("ipfw_set") = std::nullopt, py::arg("aces") = py::list{},
            py::arg("remove") = false,
            "Apply and commit an ACL change. Each ACE is " "(name, family, protocol, source_network, destination_network, forwarding" "[, remove, nat_instance, pipe, queue]).")
        .def("establish_subscription",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto request = subscriptionRequestFromKwargs(kwargs);
                auto result = session.establishSubscription(request);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
                return *result;
            },
            "Establish an RFC 8639 subscription. Keyword arguments: stream, " "replay_start_time, stream_filter_name, stream_xpath_filter, " "stream_subtree_filter ([(path, value_or_None)]), datastore, " "selection_filter_ref, datastore_xpath_filter, " "datastore_subtree_filter, trigger " "(periodic/on-change), period_centiseconds, anchor_time, " "dampening_period_centiseconds, sync_on_start, excluded_changes, " "stop_time, encoding, dscp, weighting, dependency.")
        .def("modify_subscription",
            [](stelleri::client::NetconfSession& session, std::uint32_t id,
                py::kwargs kwargs) {
                auto request = subscriptionRequestFromKwargs(kwargs);
                auto result = session.modifySubscription(id, request);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("id"), "Modify an RFC 8639 subscription (same keywords as establish).")
        .def("delete_subscription",
            [](stelleri::client::NetconfSession& session, std::uint32_t id) {
                auto result = session.deleteSubscription(id);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("id"), "Delete an RFC 8639 subscription.")
        .def("resync_subscription",
            [](stelleri::client::NetconfSession& session, std::uint32_t id) {
                auto result = session.resyncSubscription(id);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("id"), "Resync an on-change yang-push subscription.")
        .def("subscriptions",
            [](stelleri::client::NetconfSession& session) {
                auto subscriptions = session.subscriptions();
                if (!subscriptions) {
                    throw std::runtime_error(subscriptions.error().message);
                }
                return *subscriptions;
            },
            "Active subscriptions from the operational datastore.")
        .def("poll_notification",
            [](stelleri::client::NetconfSession& session, int timeout_ms) {
                auto notification = session.pollNotification(timeout_ms);
                if (!notification) {
                    throw std::runtime_error(notification.error().message);
                }
                return *notification;
            },
            py::arg("timeout_ms") = 0,
            "Wait for one notification; None on timeout.")
        .def("get",
            [](stelleri::client::NetconfSession& session,
                std::optional<std::string> with_defaults) {
                auto entries = session.get(with_defaults);
                if (!entries) {
                    throw std::runtime_error(entries.error().message);
                }
                return *entries;
            },
            py::arg("with_defaults") = std::nullopt, "<get> flattened leaves.")
        .def("get_config",
            [](stelleri::client::NetconfSession& session, const std::string& datastore,
                std::optional<std::string> with_defaults) {
                auto entries = session.getConfig(datastore, with_defaults);
                if (!entries) {
                    throw std::runtime_error(entries.error().message);
                }
                return *entries;
            },
            py::arg("datastore"), py::arg("with_defaults") = std::nullopt,
            "<get-config> flattened leaves.")
        .def("get_data",
            [](stelleri::client::NetconfSession& session, const std::string& datastore,
                std::optional<std::string> xpath_filter,
                std::optional<std::string> with_defaults,
                std::optional<bool> config_filter,
                std::vector<std::string> origin_filter,
                std::vector<std::string> negated_origin_filter,
                std::optional<std::string> max_depth, bool with_origin) {
                auto entries = session.getData(datastore, xpath_filter, with_defaults,
                    config_filter, origin_filter, negated_origin_filter, max_depth,
                    with_origin);
                if (!entries) {
                    throw std::runtime_error(entries.error().message);
                }
                return *entries;
            },
            py::arg("datastore"), py::arg("xpath_filter") = std::nullopt,
            py::arg("with_defaults") = std::nullopt, py::arg("config_filter") = std::nullopt,
            py::arg("origin_filter") = std::vector<std::string>{},
            py::arg("negated_origin_filter") = std::vector<std::string>{},
            py::arg("max_depth") = std::nullopt, py::arg("with_origin") = false,
            "NMDA <get-data> flattened leaves.")
        .def("datastore_config",
            [](stelleri::client::NetconfSession& session, const std::string& datastore) {
                auto entries = session.datastoreConfig(datastore);
                if (!entries) {
                    throw std::runtime_error(entries.error().message);
                }
                return *entries;
            },
            py::arg("datastore"), "Any datastore as flattened leaves.")
        .def("apply_leaf_edits",
            [](stelleri::client::NetconfSession& session, py::list edits, bool commit) {
                auto result = session.applyLeafEdits(leafEditsFromList(edits), commit);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("edits"), py::arg("commit") = true,
            "Generic structured edits: [(path, value_or_None[, operation])].")
        .def("apply_edit_batch",
            [](stelleri::client::NetconfSession& session, py::dict batch, bool commit) {
                auto result = session.applyEditBatch(editBatchFromDict(batch), commit);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("batch"), py::arg("commit") = true,
            "Atomic multi-domain edit: one edit-config + one commit, " "discard on failure. batch is {domain: [edit dicts]} with " "domains interfaces/addresses/neighbors/static_routes/" "network_instances/lldp/acls/acl_attachments/wireless/" "wireless_radios/netgraph/vnet_jails/epair_pairs/jails/" "virtual_machines/zfs_pools/system/nacm/ipfw/symmetric_keys/asymmetric_keys/" "truststore_certificates/truststore_public_keys, " "plus leaf_edits=[(path, value_or_None[, operation])]. " "Edit dict keys are the apply_* keyword names.")
        .def("edit_config",
            [](stelleri::client::NetconfSession& session, py::list edits) {
                auto result = session.editConfig(leafEditsFromList(edits));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("edits"), "edit-config to candidate without committing.")
        .def("edit_data",
            [](stelleri::client::NetconfSession& session, const std::string& datastore,
                py::list edits) {
                auto result = session.editData(datastore, leafEditsFromList(edits));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("datastore"), py::arg("edits"), "NMDA edit-data.")
        .def("apply_system_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applySystemEdits({systemEditFromDict(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Apply an ietf-system edit (keyword arguments).")
        .def("apply_nacm_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applyNacmEdits({nacmEditFromDict(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Apply an ietf-netconf-acm edit (keyword arguments).")
        .def("apply_ipfw_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applyIpfwEdits({ipfwEditFromDict(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Apply stelleri-ipfw NAT44/dummynet configuration (keyword arguments).")
        .def("apply_acl_attachment_edit",
            [](stelleri::client::NetconfSession& session, const std::string& interface,
                const std::string& direction, const std::string& acl_name, bool remove,
                bool commit) {
                stelleri::client::AclAttachmentEdit edit;
                edit.interface = interface;
                edit.direction = direction;
                edit.aclName = acl_name;
                edit.remove = remove;
                auto result = session.applyAclAttachmentEdits({edit}, commit);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("interface"), py::arg("direction"), py::arg("acl_name"),
            py::arg("remove") = false, py::arg("commit") = true,
            "Attach/detach an ACL at an interface attachment point.")
        .def("apply_symmetric_key_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applySymmetricKeyEdits(
                    {symmetricKeyEditFromDict(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Create/update/delete a keystore symmetric key (keywords: " "name, key_format, cleartext_key, hidden, encrypted_value, " "encrypted_value_format, encrypted_by_symmetric_key_ref, " "encrypted_by_asymmetric_key_ref, remove).")
        .def("apply_asymmetric_key_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applyAsymmetricKeyEdits(
                    {asymmetricKeyEditFromDict(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Create/update/delete a keystore asymmetric key (keywords: " "name, public_key_format, public_key, private_key_format, " "cleartext_private_key, hidden_private_key, " "encrypted_private_key, encrypted_value_format, " "encrypted_by_*_ref, certificates=[{name, cert_data, " "remove}], remove).")
        .def("apply_truststore_certificate_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applyTruststoreCertificateEdits(
                    {truststoreCertificateEditFromDict(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Create/update/delete a truststore certificate (keywords: " "bag, bag_description, name, cert_data, remove, remove_bag).")
        .def("apply_truststore_public_key_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applyTruststorePublicKeyEdits(
                    {truststorePublicKeyEditFromDict(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Create/update/delete a truststore public key (keywords: " "bag, bag_description, name, public_key_format, public_key, " "remove, remove_bag).")
        .def("copy_config",
            [](stelleri::client::NetconfSession& session, const std::string& source,
                const std::string& target) {
                auto result = session.copyConfig(source, target);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("source"), py::arg("target"), "<copy-config>.")
        .def("delete_config",
            [](stelleri::client::NetconfSession& session, const std::string& target) {
                auto result = session.deleteConfig(target);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("target") = "startup", "<delete-config>.")
        .def("lock",
            [](stelleri::client::NetconfSession& session, const std::string& target) {
                auto result = session.lock(target);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("target"), "<lock> a datastore.")
        .def("unlock",
            [](stelleri::client::NetconfSession& session, const std::string& target) {
                auto result = session.unlock(target);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("target"), "<unlock> a datastore.")
        .def("commit",
            [](stelleri::client::NetconfSession& session, bool confirmed,
                std::optional<std::uint32_t> confirm_timeout,
                std::optional<std::string> persist,
                std::optional<std::string> persist_id) {
                stelleri::client::CommitRequest request;
                request.confirmed = confirmed;
                request.confirmTimeout = confirm_timeout;
                request.persist = std::move(persist);
                request.persistId = std::move(persist_id);
                auto result = session.commit(request);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("confirmed") = false, py::arg("confirm_timeout") = std::nullopt,
            py::arg("persist") = std::nullopt, py::arg("persist_id") = std::nullopt,
            "<commit>, optionally confirmed.")
        .def("cancel_commit",
            [](stelleri::client::NetconfSession& session,
                std::optional<std::string> persist_id) {
                auto result = session.cancelCommit(persist_id);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("persist_id") = std::nullopt, "<cancel-commit>.")
        .def("validate",
            [](stelleri::client::NetconfSession& session, const std::string& source) {
                auto result = session.validate(source);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("source") = "candidate", "<validate> a datastore.")
        .def("kill_session",
            [](stelleri::client::NetconfSession& session, std::uint32_t session_id) {
                auto result = session.killSession(session_id);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("session_id"), "<kill-session>.")
        .def("close_session",
            [](stelleri::client::NetconfSession& session) {
                auto result = session.closeSession();
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "<close-session>.")
        .def("get_schema",
            [](stelleri::client::NetconfSession& session, const std::string& identifier,
                std::optional<std::string> version, std::optional<std::string> format) {
                auto schema = session.getSchema(identifier, version, format);
                if (!schema) {
                    throw std::runtime_error(schema.error().message);
                }
                return *schema;
            },
            py::arg("identifier"), py::arg("version") = std::nullopt,
            py::arg("format") = std::nullopt, "ietf-netconf-monitoring get-schema.")
        .def("schema_modules",
            [](stelleri::client::NetconfSession& session) {
                auto modules = session.schemaModules();
                if (!modules) {
                    throw std::runtime_error(modules.error().message);
                }
                py::list result;
                for (const auto& module : *modules) {
                    py::dict entry;
                    entry["name"] = module.name;
                    entry["revision"] = module.revision;
                    entry["namespace"] = module.ns;
                    entry["features"] = module.features;
                    entry["implemented"] = module.implemented;
                    result.append(entry);
                }
                return result;
            },
            "Server modules enumerated from ietf-yang-library over NETCONF.")
        .def("schema_tree",
            [](stelleri::client::NetconfSession& session) {
                auto tree = session.schemaTree();
                if (!tree) {
                    throw std::runtime_error(tree.error().message);
                }
                py::list result;
                for (const auto& node : *tree) {
                    py::dict entry;
                    entry["path"] = node.path;
                    entry["parent"] = node.parent;
                    entry["name"] = node.name;
                    entry["module"] = node.module;
                    entry["kind"] = node.kind;
                    entry["config"] = node.config;
                    entry["mandatory"] = node.mandatory;
                    entry["presence"] = node.presence;
                    entry["augment"] = node.augment;
                    entry["status"] = node.status;
                    entry["description"] = node.description;
                    entry["type"] = node.type;
                    entry["units"] = node.units;
                    entry["leafref_path"] = node.leafrefPath;
                    entry["values"] = node.values;
                    entry["keys"] = node.keys;
                    entry["defaults"] = node.defaults;
                    entry["ranges"] = node.ranges;
                    entry["lengths"] = node.lengths;
                    py::list patterns;
                    for (const auto& pattern : node.patterns) {
                        py::dict patternEntry;
                        patternEntry["expr"] = pattern.expr;
                        patternEntry["inverted"] = pattern.inverted;
                        patternEntry["posix"] = pattern.posix;
                        patterns.append(patternEntry);
                    }
                    entry["patterns"] = patterns;
                    entry["min_elements"] = node.minElements
                        ? py::cast(*node.minElements)
                        : py::none();
                    entry["max_elements"] = node.maxElements
                        ? py::cast(*node.maxElements)
                        : py::none();
                    result.append(entry);
                }
                return result;
            },
            "Server schema nodes for schema-driven completion/typing.")
        .def("set_current_datetime",
            [](stelleri::client::NetconfSession& session, const std::string& datetime) {
                auto result = session.setCurrentDatetime(datetime);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("datetime"), "ietf-system set-current-datetime.")
        .def("system_restart",
            [](stelleri::client::NetconfSession& session) {
                auto result = session.systemRestart();
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "ietf-system system-restart (server refuses; see Netconf.hpp).")
        .def("system_shutdown",
            [](stelleri::client::NetconfSession& session) {
                auto result = session.systemShutdown();
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "ietf-system system-shutdown (server refuses; see Netconf.hpp).")
        .def("kill_subscription",
            [](stelleri::client::NetconfSession& session, std::uint32_t id) {
                auto result = session.killSubscription(id);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("id"), "RFC 8639 kill-subscription.")
        .def("discard",
            [](stelleri::client::NetconfSession& session) {
                auto result = session.discard();
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Discard uncommitted candidate changes.");
}
