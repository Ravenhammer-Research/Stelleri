#include "client/Lldp.hpp"
#include "client/Netconf.hpp"

#include <libyang/log.h>
#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include <stdexcept>

namespace py = pybind11;

namespace {

void advertise(const std::string& name, const std::string& description,
    const std::string& managementPattern)
{
    if (auto result
        = stelleri::client::advertiseInstance(name, description, managementPattern);
        !result) {
        throw std::runtime_error(result.error().message);
    }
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
    request.datastore = text("datastore");
    request.selectionFilterRef = text("selection_filter_ref");
    request.datastoreXpathFilter = text("datastore_xpath_filter");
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

stelleri::client::SystemEdit systemEditFromKwargs(const py::kwargs& kwargs)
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
    return edit;
}

stelleri::client::NacmEdit nacmEditFromKwargs(const py::kwargs& kwargs)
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

stelleri::client::IpfwEdit ipfwEditFromKwargs(const py::kwargs& kwargs)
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
            return "Instance(name='" + instance.name + "', addresses="
                + std::to_string(instance.managementAddresses.size()) + ")";
        });

    module.def("looks_like_stelleri", &stelleri::client::looksLikeStelleri,
        py::arg("name"), py::arg("description"),
        "True when an LLDP neighbor looks like a Stelleri instance.");
    module.def(
        "discover_instances",
        []() {
            auto instances = stelleri::client::discoverInstances();
            if (!instances) {
                throw std::runtime_error(instances.error().message);
            }
            return *instances;
        },
        "Find Stelleri instances through LLDP.");
    module.def("advertise_instance", &advertise, py::arg("name"), py::arg("description"),
        py::arg("management_pattern") = std::string{},
        "Advertise this host as a Stelleri instance through LLDP.");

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

    py::class_<stelleri::client::Acl>(module, "Acl")
        .def_readonly("name", &stelleri::client::Acl::name)
        .def_readonly("type", &stelleri::client::Acl::type)
        .def_readonly("ipfw_set", &stelleri::client::Acl::ipfwSet)
        .def_readonly("aces", &stelleri::client::Acl::aces)
        .def_readonly("ace_summaries", &stelleri::client::Acl::aceSummaries);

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
        .def_readonly("privacy", &stelleri::client::WirelessScanResult::privacy);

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
        .def_readonly("scan_results",
            &stelleri::client::WirelessState::scanResults);

    py::class_<stelleri::client::ConfigEntry>(module, "ConfigEntry")
        .def_readonly("path", &stelleri::client::ConfigEntry::path)
        .def_readonly("value", &stelleri::client::ConfigEntry::value);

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
        .def("running_config",
            [](stelleri::client::NetconfSession& session) {
                auto entries = session.runningConfig();
                if (!entries) {
                    throw std::runtime_error(entries.error().message);
                }
                return *entries;
            },
            "The running configuration as flattened leaf entries.")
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
                stelleri::client::InterfaceEdit edit;
                edit.name = name;
                edit.type = std::move(type);
                edit.description = std::move(description);
                edit.enabled = enabled;
                edit.mtu = mtu;
                edit.media = std::move(media);
                edit.mediaOptions = std::move(media_options);
                edit.capabilities = std::move(capabilities);
                edit.networkInstance = std::move(network_instance);
                edit.managed = managed;
                edit.cloneType = std::move(clone_type);
                edit.parentInterface = std::move(parent_interface);
                edit.vlanId = vlan_id;
                edit.removeFields = std::move(remove_fields);
                edit.removeMediaOptions = std::move(remove_media_options);
                edit.removeCapabilities = std::move(remove_capabilities);
                edit.remove = remove;
                edit.linkUpDownTrapEnable = kwOpt<bool>(extra, "link_up_down_trap_enable");
                edit.memberInterfaces = kwList(extra, "member_interfaces");
                edit.removeMemberInterfaces = kwList(extra, "remove_member_interfaces");
                edit.laggProtocol = kwOpt<std::string>(extra, "lagg_protocol");
                edit.tunnelSource = kwOpt<std::string>(extra, "tunnel_source");
                edit.tunnelDestination = kwOpt<std::string>(extra, "tunnel_destination");
                edit.ipv4Enabled = kwOpt<bool>(extra, "ipv4_enabled");
                edit.ipv4Forwarding = kwOpt<bool>(extra, "ipv4_forwarding");
                edit.ipv6Enabled = kwOpt<bool>(extra, "ipv6_enabled");
                edit.ipv6Forwarding = kwOpt<bool>(extra, "ipv6_forwarding");
                edit.ipv6Mtu = kwOpt<std::uint32_t>(extra, "ipv6_mtu");
                edit.ipv4NetworkInstance = kwOpt<std::string>(extra, "ipv4_network_instance");
                edit.ipv6NetworkInstance = kwOpt<std::string>(extra, "ipv6_network_instance");
                edit.dupAddrDetectTransmits
                    = kwOpt<std::uint32_t>(extra, "dup_addr_detect_transmits");
                edit.autoconfCreateGlobalAddresses
                    = kwOpt<bool>(extra, "autoconf_create_global_addresses");
                auto result = session.applyInterfaceEdits({edit}, kwBool(extra, "commit", true));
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
                stelleri::client::LldpEdit edit;
                edit.enabled = enabled;
                edit.systemName = std::move(system_name);
                edit.systemDescription = std::move(system_description);
                edit.helloTimer = hello_timer;
                edit.ttl = ttl;
                edit.interfaceName = std::move(interface_name);
                edit.interfaceEnabled = interface_enabled;
                edit.remove = remove;
                edit.chassisId = kwOpt<std::string>(extra, "chassis_id");
                edit.chassisIdType = kwOpt<std::string>(extra, "chassis_id_type");
                edit.managementInterface = kwOpt<std::string>(extra, "management_interface");
                edit.suppressTlvAdvertisement = kwList(extra, "suppress_tlv_advertisement");
                edit.removeSuppressTlvAdvertisement
                    = kwList(extra, "remove_suppress_tlv_advertisement");
                edit.interfacePortDescription
                    = kwOpt<std::string>(extra, "interface_port_description");
                edit.interfaceCustomTlvNames = kwList(extra, "interface_custom_tlv_names");
                edit.removeInterfaceCustomTlvNames
                    = kwList(extra, "remove_interface_custom_tlv_names");
                if (extra.contains("custom_tlvs") && !extra["custom_tlvs"].is_none()) {
                    for (const auto& item : py::cast<py::list>(extra["custom_tlvs"])) {
                        auto dict = py::cast<py::dict>(item);
                        stelleri::client::LldpEdit::CustomTlv tlv;
                        tlv.name = py::cast<std::string>(dict["name"]);
                        tlv.type = kwOpt<std::uint32_t>(dict, "type");
                        tlv.oui = kwOpt<std::string>(dict, "oui");
                        tlv.ouiSubtype = kwOpt<std::uint32_t>(dict, "oui_subtype");
                        tlv.value = kwOpt<std::string>(dict, "value");
                        tlv.remove = kwOpt<bool>(dict, "remove").value_or(false);
                        edit.customTlvs.push_back(std::move(tlv));
                    }
                }
                auto result = session.applyLldpEdits({edit}, kwBool(extra, "commit", true));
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
                stelleri::client::WirelessEdit edit;
                edit.interface = kwOpt<std::string>(kwargs, "interface").value_or("");
                edit.ssid = kwOpt<std::string>(kwargs, "ssid").value_or("");
                edit.security = kwOpt<std::string>(kwargs, "security");
                edit.enabled = kwOpt<bool>(kwargs, "enabled");
                edit.priority = kwOpt<std::int32_t>(kwargs, "priority");
                edit.hidden = kwOpt<bool>(kwargs, "hidden");
                edit.bssid = kwOpt<std::string>(kwargs, "bssid");
                if (kwargs.contains("frequencies")
                    && !kwargs["frequencies"].is_none()) {
                    edit.frequencies
                        = py::cast<std::vector<std::uint32_t>>(
                            kwargs["frequencies"]);
                }
                edit.passphrase = kwOpt<std::string>(kwargs, "passphrase");
                edit.managementFrameProtection
                    = kwOpt<std::string>(kwargs, "management_frame_protection");
                edit.eapMethod = kwOpt<std::string>(kwargs, "eap_method");
                edit.identity = kwOpt<std::string>(kwargs, "identity");
                edit.anonymousIdentity
                    = kwOpt<std::string>(kwargs, "anonymous_identity");
                edit.password = kwOpt<std::string>(kwargs, "password");
                edit.phase2 = kwOpt<std::string>(kwargs, "phase2");
                edit.caCertificate = kwOpt<std::string>(kwargs, "ca_certificate");
                edit.clientCertificate
                    = kwOpt<std::string>(kwargs, "client_certificate");
                edit.privateKey = kwOpt<std::string>(kwargs, "private_key");
                edit.privateKeyPassphrase
                    = kwOpt<std::string>(kwargs, "private_key_passphrase");
                edit.domainSuffixMatch
                    = kwOpt<std::string>(kwargs, "domain_suffix_match");
                edit.country = kwOpt<std::string>(kwargs, "country");
                edit.roaming = kwOpt<std::string>(kwargs, "roaming");
                edit.powerSave = kwOpt<bool>(kwargs, "power_save");
                edit.backgroundScan = kwOpt<bool>(kwargs, "background_scan");
                edit.remove = kwBool(kwargs, "remove", false);
                auto result = session.applyWirelessEdits({edit},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Apply a wireless network edit (keyword arguments).")
        .def("apply_neighbor_edit",
            [](stelleri::client::NetconfSession& session, const std::string& interface,
                const std::string& family, const std::string& ip,
                std::optional<std::string> link_layer_address, bool remove, py::kwargs extra) {
                stelleri::client::NeighborEdit edit;
                edit.interface = interface;
                edit.family = family;
                edit.ip = ip;
                edit.linkLayerAddress = std::move(link_layer_address);
                edit.remove = remove;
                auto result = session.applyNeighborEdits({edit}, kwBool(extra, "commit", true));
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
                stelleri::client::AddressEdit edit;
                edit.interface = interface;
                edit.family = family;
                edit.ip = ip;
                edit.prefixLength = prefix_length;
                edit.remove = remove;
                auto result = session.applyAddressEdits({edit}, kwBool(extra, "commit", true));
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
                stelleri::client::StaticRouteEdit edit;
                edit.protocolName = protocol_name;
                edit.family = family;
                edit.destinationPrefix = destination_prefix;
                edit.gateway = std::move(gateway);
                edit.outgoingInterface = std::move(outgoing_interface);
                edit.specialNextHop = std::move(special_next_hop);
                edit.networkInstance = std::move(network_instance);
                edit.remove = remove;
                edit.description = kwOpt<std::string>(extra, "description");
                edit.protocolDescription = kwOpt<std::string>(extra, "protocol_description");
                if (extra.contains("next_hops") && !extra["next_hops"].is_none()) {
                    for (const auto& item : py::cast<py::list>(extra["next_hops"])) {
                        auto pair = py::cast<py::tuple>(item);
                        std::optional<std::string> gateway;
                        std::optional<std::string> outgoing;
                        if (!pair[0].is_none()) gateway = py::cast<std::string>(pair[0]);
                        if (pair.size() > 1 && !pair[1].is_none()) {
                            outgoing = py::cast<std::string>(pair[1]);
                        }
                        edit.nextHops.emplace_back(gateway, outgoing);
                    }
                }
                auto result = session.applyStaticRouteEdits({edit}, kwBool(extra, "commit", true));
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
                stelleri::client::NetworkInstanceEdit edit;
                edit.name = name;
                edit.fib = fib;
                edit.firewallSet = firewall_set;
                edit.enabled = enabled;
                edit.rootType = root_type;
                edit.removeFields = std::move(remove_fields);
                edit.remove = remove;
                edit.description = kwOpt<std::string>(extra, "description");
                auto result = session.applyNetworkInstanceEdits({edit},
                    kwBool(extra, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("name"), py::arg("fib") = std::nullopt,
            py::arg("firewall_set") = std::nullopt, py::arg("enabled") = std::nullopt,
            py::arg("root_type") = "fib-root", py::arg("remove") = false,
            py::arg("remove_fields") = std::vector<std::string>{},
            "Apply and commit a network-instance change.")
        .def("apply_acl_edit",
            [](stelleri::client::NetconfSession& session, const std::string& name,
                std::optional<std::string> type, std::optional<std::uint16_t> ipfw_set,
                py::list aces, bool remove, py::kwargs extra) {
                stelleri::client::AclEdit edit;
                edit.name = name;
                edit.type = std::move(type);
                edit.ipfwSet = ipfw_set;
                edit.remove = remove;
                for (const auto& item : aces) {
                    auto tuple = py::cast<py::tuple>(item);
                    if (tuple.size() != 6 && tuple.size() != 10) {
                        throw std::runtime_error(
                            "ace must be (name, family, protocol, source, destination, "
                            "forwarding[, remove, nat_instance, pipe, queue])");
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
                if (extra.contains("ace_details") && !extra["ace_details"].is_none()) {
                    for (const auto& item : py::cast<py::list>(extra["ace_details"])) {
                        auto dict = py::cast<py::dict>(item);
                        const auto aceName = py::cast<std::string>(dict["name"]);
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
                            ace->family = kwOpt<std::string>(dict, "family").value_or("ipv4");
                        }
                        ace->logging = kwOpt<bool>(dict, "logging");
                        ace->ingressInterface = kwOpt<std::string>(dict, "ingress_interface");
                        ace->egressInterface = kwOpt<std::string>(dict, "egress_interface");
                        ace->dscp = kwOpt<std::uint32_t>(dict, "dscp");
                        ace->ecn = kwOpt<std::uint32_t>(dict, "ecn");
                        ace->length = kwOpt<std::uint32_t>(dict, "length");
                        ace->ttl = kwOpt<std::uint32_t>(dict, "ttl");
                        ace->flowLabel = kwOpt<std::uint32_t>(dict, "flow_label");
                        ace->ihl = kwOpt<std::uint32_t>(dict, "ihl");
                        ace->ipv4Flags = kwOpt<std::string>(dict, "ipv4_flags");
                        ace->offset = kwOpt<std::uint32_t>(dict, "offset");
                        ace->identification = kwOpt<std::uint32_t>(dict, "identification");
                        ace->l4 = kwOpt<std::string>(dict, "l4").value_or(ace->l4);
                        ace->sourcePort = kwOpt<std::string>(dict, "source_port");
                        ace->destinationPort = kwOpt<std::string>(dict, "destination_port");
                        ace->icmpType = kwOpt<std::uint32_t>(dict, "icmp_type");
                        ace->icmpCode = kwOpt<std::uint32_t>(dict, "icmp_code");
                        ace->icmpRestOfHeader = kwOpt<std::uint32_t>(dict, "icmp_rest_of_header");
                        ace->tcpSequenceNumber = kwOpt<std::uint32_t>(dict, "tcp_sequence_number");
                        ace->tcpAcknowledgementNumber
                            = kwOpt<std::uint32_t>(dict, "tcp_acknowledgement_number");
                        ace->tcpDataOffset = kwOpt<std::uint32_t>(dict, "tcp_data_offset");
                        ace->tcpReserved = kwOpt<std::uint32_t>(dict, "tcp_reserved");
                        ace->tcpFlags = kwOpt<std::string>(dict, "tcp_flags");
                        ace->tcpWindowSize = kwOpt<std::uint32_t>(dict, "tcp_window_size");
                        ace->tcpUrgentPointer = kwOpt<std::uint32_t>(dict, "tcp_urgent_pointer");
                        ace->tcpOptions = kwOpt<std::string>(dict, "tcp_options");
                        ace->udpLength = kwOpt<std::uint32_t>(dict, "udp_length");
                    }
                }
                auto result = session.applyAclEdits({edit}, kwBool(extra, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("name"), py::arg("type") = std::nullopt,
            py::arg("ipfw_set") = std::nullopt, py::arg("aces") = py::list{},
            py::arg("remove") = false,
            "Apply and commit an ACL change. Each ACE is "
            "(name, family, protocol, source_network, destination_network, forwarding"
            "[, remove, nat_instance, pipe, queue]).")
        .def("establish_subscription",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto request = subscriptionRequestFromKwargs(kwargs);
                auto result = session.establishSubscription(request);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
                return *result;
            },
            "Establish an RFC 8639 subscription. Keyword arguments: stream, "
            "replay_start_time, stream_filter_name, stream_xpath_filter, datastore, "
            "selection_filter_ref, datastore_xpath_filter, trigger "
            "(periodic/on-change), period_centiseconds, anchor_time, "
            "dampening_period_centiseconds, sync_on_start, excluded_changes, "
            "stop_time, encoding, dscp, weighting, dependency.")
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
                auto result = session.applySystemEdits({systemEditFromKwargs(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Apply an ietf-system edit (keyword arguments).")
        .def("apply_nacm_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applyNacmEdits({nacmEditFromKwargs(kwargs)},
                    kwBool(kwargs, "commit", true));
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Apply an ietf-netconf-acm edit (keyword arguments).")
        .def("apply_ipfw_edit",
            [](stelleri::client::NetconfSession& session, py::kwargs kwargs) {
                auto result = session.applyIpfwEdits({ipfwEditFromKwargs(kwargs)},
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
