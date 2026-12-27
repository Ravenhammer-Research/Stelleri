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
        .def_readonly("out_drops", &stelleri::client::Interface::outDrops);

    py::class_<stelleri::client::Route>(module, "Route")
        .def_readonly("fib", &stelleri::client::Route::fib)
        .def_readonly("family", &stelleri::client::Route::family)
        .def_readonly("destination", &stelleri::client::Route::destination)
        .def_readonly("prefix_length", &stelleri::client::Route::prefixLength)
        .def_readonly("gateway", &stelleri::client::Route::gateway)
        .def_readonly("interface", &stelleri::client::Route::interface)
        .def_readonly("flags", &stelleri::client::Route::flags);

    py::class_<stelleri::client::NetworkInstance>(module, "NetworkInstance")
        .def_readonly("name", &stelleri::client::NetworkInstance::name)
        .def_readonly("fib", &stelleri::client::NetworkInstance::fib);

    py::class_<stelleri::client::Neighbor>(module, "Neighbor")
        .def_readonly("interface", &stelleri::client::Neighbor::interface)
        .def_readonly("family", &stelleri::client::Neighbor::family)
        .def_readonly("ip", &stelleri::client::Neighbor::ip)
        .def_readonly("link_layer_address", &stelleri::client::Neighbor::linkLayerAddress);

    py::class_<stelleri::client::Acl>(module, "Acl")
        .def_readonly("name", &stelleri::client::Acl::name)
        .def_readonly("type", &stelleri::client::Acl::type)
        .def_readonly("ipfw_set", &stelleri::client::Acl::ipfwSet)
        .def_readonly("aces", &stelleri::client::Acl::aces);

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

    py::class_<stelleri::client::ConfigEntry>(module, "ConfigEntry")
        .def_readonly("path", &stelleri::client::ConfigEntry::path)
        .def_readonly("value", &stelleri::client::ConfigEntry::value);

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
            py::arg("host"), py::arg("port") = 830, py::arg("cert_path"), py::arg("key_path"),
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
            "Kernel routes from the operational datastore.")
        .def("network_instances",
            [](stelleri::client::NetconfSession& session) {
                auto instances = session.networkInstances();
                if (!instances) {
                    throw std::runtime_error(instances.error().message);
                }
                return *instances;
            },
            "Network instances and their FIBs from the running configuration.")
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
        .def("running_config",
            [](stelleri::client::NetconfSession& session) {
                auto entries = session.runningConfig();
                if (!entries) {
                    throw std::runtime_error(entries.error().message);
                }
                return *entries;
            },
            "The running configuration as flattened leaf entries.")
        .def("running_config_xml",
            [](stelleri::client::NetconfSession& session) {
                auto xml = session.runningConfigXml();
                if (!xml) {
                    throw std::runtime_error(xml.error().message);
                }
                return *xml;
            },
            "The running configuration serialized as XML.")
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
                std::optional<std::uint32_t> vlan_id, bool remove) {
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
                edit.remove = remove;
                auto result = session.applyInterfaceEdits({edit});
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
            "Apply and commit interface settings.")
        .def("apply_lldp_edit",
            [](stelleri::client::NetconfSession& session, std::optional<bool> enabled,
                std::optional<std::string> system_name,
                std::optional<std::string> system_description,
                std::optional<std::uint32_t> hello_timer, std::optional<std::uint32_t> ttl,
                std::optional<std::string> interface_name,
                std::optional<bool> interface_enabled, bool remove) {
                stelleri::client::LldpEdit edit;
                edit.enabled = enabled;
                edit.systemName = std::move(system_name);
                edit.systemDescription = std::move(system_description);
                edit.helloTimer = hello_timer;
                edit.ttl = ttl;
                edit.interfaceName = std::move(interface_name);
                edit.interfaceEnabled = interface_enabled;
                edit.remove = remove;
                auto result = session.applyLldpEdits({edit});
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
        .def("apply_neighbor_edit",
            [](stelleri::client::NetconfSession& session, const std::string& interface,
                const std::string& family, const std::string& ip,
                std::optional<std::string> link_layer_address, bool remove) {
                stelleri::client::NeighborEdit edit;
                edit.interface = interface;
                edit.family = family;
                edit.ip = ip;
                edit.linkLayerAddress = std::move(link_layer_address);
                edit.remove = remove;
                auto result = session.applyNeighborEdits({edit});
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
                std::uint32_t prefix_length, bool remove) {
                stelleri::client::AddressEdit edit;
                edit.interface = interface;
                edit.family = family;
                edit.ip = ip;
                edit.prefixLength = prefix_length;
                edit.remove = remove;
                auto result = session.applyAddressEdits({edit});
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
                std::optional<std::string> special_next_hop, bool remove) {
                stelleri::client::StaticRouteEdit edit;
                edit.protocolName = protocol_name;
                edit.family = family;
                edit.destinationPrefix = destination_prefix;
                edit.gateway = std::move(gateway);
                edit.outgoingInterface = std::move(outgoing_interface);
                edit.specialNextHop = std::move(special_next_hop);
                edit.remove = remove;
                auto result = session.applyStaticRouteEdits({edit});
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("protocol_name"), py::arg("family"), py::arg("destination_prefix"),
            py::arg("gateway") = std::nullopt,
            py::arg("outgoing_interface") = std::nullopt,
            py::arg("special_next_hop") = std::nullopt, py::arg("remove") = false,
            "Apply and commit a static route change.")
        .def("apply_network_instance_edit",
            [](stelleri::client::NetconfSession& session, const std::string& name,
                std::optional<std::uint32_t> fib,
                std::optional<std::uint16_t> firewall_set,
                std::optional<bool> enabled, const std::string& root_type, bool remove) {
                stelleri::client::NetworkInstanceEdit edit;
                edit.name = name;
                edit.fib = fib;
                edit.firewallSet = firewall_set;
                edit.enabled = enabled;
                edit.rootType = root_type;
                edit.remove = remove;
                auto result = session.applyNetworkInstanceEdits({edit});
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("name"), py::arg("fib") = std::nullopt,
            py::arg("firewall_set") = std::nullopt, py::arg("enabled") = std::nullopt,
            py::arg("root_type") = "fib-root", py::arg("remove") = false,
            "Apply and commit a network-instance change.")
        .def("apply_acl_edit",
            [](stelleri::client::NetconfSession& session, const std::string& name,
                std::optional<std::string> type, std::optional<std::uint16_t> ipfw_set,
                py::list aces, bool remove) {
                stelleri::client::AclEdit edit;
                edit.name = name;
                edit.type = std::move(type);
                edit.ipfwSet = ipfw_set;
                edit.remove = remove;
                for (const auto& item : aces) {
                    auto tuple = py::cast<py::tuple>(item);
                    if (tuple.size() != 6) {
                        throw std::runtime_error(
                            "ace must be (name, family, protocol, source, destination, forwarding)");
                    }
                    stelleri::client::AceEdit ace;
                    ace.name = py::cast<std::string>(tuple[0]);
                    ace.family = py::cast<std::string>(tuple[1]);
                    if (!tuple[2].is_none()) ace.protocol = py::cast<std::uint16_t>(tuple[2]);
                    if (!tuple[3].is_none()) ace.sourceNetwork = py::cast<std::string>(tuple[3]);
                    if (!tuple[4].is_none()) ace.destinationNetwork = py::cast<std::string>(tuple[4]);
                    if (!tuple[5].is_none()) ace.forwarding = py::cast<std::string>(tuple[5]);
                    edit.aces.push_back(std::move(ace));
                }
                auto result = session.applyAclEdits({edit});
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("name"), py::arg("type") = std::nullopt,
            py::arg("ipfw_set") = std::nullopt, py::arg("aces") = py::list{},
            py::arg("remove") = false,
            "Apply and commit an ACL change. Each ACE is "
            "(name, family, protocol, source_network, destination_network, forwarding).")
        .def("discard",
            [](stelleri::client::NetconfSession& session) {
                auto result = session.discard();
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Discard uncommitted candidate changes.");
}
