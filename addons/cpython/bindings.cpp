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
        .def("get_config",
            [](stelleri::client::NetconfSession& session) {
                auto xml = session.getConfig();
                if (!xml) {
                    throw std::runtime_error(xml.error().message);
                }
                return *xml;
            },
            "Running configuration as XML.")
        .def("get_operational",
            [](stelleri::client::NetconfSession& session, const std::string& xpath) {
                auto xml = session.getOperational(xpath);
                if (!xml) {
                    throw std::runtime_error(xml.error().message);
                }
                return *xml;
            },
            py::arg("xpath") = std::string{}, "Operational data as XML, optionally filtered.")
        .def("apply_config",
            [](stelleri::client::NetconfSession& session, const std::string& xml) {
                auto result = session.applyConfig(xml);
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            py::arg("xml"), "Edit the candidate with XML and commit it.")
        .def("discard",
            [](stelleri::client::NetconfSession& session) {
                auto result = session.discard();
                if (!result) {
                    throw std::runtime_error(result.error().message);
                }
            },
            "Discard uncommitted candidate changes.");
}
