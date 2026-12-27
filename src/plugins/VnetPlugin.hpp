#pragma once

#include "core/Plugin.hpp"
#include "kernel/Interface.hpp"
#include "kernel/Jail.hpp"

#include <libyang-cpp/DataNode.hpp>

#include <functional>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace stelleri {

/// VNET jail network assignment (`/stelleri-vnet:vnet`): binding
/// interfaces into existing vnet jails and owning epair pairs.
///
/// Boundary, plainly: jail lifecycle is not stelleri's. Sparverius
/// supervises jails and the create/start/stop split is undecided,
/// so this plugin never creates, updates or removes a jail. A
/// configured jail must already exist with its own network stack
/// (vnet=new); if it does not, and interfaces are assigned to it,
/// the commit fails saying so. What stelleri owns is the network
/// assignment: loaning interfaces in (SIOCSIFVNET), reclaiming
/// them (SIOCSIFRVNET), and creating/destroying epair pairs.
///
/// A loaned interface disappears from the host stack and its host
/// configuration is stripped by the move, so an assigned
/// interface must not have a managed ietf-interfaces entry (the
/// interfaces plugin, which runs before this one, would try to
/// configure an absent interface on every later commit), and
/// addresses / bind-ni-name / wireless configuration for it are
/// rejected rather than silently dropped. In-jail addresses,
/// routes and firewall rules are not modeled yet: there is no
/// per-jail execution context to apply them with, and applying
/// them host-side would configure the wrong stack. The
/// operational tree therefore reports jail state, the interfaces
/// actually present inside each jail, and where each assigned
/// interface is -- not a schema-mounted per-vnet tree, which
/// would advertise exactly the configuration that cannot yet be
/// applied inside the jail.
class VnetPlugin : public Plugin {
public:
    /// Kernel backends, injectable so unit tests never need root,
    /// a VIMAGE kernel, or a real jail.
    struct Backend {
        std::function<Result<std::optional<kernel::JailInfo>>(
            const std::string&)>
            findJail = [](const std::string& name) {
                return kernel::findJail(name);
            };
        std::function<Result<>(const std::string&, int)> moveInterface
            = [](const std::string& interface, int jid) {
                  return kernel::moveInterfaceToJail(interface, jid);
              };
        std::function<Result<>(const std::string&, int)> reclaimInterface
            = [](const std::string& interface, int jid) {
                  return kernel::reclaimInterfaceFromJail(interface, jid);
              };
        std::function<Result<std::vector<std::string>>(int)>
            listJailInterfaces = [](int jid) {
                return kernel::listJailInterfaces(jid);
            };
        std::function<bool(const std::string&)> interfaceExists
            = [](const std::string& name) {
                  return kernel::Interface::exists(name);
              };
        std::function<Result<>(const std::string&)> createEpair
            = [](const std::string& name) {
                  return kernel::Interface::create(name);
              };
        std::function<Result<>(const std::string&)> destroyInterface
            = [](const std::string& name) {
                  return kernel::Interface(name).destroy();
              };
    };

    explicit VnetPlugin(Backend backend = {});

    std::string name() const override { return "vnet"; }
    std::vector<std::string> roots() const override;
    Result<> apply(const std::optional<libyang::DataNode>& candidate,
        const std::optional<libyang::DataNode>& running) override;
    Result<> provideOperational(std::optional<libyang::DataNode>& root,
        libyang::Context& ctx) override;

    /// One configured jail binding, translated from a tree.
    struct JailBinding {
        std::string name;
        bool enabled = true;
        std::vector<std::string> interfaces;
    };

    /// One configured epair pair, translated from a tree.
    struct EpairPair {
        std::string name; // epair<N>
        std::optional<std::string> aJail;
        std::optional<std::string> bJail;
    };

    struct Desired {
        std::map<std::string, JailBinding> jails;
        std::map<std::string, EpairPair> pairs;

        bool empty() const { return jails.empty() && pairs.empty(); }
    };

    /// Pure translation of the /stelleri-vnet:vnet subtree, kept
    /// separate from the kernel calls so it can be unit tested.
    static Desired desiredConfig(
        const std::optional<libyang::DataNode>& tree);

private:
    Backend m_backend;
};

} // namespace stelleri
