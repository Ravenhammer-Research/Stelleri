#pragma once

#include <cstdint>
#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri::client {

  /// One assigned interface and where it currently is, from
  /// jail-state/assigned-interface operational data.
  struct VnetAssignedInterface {
    std::string name;
    std::string location; // jail / host / absent
  };

  /// One vnet jail binding (/stelleri-vnet:vnet/jail): configured
  /// assignment plus kernel state when the jail exists. The jail
  /// definition is stelleri-jail (Jail/JailEdit); sparverius
  /// supervises the prison and stelleri loans interfaces into it,
  /// so `present` false means no such jail exists in the kernel
  /// yet, and assigning interfaces to it will fail at commit
  /// until sparverius has created it (same-commit definition in
  /// stelleri-jail works: the jail plugin reconciles first).
  struct VnetJail {
    std::string name;
    bool enabled{true};
    std::vector<std::string> interfaces; // configured assignment
    bool present{false}; // jail-state reported (jail exists)
    std::optional<std::int32_t> jid;
    bool vnet{false}; // own network stack, when present
    bool persist{false};
    std::string path; // kernel path parameter, when present
    std::string hostname; // kernel host.hostname, when present
    // Interfaces actually present inside the jail (incl. its
    // lo0); empty with presentError set when that read failed.
    std::vector<std::string> interfacesPresent;
    std::string presentError;
    std::vector<VnetAssignedInterface> assigned;
  };

  /// One epair pair (/stelleri-vnet:vnet/epair-pair): the two ends
  /// are each other's peer-interface; aJail/bJail empty means that
  /// end stays on the host.
  struct EpairPair {
    std::string name; // epair<N>
    std::string aInterface; // epair<N>a
    std::string bInterface; // epair<N>b
    std::string aJail;
    std::string bJail;
    std::string aLocation; // jail / host / absent
    std::string bLocation;
  };

  /// A change to one vnet jail binding. Creating a binding does
  /// not create a jail; that is a JailEdit. `interfaces` are added
  /// to the assignment,
  /// `removeInterfaces` are reclaimed to the host. With `remove`,
  /// the whole binding is deleted (its interfaces are reclaimed;
  /// the jail itself is untouched).
  struct VnetJailEdit {
    std::string name;
    std::optional<bool> enabled;
    std::vector<std::string> interfaces;
    std::vector<std::string> removeInterfaces;
    bool remove{false};
  };

  /// A change to one epair pair. Setting aJail/bJail loans that
  /// end into the named jail binding; `removeFields` ("a-jail" /
  /// "b-jail") returns that end to the host. With `remove`, the
  /// pair is destroyed (loaned ends are reclaimed first).
  struct EpairPairEdit {
    std::string name; // epair<N>
    std::optional<std::string> aJail;
    std::optional<std::string> bJail;
    std::vector<std::string> removeFields;
    bool remove{false};
  };

} // namespace stelleri::client
