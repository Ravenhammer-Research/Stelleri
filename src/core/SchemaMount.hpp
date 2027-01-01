#pragma once

#include "core/Error.hpp"

#include <libyang-cpp/Context.hpp>
#include <libyang-cpp/DataNode.hpp>
#include <libyang-cpp/Enum.hpp>

#include <optional>
#include <format>
#include <string>
#include <vector>

namespace stelleri {

  /// Install the schema-mount extension-data callback.
  ///
  /// The callback serves the consolidated operational datastore, like
  /// sysrepo's sr_ly_ext_data_clb. There is no fallback schema: when no
  /// operational data is in scope, or it carries no schema-mounts entry
  /// for the mount point being parsed, the callback fails and so does
  /// the parse that needed the mounted schema. Schema-mount operational
  /// data is provisioned into the operational datastore before anything
  /// below a mount point is parsed (provisionSchemaMountOperational),
  /// exactly as a sysrepo application populates it before use.
  void installSchemaMountCallback(libyang::Context& context);

  /// Mark every schema-mount root in `tree` explicit (clear
  /// LYD_DEFAULT). A mount root is a non-presence container, so
  /// libyang creates it with LYD_DEFAULT and only clears that when
  /// an explicit mounted child is inserted. An empty root is
  /// therefore indistinguishable from an implicit container:
  /// validation auto-deletes it as a leftover default case node
  /// (lyd_validate_autodel_case_dflt) and the mandatory root-type
  /// choice then fails, and printers drop it unless
  /// EmptyContainers is set. The root's presence in a tree
  /// stelleri built or parsed is explicit configuration (it
  /// selects the root-type case), so say so before validating,
  /// printing, duplicating or diffing the tree. No-op on empty.
  void markMountRootsExplicit(std::optional<libyang::DataNode>& tree);

  /// True when `node` is a schema-mount root (vrf-root/vsi-root/
  /// vv-root/vnet-root).
  bool isMountRoot(const libyang::DataNode& node);

  /// The mount-root ancestor of `node`, when `node` is below one.
  /// Notification targets (RFC 6470 edit target, yang-patch target)
  /// are instance-identifiers compiled in the parent context; a
  /// path crossing a mount point into the mounted context makes
  /// libyang resolve identity predicates against the mounted
  /// context's identities and abort on the context mismatch
  /// (lyplg_type_identity_isderived). Such changes are therefore
  /// reported at the mount root, whose path stays in the parent
  /// context.
  std::optional<libyang::DataNode> mountRootAncestor(
    const libyang::DataNode& node);

  /// Register the process-wide operational datastore the ext-data
  /// callback serves when no OperationalScope is active on the calling
  /// thread. libnetconf2 parses edit-config/get-data payloads on its
  /// own worker threads, where no scope can be installed; like
  /// sysrepo, the callback must still reach the consolidated
  /// operational data. The pointer must stay valid until unregistered
  /// (pass nullptr).
  void setGlobalOperational(const std::optional<libyang::DataNode>* data);

  /// Makes operational data visible to the ext-data callback on this thread for
  /// the lifetime of the object.
  class OperationalScope {
  public:
    explicit OperationalScope(const std::optional<libyang::DataNode>& data);
    ~OperationalScope();

    OperationalScope(const OperationalScope&) = delete;
    OperationalScope& operator=(const OperationalScope&) = delete;

  private:
    const std::optional<libyang::DataNode>* m_previous;
  };

  /// One schema-mount point stelleri registers: the module and label of
  /// the mount-point extension, the parent-reference XPath expressions
  /// of its shared schema (RFC 8528 section 3), and a skeleton instance
  /// path used only inside ext-data copies to bootstrap shared-context
  /// creation before any real instance exists.
  struct SchemaMountPoint {
    const char* module;
    const char* label;
    const char* skeletonInstancePath;
    std::vector<const char*> parentReferences;
  };

  /// All mount points: the ietf-network-instance roots (RFC 8529) and
  /// the per-jail stelleri-vnet root. Every one is shared-schema: the
  /// same module set as the parent context, so every instance carries
  /// a yang-library with the identical content-id.
  const std::vector<SchemaMountPoint>& schemaMountPoints();

  /// Provision schema-mount operational data into `operational`
  /// (created when empty): namespace prefix mappings, a shared-schema
  /// mount-point entry with parent-references for every mount point
  /// that has no entry yet (existing entries, inline included, are
  /// left alone), and a generated yang-library below every mount
  /// instance already present in the tree that lacks one. Returns true
  /// when the tree changed and should be persisted. This is the
  /// production provisioning the daemon runs before parsing startup
  /// configuration; it never invents network instances.
  Result<bool> provisionSchemaMountOperational(
    libyang::Context& context, std::optional<libyang::DataNode>& operational);

  /// Create shared mount contexts for the mount points in operational
  /// data. Must run before configuration below a shared mount point is
  /// parsed. Absent operational data, or operational data without
  /// schema-mounts, is an error: there is no fallback schema.
  /// Ext-data and context-creation failures are propagated. Shared
  /// contexts are keyed by content-id inside libyang and live as
  /// long as the parent context: creating again is a no-op for a
  /// known content-id, and destroying them while mounted data
  /// exists is a use-after-free, so callers never destroy them
  /// outside parent-context teardown.
  Result<> createSharedMountContexts(libyang::Context& context,
    const std::optional<libyang::DataNode>& operational);

  /// Drain the mount-instance paths whose yang-library was auto-provisioned
  /// in an ext-data copy on this thread since the last drain. The Datastore
  /// persists them into the operational datastore.
  std::vector<std::string> takeProvisionedMountInstances();

  /// Put drained provisioned instances back, e.g. when persisting them failed
  /// and a later operation should retry.
  void recordProvisionedMountInstances(
    const std::vector<std::string>& instances);

  /// Destroy all shared mount contexts. Only safe at parent-context
  /// teardown, when no data parsed with them exists anymore.
  void destroySharedMountContexts(libyang::Context& context);

  /// Create `path` (with `value`) in `tree`, creating the tree when
  /// empty, and return the created node (nullopt when the node
  /// already existed unchanged under CreationOptions::Update).
  /// `tree` is updated to the tree root.
  ///
  /// Paths crossing a schema-mount point are built in two steps:
  /// down to the first mounted node from the parent context, then
  /// the remainder relative to that node. A single lyd_new_path
  /// from the parent context compiles identityref list-key
  /// predicates below the mount point against the parent context
  /// while the key schema belongs to the mounted context, which
  /// aborts in libyang's identityref validation
  /// (base->module->ctx == der->module->ctx). Building the
  /// remainder from the mounted node compiles it with the mounted
  /// context, as the data parser does.
  std::optional<libyang::DataNode> createPathAcrossMount(
    libyang::Context& context,
    std::optional<libyang::DataNode>& tree,
    const std::string& path,
    const std::optional<std::string>& value,
    std::optional<libyang::CreationOptions> options = std::nullopt);

} // namespace stelleri
