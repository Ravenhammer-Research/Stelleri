#include "sparv/jail.hpp"

#include <algorithm>
#include <charconv>
#include <map>
#include <cstring>
#include <format>
#include <string_view>
#include <vector>

// clang-format off
#ifdef __FreeBSD__
#include <sys/param.h>
#include <sys/types.h>
#include <sys/jail.h>
#include <sys/mount.h>
#include <sys/rctl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <jail.h>
#include <unistd.h>
#endif
// clang-format on

namespace sparv {
namespace {

[[nodiscard]] std::string default_jail_name(std::string_view unit_name) {
  std::string name(unit_name);
  constexpr std::string_view suffix = ".jail";
  if (name.ends_with(suffix)) {
    name.resize(name.size() - suffix.size());
  }
  return name;
}

} // namespace

Result<JailSpec> jail_spec_from_unit(const Unit& unit) {
  JailSpec spec;
  const auto lookup = [&unit](std::string_view key) -> const std::string* {
    const auto it = unit.jail.find(key);
    return it == unit.jail.end() ? nullptr : &it->second;
  };

  if (const auto* name = lookup("name"); name != nullptr) {
    spec.name = *name;
  } else {
    spec.name = default_jail_name(unit.name);
  }
  if (spec.name.empty()) {
    return fail(ErrorCode::invalid_argument, std::format("'{}': jail name is empty", unit.name));
  }
  if (const auto* path = lookup("path"); path != nullptr) {
    spec.path = *path;
  }
  if (spec.path.empty()) {
    return fail(ErrorCode::invalid_argument, std::format("'{}': [Jail] requires path=", unit.name));
  }

  // mount.<i>.* / rctl.<i>.* are supervisor work, not jail parameters.
  std::map<unsigned, JailMount> mounts;
  std::map<unsigned, JailRctl> rctls;
  const auto indexed = [](std::string_view key, std::string_view prefix,
                          unsigned& index, std::string_view& leaf) {
    if (!key.starts_with(prefix)) return false;
    const std::string_view rest = key.substr(prefix.size());
    const std::size_t dot = rest.find('.');
    if (dot == std::string_view::npos) return false;
    unsigned value = 0;
    const auto [ptr, err] = std::from_chars(rest.data(), rest.data() + dot, value);
    if (err != std::errc{} || ptr != rest.data() + dot) return false;
    index = value;
    leaf = rest.substr(dot + 1);
    return true;
  };
  for (const auto& [key, value] : unit.jail) {
    unsigned index = 0;
    std::string_view leaf;
    if (indexed(key, "mount.", index, leaf)) {
      auto& mount = mounts[index];
      if (leaf == "destination") mount.destination = value;
      else if (leaf == "source") mount.source = value;
      else if (leaf == "fstype") mount.fstype = value;
      else if (leaf.starts_with("option")) mount.options.push_back(value);
      else return fail(ErrorCode::invalid_argument,
                       std::format("'{}': unknown mount key '{}'", unit.name, key));
      continue;
    }
    if (indexed(key, "rctl.", index, leaf)) {
      auto& rule = rctls[index];
      if (leaf == "resource") rule.resource = value;
      else if (leaf == "limit") rule.limit = value;
      else return fail(ErrorCode::invalid_argument,
                       std::format("'{}': unknown rctl key '{}'", unit.name, key));
      continue;
    }
    if (key == "name" || key == "path") {
      continue;
    }
    if (key.starts_with("exec.")) {
      return fail(ErrorCode::not_supported,
                  std::format("'{}': {} is not supported yet; run commands with a service "
                              "that has Jail={}",
                              unit.name, key, spec.name));
    }
    spec.parameters.emplace_back(key, value);
  }

  for (auto& [index, mount] : mounts) {
    if (mount.destination.empty() || mount.destination.front() != '/' || mount.source.empty()) {
      return fail(ErrorCode::invalid_argument,
                  std::format("'{}': mount.{} needs absolute destination and source",
                              unit.name, index));
    }
    spec.mounts.push_back(std::move(mount));
  }
  for (auto& [index, rule] : rctls) {
    if (rule.resource.empty() || rule.limit.empty()) {
      return fail(ErrorCode::invalid_argument,
                  std::format("'{}': rctl.{} needs resource and limit", unit.name, index));
    }
    spec.rctl.push_back(std::move(rule));
  }
  const bool has_persist =
      std::any_of(spec.parameters.begin(), spec.parameters.end(),
                  [](const auto& parameter) { return parameter.first == "persist"; });
  if (!has_persist) {
    // A jail without an init process would otherwise disappear immediately.
    spec.parameters.emplace_back("persist", "1");
  }
  return spec;
}

Result<int> create_jail(const JailSpec& spec) {
#ifdef __FreeBSD__
  const int existing = ::jail_getid(spec.name.c_str());
  if (existing >= 0) {
    return existing;
  }

  std::vector<struct jailparam> params(spec.parameters.size() + 2);
  unsigned initialized = 0;
  const auto cleanup = [&params, &initialized]() {
    if (initialized > 0) {
      ::jailparam_free(params.data(), initialized);
    }
  };

  const auto add = [&](const std::string& key, const std::string& value) -> VoidResult {
    auto& param = params[initialized];
    if (::jailparam_init(&param, key.c_str()) < 0) {
      return fail(ErrorCode::invalid_argument,
                  std::format("jail parameter '{}': {}", key,
                              jail_errmsg[0] != '\0' ? jail_errmsg : "unknown error"));
    }
    ++initialized;
    if (::jailparam_import(&param, value.c_str()) < 0) {
      return fail(ErrorCode::invalid_argument,
                  std::format("jail parameter '{}={}': {}", key, value,
                              jail_errmsg[0] != '\0' ? jail_errmsg : "unknown error"));
    }
    return {};
  };

  if (auto result = add("name", spec.name); !result) {
    cleanup();
    return std::unexpected(result.error());
  }
  if (auto result = add("path", spec.path); !result) {
    cleanup();
    return std::unexpected(result.error());
  }
  for (const auto& [key, value] : spec.parameters) {
    if (auto result = add(key, value); !result) {
      cleanup();
      return std::unexpected(result.error());
    }
  }

  const int jid = ::jailparam_set(params.data(), initialized, JAIL_CREATE);
  const int saved_errno = errno;
  std::string message = jail_errmsg;
  if (message.empty()) {
    message = std::strerror(saved_errno);
  }
  cleanup();

  if (jid < 0) {
    if (saved_errno == EEXIST) {
      return fail(ErrorCode::already_exists, std::format("jail '{}' already exists", spec.name));
    }
    if (saved_errno == EPERM) {
      return fail(ErrorCode::permission_denied,
                  std::format("cannot create jail '{}': {}", spec.name, message));
    }
    return fail(ErrorCode::io_error,
                std::format("cannot create jail '{}': {}", spec.name, message));
  }
  return jid;
#else
  return fail(ErrorCode::not_supported, "jails are only available on FreeBSD");
#endif
}

VoidResult remove_jail(int jid) {
#ifdef __FreeBSD__
  if (::jail_remove(jid) != 0) {
    if (errno == ENOENT) {
      return {};
    }
    return fail(ErrorCode::io_error, std::format("jail_remove({}): {}", jid, std::strerror(errno)));
  }
  return {};
#else
  return fail(ErrorCode::not_supported, "jails are only available on FreeBSD");
#endif
}

bool jail_supported() noexcept {
#ifdef __FreeBSD__
  return true;
#else
  return false;
#endif
}


VoidResult apply_jail_mounts(const JailSpec& spec) {
#ifdef __FreeBSD__
  for (const auto& mount : spec.mounts) {
    const std::string target = spec.path + mount.destination;
    // Create mount point (parents are the jail root's business).
    std::string partial;
    for (std::size_t pos = 1; pos <= target.size(); ++pos) {
      if (pos == target.size() || target[pos] == '/') {
        partial = target.substr(0, pos);
        if (::mkdir(partial.c_str(), 0755) != 0 && errno != EEXIST) {
          return fail(ErrorCode::io_error,
                      std::format("mkdir {}: {}", partial, std::strerror(errno)));
        }
      }
    }
    struct statfs existing {};
    if (::statfs(target.c_str(), &existing) == 0 &&
        std::string(existing.f_mntonname) == target) {
      continue; // already mounted (idempotent ensure)
    }
    std::vector<struct iovec> iov;
    std::vector<std::string> storage{"fstype", mount.fstype, "fspath", target,
                                     "from", mount.source};
    for (const auto& option : mount.options) {
      const std::size_t eq = option.find('=');
      storage.push_back(option.substr(0, eq));
      storage.push_back(eq == std::string::npos ? "1" : option.substr(eq + 1));
    }
    iov.reserve(storage.size());
    for (auto& item : storage) {
      iov.push_back({item.data(), item.size() + 1});
    }
    if (::nmount(iov.data(), static_cast<unsigned>(iov.size()), 0) != 0) {
      return fail(ErrorCode::io_error,
                  std::format("mount {} ({}) on {}: {}", mount.source, mount.fstype, target,
                              std::strerror(errno)));
    }
  }
  return {};
#else
  if (!spec.mounts.empty()) {
    return fail(ErrorCode::not_supported, "jail mounts are only available on FreeBSD");
  }
  return {};
#endif
}

VoidResult remove_jail_mounts(const JailSpec& spec) {
#ifdef __FreeBSD__
  for (auto it = spec.mounts.rbegin(); it != spec.mounts.rend(); ++it) {
    const std::string target = spec.path + it->destination;
    struct statfs existing {};
    if (::statfs(target.c_str(), &existing) != 0 ||
        std::string(existing.f_mntonname) != target) {
      continue;
    }
    if (::unmount(target.c_str(), 0) != 0) {
      return fail(ErrorCode::io_error,
                  std::format("unmount {}: {}", target, std::strerror(errno)));
    }
  }
  return {};
#else
  (void)spec;
  return {};
#endif
}

namespace {
[[nodiscard]] std::string rctl_rule(const JailSpec& spec, const JailRctl& rule) {
  return std::format("jail:{}:{}:deny={}", spec.name, rule.resource, rule.limit);
}
} // namespace

VoidResult apply_jail_rctl(const JailSpec& spec) {
#ifdef __FreeBSD__
  for (const auto& rule : spec.rctl) {
    const std::string text = rctl_rule(spec, rule);
    char out[256] = {};
    if (::rctl_add_rule(text.c_str(), text.size() + 1, out, sizeof(out)) != 0) {
      return fail(ErrorCode::io_error,
                  std::format("rctl_add_rule {}: {}", text, std::strerror(errno)));
    }
  }
  return {};
#else
  if (!spec.rctl.empty()) {
    return fail(ErrorCode::not_supported, "rctl is only available on FreeBSD");
  }
  return {};
#endif
}

VoidResult remove_jail_rctl(const JailSpec& spec) {
#ifdef __FreeBSD__
  for (const auto& rule : spec.rctl) {
    const std::string text = rctl_rule(spec, rule);
    char out[256] = {};
    if (::rctl_remove_rule(text.c_str(), text.size() + 1, out, sizeof(out)) != 0 &&
        errno != ENOENT && errno != ESRCH) {
      return fail(ErrorCode::io_error,
                  std::format("rctl_remove_rule {}: {}", text, std::strerror(errno)));
    }
  }
  return {};
#else
  (void)spec;
  return {};
#endif
}

} // namespace sparv
