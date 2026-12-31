#include "sparv/jail.hpp"

#include <algorithm>
#include <cstring>
#include <format>
#include <string_view>
#include <vector>

// clang-format off
#ifdef __FreeBSD__
#include <sys/param.h>
#include <sys/types.h>
#include <sys/jail.h>
#include <jail.h>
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

  for (const auto& [key, value] : unit.jail) {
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

} // namespace sparv
