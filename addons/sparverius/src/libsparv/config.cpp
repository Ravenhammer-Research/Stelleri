#include "sparv/config.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <format>
#include <fstream>
#include <limits>
#include <system_error>

namespace sparv {
namespace {

[[nodiscard]] std::string_view trim(std::string_view value) {
  while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())) != 0) {
    value.remove_prefix(1);
  }
  while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())) != 0) {
    value.remove_suffix(1);
  }
  return value;
}

[[nodiscard]] bool is_comment(std::string_view line) {
  return !line.empty() && (line.front() == '#' || line.front() == ';');
}

[[nodiscard]] std::string unquote(std::string_view value) {
  const auto text = trim(value);
  if (text.size() >= 2) {
    const char quote = text.front();
    if ((quote == '"' || quote == '\'') && text.back() == quote) {
      return std::string(text.substr(1, text.size() - 2));
    }
  }
  return std::string(text);
}

[[nodiscard]] std::vector<std::string> split_whitespace(std::string_view value) {
  std::vector<std::string> result;
  std::size_t index = 0;
  while (index < value.size()) {
    while (index < value.size() && std::isspace(static_cast<unsigned char>(value[index])) != 0) {
      ++index;
    }
    const std::size_t start = index;
    while (index < value.size() && std::isspace(static_cast<unsigned char>(value[index])) == 0) {
      ++index;
    }
    if (index > start) {
      result.emplace_back(value.substr(start, index - start));
    }
  }
  return result;
}

void append_list(std::vector<std::string>& target, std::string_view value) {
  if (trim(value).empty()) {
    target.clear();
    return;
  }
  auto items = split_whitespace(value);
  target.insert(target.end(), items.begin(), items.end());
}

struct Entry {
  std::string section;
  std::string key;
  std::string value;
  std::filesystem::path source;
  std::size_t line{0};
};

[[nodiscard]] Result<std::vector<Entry>> parse_file(const std::filesystem::path& path) {
  std::ifstream input(path);
  if (!input) {
    return fail(ErrorCode::io_error, std::format("cannot open unit file '{}'", path.string()));
  }
  std::vector<Entry> entries;
  std::string section;
  std::string line;
  std::size_t line_number = 0;
  while (std::getline(input, line)) {
    ++line_number;
    if (!line.empty() && line.back() == '\r') {
      line.pop_back();
    }
    while (!line.empty() && line.back() == '\\') {
      line.pop_back();
      std::string continuation;
      if (!std::getline(input, continuation)) {
        break;
      }
      ++line_number;
      if (!continuation.empty() && continuation.back() == '\r') {
        continuation.pop_back();
      }
      line += ' ';
      line += continuation;
    }
    const auto view = trim(line);
    if (view.empty() || is_comment(view)) {
      continue;
    }
    if (view.front() == '[') {
      if (view.back() != ']') {
        return fail(ErrorCode::parse_error,
                    std::format("{}:{}: malformed section header", path.string(), line_number));
      }
      section = std::string(trim(view.substr(1, view.size() - 2)));
      if (section.empty()) {
        return fail(ErrorCode::parse_error,
                    std::format("{}:{}: empty section name", path.string(), line_number));
      }
      continue;
    }
    const auto equals = view.find('=');
    if (equals == std::string_view::npos) {
      return fail(ErrorCode::parse_error,
                  std::format("{}:{}: expected key=value", path.string(), line_number));
    }
    std::string key(trim(view.substr(0, equals)));
    std::string value(trim(view.substr(equals + 1)));
    if (key.empty()) {
      return fail(ErrorCode::parse_error,
                  std::format("{}:{}: empty key", path.string(), line_number));
    }
    entries.push_back(Entry{section, std::move(key), std::move(value), path, line_number});
  }
  if (input.bad()) {
    return fail(ErrorCode::io_error, std::format("error reading '{}'", path.string()));
  }
  return entries;
}

[[nodiscard]] Result<ServiceType> parse_service_type(std::string_view value) {
  const auto text = trim(value);
  if (text == "simple")
    return ServiceType::simple;
  if (text == "oneshot")
    return ServiceType::oneshot;
  if (text == "forking")
    return ServiceType::forking;
  if (text == "notify")
    return ServiceType::notify;
  if (text == "idle")
    return ServiceType::idle;
  return fail(ErrorCode::parse_error, std::format("invalid service type '{}'", value));
}

[[nodiscard]] Result<RestartPolicy> parse_restart_policy(std::string_view value) {
  const auto text = trim(value);
  if (text == "no")
    return RestartPolicy::no;
  if (text == "on-failure")
    return RestartPolicy::on_failure;
  if (text == "always")
    return RestartPolicy::always;
  return fail(ErrorCode::parse_error, std::format("invalid restart policy '{}'", value));
}

[[nodiscard]] Result<std::uint32_t> parse_mode(std::string_view value) {
  const auto text = trim(value);
  if (text.empty()) {
    return fail(ErrorCode::parse_error, "empty file mode");
  }
  std::uint32_t mode = 0;
  const auto [pointer, error] = std::from_chars(text.data(), text.data() + text.size(), mode, 8);
  if (error != std::errc{} || pointer != text.data() + text.size() || mode > 0777U) {
    return fail(ErrorCode::parse_error, std::format("invalid file mode '{}'", value));
  }
  return mode;
}

[[nodiscard]] VoidResult apply_entry(Unit& unit, const Entry& entry,
                                     std::vector<std::string>& warnings) {
  const auto& section = entry.section;
  const auto& key = entry.key;
  const auto& value = entry.value;
  const auto location = std::format("{}:{}", entry.source.string(), entry.line);

  if (section == "Unit") {
    if (key == "Description") {
      unit.description = unquote(value);
    } else if (key == "Requires") {
      append_list(unit.requires_units, value);
    } else if (key == "Wants") {
      append_list(unit.wants, value);
    } else if (key == "After") {
      append_list(unit.after, value);
    } else if (key == "Before") {
      append_list(unit.before, value);
    } else if (key == "Conflicts") {
      append_list(unit.conflicts, value);
    } else if (key == "PartOf") {
      append_list(unit.part_of, value);
    } else {
      warnings.push_back(std::format("{}: unknown key Unit.{} (ignored)", location, key));
    }
  } else if (section == "Service") {
    auto& service = unit.service;
    if (key == "Type") {
      auto type = parse_service_type(value);
      if (!type) {
        return std::unexpected(type.error());
      }
      service.type = *type;
    } else if (key == "ExecStart") {
      if (trim(value).empty()) {
        service.exec_start.clear();
      } else {
        if (!service.exec_start.empty()) {
          return fail(
              ErrorCode::not_supported,
              std::format("{}: multiple ExecStart= commands are not supported yet", location));
        }
        auto argv = split_argv(value);
        if (!argv) {
          return std::unexpected(argv.error());
        }
        service.exec_start = std::move(*argv);
      }
    } else if (key == "ExecStop") {
      if (trim(value).empty()) {
        service.exec_stop.clear();
      } else {
        auto argv = split_argv(value);
        if (!argv) {
          return std::unexpected(argv.error());
        }
        service.exec_stop = std::move(*argv);
      }
    } else if (key == "WorkingDirectory") {
      service.working_directory = unquote(value);
    } else if (key == "ChrootDirectory") {
      service.chroot_directory = unquote(value);
    } else if (key == "User") {
      service.user = unquote(value);
    } else if (key == "Group") {
      service.group = unquote(value);
    } else if (key == "Jail") {
      service.jail = unquote(value);
    } else if (key == "Environment") {
      if (trim(value).empty()) {
        service.environment.clear();
      } else {
        auto tokens = split_argv(value);
        if (!tokens) {
          return std::unexpected(tokens.error());
        }
        for (const auto& token : *tokens) {
          const auto equals = token.find('=');
          if (equals == std::string::npos || equals == 0) {
            return fail(ErrorCode::parse_error,
                        std::format("{}: invalid Environment entry '{}'", location, token));
          }
          service.environment.insert_or_assign(token.substr(0, equals), token.substr(equals + 1));
        }
      }
    } else if (key == "Restart") {
      auto policy = parse_restart_policy(value);
      if (!policy) {
        return std::unexpected(policy.error());
      }
      service.restart = *policy;
    } else if (key == "RestartSec") {
      auto duration = parse_duration_ms(value);
      if (!duration) {
        return std::unexpected(duration.error());
      }
      service.restart_delay_ms = *duration;
    } else if (key == "TimeoutStartSec") {
      auto duration = parse_duration_ms(value);
      if (!duration) {
        return std::unexpected(duration.error());
      }
      service.timeout_start_ms = *duration;
    } else if (key == "TimeoutStopSec") {
      auto duration = parse_duration_ms(value);
      if (!duration) {
        return std::unexpected(duration.error());
      }
      service.timeout_stop_ms = *duration;
    } else if (key == "PIDFile") {
      service.pid_file = unquote(value);
    } else if (key == "RemainAfterExit") {
      auto flag = parse_boolean(value);
      if (!flag) {
        return std::unexpected(flag.error());
      }
      service.remain_after_exit = *flag;
    } else if (key == "LimitNOFILE") {
      const auto text = trim(value);
      std::uint64_t limit = 0;
      const auto [pointer, error] = std::from_chars(text.data(), text.data() + text.size(), limit);
      if (text.empty() || error != std::errc{} || pointer != text.data() + text.size()) {
        return fail(ErrorCode::parse_error, std::format("invalid LimitNOFILE '{}'", value));
      }
      service.limit_nofile = limit;
    } else if (key == "Console") {
      auto flag = parse_boolean(value);
      if (!flag) {
        return std::unexpected(flag.error());
      }
      service.console = *flag;
    } else {
      warnings.push_back(std::format("{}: unknown key Service.{} (ignored)", location, key));
    }
  } else if (section == "Install") {
    if (key == "WantedBy") {
      append_list(unit.install.wanted_by, value);
    } else if (key == "RequiredBy") {
      append_list(unit.install.required_by, value);
    } else {
      warnings.push_back(std::format("{}: unknown key Install.{} (ignored)", location, key));
    }
  } else if (section == "Socket") {
    auto& socket = unit.socket;
    if (key == "ListenStream") {
      append_list(socket.listen_stream, value);
    } else if (key == "ListenDatagram") {
      append_list(socket.listen_datagram, value);
    } else if (key == "Service") {
      socket.service = unquote(value);
    } else if (key == "SocketMode") {
      auto mode = parse_mode(value);
      if (!mode) {
        return std::unexpected(mode.error());
      }
      socket.socket_mode = *mode;
    } else {
      warnings.push_back(std::format("{}: unknown key Socket.{} (ignored)", location, key));
    }
  } else if (section == "Timer") {
    auto& timer = unit.timer;
    if (key == "OnBootSec" || key == "OnActiveSec" || key == "OnUnitActiveSec") {
      auto duration = parse_duration_ms(value);
      if (!duration) {
        return std::unexpected(duration.error());
      }
      if (key == "OnBootSec") {
        timer.on_boot_ms = *duration;
      } else if (key == "OnActiveSec") {
        timer.on_active_ms = *duration;
      } else {
        timer.on_unit_active_ms = *duration;
      }
    } else if (key == "Unit") {
      timer.unit = unquote(value);
    } else {
      warnings.push_back(std::format("{}: unknown key Timer.{} (ignored)", location, key));
    }
  } else if (section == "Jail") {
    unit.jail.insert_or_assign(key, value);
  } else if (section == "VM") {
    unit.vm.insert_or_assign(key, value);
  } else if (section == "Device") {
    auto& device = unit.device;
    if (key == "Match") {
      append_list(device.match, value);
    } else if (key == "StopOnDetach") {
      auto flag = parse_boolean(value);
      if (!flag) {
        return std::unexpected(flag.error());
      }
      device.stop_on_detach = *flag;
    } else {
      warnings.push_back(std::format("{}: unknown key Device.{} (ignored)", location, key));
    }
  } else if (section == "Dataset") {
    auto& dataset = unit.dataset;
    if (key == "Dataset") {
      dataset.dataset = unquote(value);
    } else if (key == "Create") {
      auto flag = parse_boolean(value);
      if (!flag) {
        return std::unexpected(flag.error());
      }
      dataset.create = *flag;
    } else if (key == "Mount") {
      auto flag = parse_boolean(value);
      if (!flag) {
        return std::unexpected(flag.error());
      }
      dataset.mount = *flag;
    } else {
      warnings.push_back(std::format("{}: unknown key Dataset.{} (ignored)", location, key));
    }
  } else {
    warnings.push_back(std::format("{}: unknown section [{}] (ignored)", location, section));
  }
  return {};
}

} // namespace

Result<std::vector<std::string>> split_argv(std::string_view command) {
  std::vector<std::string> result;
  std::string current;
  bool in_single = false;
  bool in_double = false;
  bool escape = false;
  bool token = false;
  for (const char character : command) {
    if (escape) {
      current.push_back(character);
      escape = false;
      token = true;
      continue;
    }
    if (character == '\\' && !in_single) {
      escape = true;
      token = true;
      continue;
    }
    if (character == '\'' && !in_double) {
      in_single = !in_single;
      token = true;
      continue;
    }
    if (character == '"' && !in_single) {
      in_double = !in_double;
      token = true;
      continue;
    }
    if (std::isspace(static_cast<unsigned char>(character)) != 0 && !in_single && !in_double) {
      if (token) {
        result.push_back(std::move(current));
        current.clear();
        token = false;
      }
      continue;
    }
    current.push_back(character);
    token = true;
  }
  if (escape) {
    return fail(ErrorCode::parse_error, "trailing backslash in command line");
  }
  if (in_single || in_double) {
    return fail(ErrorCode::parse_error, "unterminated quote in command line");
  }
  if (token) {
    result.push_back(std::move(current));
  }
  return result;
}

std::string join_argv(const std::vector<std::string>& argv) {
  std::string result;
  for (const auto& argument : argv) {
    if (!result.empty()) {
      result.push_back(' ');
    }
    const bool needs_quotes = std::any_of(argument.begin(), argument.end(), [](char character) {
      return std::isspace(static_cast<unsigned char>(character)) != 0 || character == '"' ||
             character == '\'' || character == '\\';
    });
    if (!needs_quotes) {
      result += argument;
      continue;
    }
    result.push_back('"');
    for (const char character : argument) {
      if (character == '"' || character == '\\') {
        result.push_back('\\');
      }
      result.push_back(character);
    }
    result.push_back('"');
  }
  return result;
}

Result<bool> parse_boolean(std::string_view value) {
  std::string lower;
  lower.reserve(value.size());
  for (const char character : trim(value)) {
    lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(character))));
  }
  if (lower == "1" || lower == "yes" || lower == "true" || lower == "on") {
    return true;
  }
  if (lower == "0" || lower == "no" || lower == "false" || lower == "off") {
    return false;
  }
  return fail(ErrorCode::parse_error, std::format("invalid boolean '{}'", value));
}

Result<std::uint32_t> parse_duration_ms(std::string_view value) {
  auto text = trim(value);
  if (text.empty()) {
    return fail(ErrorCode::parse_error, "empty duration");
  }
  std::uint64_t factor = 1000;
  if (text.ends_with("ms")) {
    factor = 1;
    text.remove_suffix(2);
  } else if (text.ends_with("min")) {
    factor = 60'000;
    text.remove_suffix(3);
  } else if (text.ends_with("s")) {
    factor = 1000;
    text.remove_suffix(1);
  } else if (text.ends_with("h")) {
    factor = 3'600'000;
    text.remove_suffix(1);
  }
  text = trim(text);
  if (text.empty()) {
    return fail(ErrorCode::parse_error, std::format("invalid duration '{}'", value));
  }
  std::uint64_t number = 0;
  const auto [pointer, error] = std::from_chars(text.data(), text.data() + text.size(), number);
  if (error != std::errc{} || pointer != text.data() + text.size()) {
    return fail(ErrorCode::parse_error, std::format("invalid duration '{}'", value));
  }
  if (number > std::numeric_limits<std::uint32_t>::max() / factor) {
    return fail(ErrorCode::parse_error, std::format("duration '{}' is too large", value));
  }
  return static_cast<std::uint32_t>(number * factor);
}

Result<LoadedUnit> load_unit_file(const std::filesystem::path& path) {
  LoadedUnit loaded;
  Unit& unit = loaded.unit;
  unit.name = path.filename().string();
  unit.kind = unit_kind_from_name(unit.name);
  unit.source = path;
  if (unit.kind == UnitKind::unknown) {
    loaded.warnings.push_back(
        std::format("{}: unknown unit suffix, kind will be reported as 'unknown'", path.string()));
  }

  auto entries = parse_file(path);
  if (!entries) {
    return std::unexpected(entries.error());
  }
  for (const auto& entry : *entries) {
    if (auto result = apply_entry(unit, entry, loaded.warnings); !result) {
      return std::unexpected(result.error());
    }
  }

  const auto dropin_directory = path.parent_path() / (unit.name + ".d");
  std::error_code error;
  if (std::filesystem::is_directory(dropin_directory, error)) {
    std::vector<std::filesystem::path> dropins;
    for (const auto& entry : std::filesystem::directory_iterator(dropin_directory, error)) {
      if (entry.is_regular_file() && entry.path().extension() == ".conf") {
        dropins.push_back(entry.path());
      }
    }
    if (error) {
      return fail(ErrorCode::io_error, std::format("cannot read drop-in directory '{}': {}",
                                                   dropin_directory.string(), error.message()));
    }
    std::sort(dropins.begin(), dropins.end());
    for (const auto& dropin : dropins) {
      auto dropin_entries = parse_file(dropin);
      if (!dropin_entries) {
        return std::unexpected(dropin_entries.error());
      }
      for (const auto& entry : *dropin_entries) {
        if (auto result = apply_entry(unit, entry, loaded.warnings); !result) {
          return std::unexpected(result.error());
        }
      }
    }
  }

  // A service that runs in a jail implicitly depends on the jail unit.
  if (!unit.service.jail.empty()) {
    const auto add_unique = [](std::vector<std::string>& list, const std::string& value) {
      if (std::find(list.begin(), list.end(), value) == list.end()) {
        list.push_back(value);
      }
    };
    add_unique(unit.requires_units, unit.service.jail);
    add_unique(unit.after, unit.service.jail);
  }

  if (unit.kind == UnitKind::device && unit.device.match.empty()) {
    loaded.warnings.push_back(
        std::format("{}: device unit without [Device] Match= never activates", path.string()));
  }
  if (unit.kind == UnitKind::zfs && unit.dataset.dataset.empty()) {
    loaded.warnings.push_back(
        std::format("{}: dataset unit without [Dataset] Dataset= cannot start", path.string()));
  }
  return loaded;
}

Result<UnitSet> load_units(const std::filesystem::path& directory) {
  std::error_code error;
  if (!std::filesystem::is_directory(directory, error)) {
    return fail(ErrorCode::not_found,
                std::format("unit directory '{}' does not exist", directory.string()));
  }
  std::vector<std::filesystem::path> files;
  for (const auto& entry : std::filesystem::directory_iterator(directory, error)) {
    if (!entry.is_regular_file()) {
      continue;
    }
    if (unit_kind_from_name(entry.path().filename().string()) == UnitKind::unknown) {
      continue;
    }
    files.push_back(entry.path());
  }
  if (error) {
    return fail(ErrorCode::io_error, std::format("cannot read unit directory '{}': {}",
                                                 directory.string(), error.message()));
  }
  std::sort(files.begin(), files.end());

  UnitSet set;
  for (const auto& file : files) {
    auto loaded = load_unit_file(file);
    if (!loaded) {
      return std::unexpected(loaded.error());
    }
    set.warnings.insert(set.warnings.end(), loaded->warnings.begin(), loaded->warnings.end());
    set.units.insert_or_assign(loaded->unit.name, std::move(loaded->unit));
  }

  // ".wants" and ".requires" directories are created by enable/disable and
  // pull dependencies into the matching target unit.
  for (const auto& entry : std::filesystem::directory_iterator(directory, error)) {
    if (!entry.is_directory()) {
      continue;
    }
    const std::string dirname = entry.path().filename().string();
    std::string target;
    bool wants = false;
    if (dirname.ends_with(".wants")) {
      target = dirname.substr(0, dirname.size() - 6);
      wants = true;
    } else if (dirname.ends_with(".requires")) {
      target = dirname.substr(0, dirname.size() - 9);
    } else {
      continue;
    }

    auto target_it = set.units.find(target);
    if (target_it == set.units.end()) {
      Unit synthesized;
      synthesized.name = target;
      synthesized.kind = unit_kind_from_name(target);
      if (synthesized.kind == UnitKind::unknown) {
        synthesized.kind = UnitKind::target;
      }
      synthesized.source = directory / target;
      target_it = set.units.emplace(target, std::move(synthesized)).first;
    }

    for (const auto& dependency : std::filesystem::directory_iterator(entry.path(), error)) {
      const std::string dependency_name = dependency.path().filename().string();
      if (!set.units.contains(dependency_name)) {
        set.warnings.push_back(std::format("{}/{}/{} references a unit that is not loaded",
                                           directory.string(), dirname, dependency_name));
        continue;
      }
      auto& list = wants ? target_it->second.wants : target_it->second.requires_units;
      if (std::find(list.begin(), list.end(), dependency_name) == list.end()) {
        list.push_back(dependency_name);
      }
    }
    if (error) {
      return fail(ErrorCode::io_error, std::format("cannot read '{}/{}': {}", directory.string(),
                                                   dirname, error.message()));
    }
  }
  if (error) {
    return fail(ErrorCode::io_error, std::format("cannot read unit directory '{}': {}",
                                                 directory.string(), error.message()));
  }
  return set;
}

} // namespace sparv
