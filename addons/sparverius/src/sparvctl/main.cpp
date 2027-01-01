#include <chrono>
#include <cstdio>
#include <filesystem>
#include <format>
#include <fstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include "sparv/error.hpp"
#include "sparv/ipc.hpp"
#include "sparv/value.hpp"
#include "sparv/version.hpp"

namespace {

struct Arguments {
  std::filesystem::path socket{"/var/run/sparverius/control.sock"};
  std::filesystem::path log_dir{"/var/log/sparverius"};
  bool raw{false};
  bool follow{false};
  std::string command;
  std::vector<std::string> operands;
};

void print_usage(std::FILE* output) {
  std::fprintf(output,
               "usage: sparvctl [options] command [arguments]\n"
               "\n"
               "options:\n"
               "  --socket PATH   control socket (default: /var/run/sparverius/control.sock)\n"
               "  --log-dir DIR   per-unit log directory (default: /var/log/sparverius)\n"
               "  --raw           print the raw protocol value\n"
               "  --follow, -f    follow the log (logs command)\n"
               "\n"
               "commands:\n"
               "  ping                       check whether sparvd is reachable\n"
               "  version                    print daemon version information\n"
               "  list-units                 list all units and their state\n"
               "  status UNIT                show one unit\n"
               "  start UNIT                 start a unit and its dependencies\n"
               "  stop UNIT                  stop a unit and its dependents\n"
               "  restart UNIT               restart a unit\n"
               "  reload                     reload unit files from disk\n"
               "  daemon-reexec              exec new sparvd binary without reboot\n"
               "  enable UNIT                enable a unit ([Install] symlinks)\n"
               "  disable UNIT               disable a unit\n"
               "  validate [DIR]             validate unit files (daemon-side)\n"
               "  shutdown                   stop all units and exit sparvd\n"
               "  logs UNIT                  print the unit log (optionally --follow)\n");
}

[[nodiscard]] sparv::Result<Arguments> parse_arguments(int argc, char** argv) {
  Arguments arguments;
  int index = 1;
  for (; index < argc; ++index) {
    const std::string_view argument = argv[index];
    const auto next_value = [&](std::string_view option) -> sparv::Result<std::string> {
      if (index + 1 >= argc) {
        return sparv::fail(sparv::ErrorCode::invalid_argument,
                           std::format("{} requires an argument", option));
      }
      return std::string(argv[++index]);
    };

    if (argument == "--socket") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.socket = *value;
    } else if (argument == "--log-dir") {
      auto value = next_value(argument);
      if (!value)
        return std::unexpected(value.error());
      arguments.log_dir = *value;
    } else if (argument == "--raw") {
      arguments.raw = true;
    } else if (argument == "--follow" || argument == "-f") {
      arguments.follow = true;
    } else if (argument == "--help" || argument == "-h") {
      arguments.command = "help";
      return arguments;
    } else if (argument == "--version") {
      arguments.command = "client-version";
      return arguments;
    } else if (argument.starts_with('-')) {
      return sparv::fail(sparv::ErrorCode::invalid_argument,
                         std::format("unknown option '{}'", argument));
    } else {
      break;
    }
  }
  if (index < argc) {
    arguments.command = argv[index++];
  }
  for (; index < argc; ++index) {
    arguments.operands.emplace_back(argv[index]);
  }
  if (arguments.command.empty()) {
    arguments.command = "help";
  }
  return arguments;
}

[[nodiscard]] std::string string_field(const sparv::Value& value, std::string_view key,
                                       std::string_view fallback = {}) {
  const auto* item = value.find(key);
  if (item != nullptr && item->get_string() != nullptr) {
    return *item->get_string();
  }
  return std::string(fallback);
}

[[nodiscard]] std::int64_t int_field(const sparv::Value& value, std::string_view key,
                                     std::int64_t fallback) {
  const auto* item = value.find(key);
  if (item == nullptr) {
    return fallback;
  }
  if (const auto* number = item->get_if<std::int64_t>(); number != nullptr) {
    return *number;
  }
  if (const auto* number = item->get_if<std::uint64_t>(); number != nullptr) {
    return static_cast<std::int64_t>(*number);
  }
  return fallback;
}

void print_unit_table(const sparv::Value& result) {
  const auto* units = result.find("units");
  if (units == nullptr || units->get_array() == nullptr) {
    return;
  }
  std::printf("%-30s %-12s %-8s %s\n", "UNIT", "STATE", "PID", "DESCRIPTION");
  for (const auto& unit : *units->get_array()) {
    const auto pid = int_field(unit, "pid", -1);
    const std::string pid_text = pid > 0 ? std::to_string(pid) : "-";
    std::printf("%-30s %-12s %-8s %s\n", string_field(unit, "name").c_str(),
                string_field(unit, "state").c_str(), pid_text.c_str(),
                string_field(unit, "description").c_str());
  }
}

void print_unit(const sparv::Value& unit) {
  std::printf("Name:        %s\n", string_field(unit, "name").c_str());
  std::printf("Description: %s\n", string_field(unit, "description").c_str());
  std::printf("Kind:        %s\n", string_field(unit, "kind").c_str());
  std::printf("State:       %s\n", string_field(unit, "state").c_str());
  const auto pid = int_field(unit, "pid", -1);
  std::printf("PID:         %s\n", pid > 0 ? std::to_string(pid).c_str() : "-");
  const auto jid = int_field(unit, "jid", -1);
  std::printf("JID:         %s\n", jid > 0 ? std::to_string(jid).c_str() : "-");
  std::printf("Restarts:    %lld\n", static_cast<long long>(int_field(unit, "restarts", 0)));
  const auto error = string_field(unit, "error");
  if (!error.empty()) {
    std::printf("Error:       %s\n", error.c_str());
  }
}

void print_string_array(const sparv::Value& result, std::string_view key) {
  const auto* array = result.find(key);
  if (array == nullptr || array->get_array() == nullptr) {
    return;
  }
  for (const auto& item : *array->get_array()) {
    if (item.get_string() != nullptr) {
      std::printf("%s\n", item.get_string()->c_str());
    }
  }
}

int show_logs(const Arguments& arguments) {
  if (arguments.operands.size() != 1) {
    std::fprintf(stderr, "sparvctl: logs requires exactly one unit name\n");
    return 2;
  }
  const auto path = arguments.log_dir / (arguments.operands[0] + ".log");
  std::ifstream input(path, std::ios::binary);
  if (!input) {
    std::fprintf(stderr, "sparvctl: no log file at '%s'\n", path.string().c_str());
    return 1;
  }
  std::string line;
  while (std::getline(input, line)) {
    std::printf("%s\n", line.c_str());
  }
  if (!arguments.follow) {
    return 0;
  }
  for (;;) {
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    input.clear();
    while (std::getline(input, line)) {
      std::printf("%s\n", line.c_str());
    }
    std::fflush(stdout);
  }
}

} // namespace

int main(int argc, char** argv) {
  auto parsed = parse_arguments(argc, argv);
  if (!parsed) {
    std::fprintf(stderr, "sparvctl: %s\n", parsed.error().describe().c_str());
    print_usage(stderr);
    return 2;
  }
  auto& arguments = *parsed;

  if (arguments.command == "help") {
    print_usage(stdout);
    return 0;
  }
  if (arguments.command == "client-version") {
    std::printf("sparvctl %s\n", std::string(sparv::project_version).c_str());
    return 0;
  }
  if (arguments.command == "logs") {
    return show_logs(arguments);
  }

  auto client = sparv::ipc::Client::connect(arguments.socket);
  if (!client) {
    std::fprintf(stderr, "sparvctl: cannot connect to sparvd at '%s': %s\n",
                 arguments.socket.string().c_str(), client.error().describe().c_str());
    return 1;
  }

  const auto call = [&](std::string_view method, sparv::Value params = sparv::Value::Object{}) {
    return client->call(method, std::move(params));
  };
  const auto require_operand = [&]() -> sparv::Result<std::string> {
    if (arguments.operands.size() != 1) {
      return sparv::fail(sparv::ErrorCode::invalid_argument,
                         std::format("{} requires exactly one unit name", arguments.command));
    }
    return arguments.operands[0];
  };

  sparv::Result<sparv::Value> response =
      sparv::fail(sparv::ErrorCode::internal, "no command executed");

  if (arguments.command == "ping") {
    response = call("ping");
  } else if (arguments.command == "version") {
    response = call("version");
  } else if (arguments.command == "list-units") {
    response = call("list-units");
  } else if (arguments.command == "status") {
    auto name = require_operand();
    if (!name) {
      std::fprintf(stderr, "sparvctl: %s\n", name.error().describe().c_str());
      return 2;
    }
    sparv::Value params;
    params.set("name", std::move(*name));
    response = call("get-unit", std::move(params));
  } else if (arguments.command == "start" || arguments.command == "stop" ||
             arguments.command == "restart") {
    auto name = require_operand();
    if (!name) {
      std::fprintf(stderr, "sparvctl: %s\n", name.error().describe().c_str());
      return 2;
    }
    sparv::Value params;
    params.set("name", std::move(*name));
    const std::string method = arguments.command + "-unit";
    response = call(method, std::move(params));
  } else if (arguments.command == "reload") {
    response = call("reload");
  } else if (arguments.command == "daemon-reexec") {
    response = call("daemon-reexec");
  } else if (arguments.command == "enable" || arguments.command == "disable") {
    auto name = require_operand();
    if (!name) {
      std::fprintf(stderr, "sparvctl: %s\n", name.error().describe().c_str());
      return 2;
    }
    sparv::Value params;
    params.set("name", std::move(*name));
    response = call(arguments.command + "-unit", std::move(params));
  } else if (arguments.command == "validate") {
    sparv::Value params;
    if (!arguments.operands.empty()) {
      params.set("path", arguments.operands.front());
    }
    response = call("validate", std::move(params));
  } else if (arguments.command == "shutdown") {
    response = call("shutdown");
  } else {
    std::fprintf(stderr, "sparvctl: unknown command '%s'\n", arguments.command.c_str());
    return 2;
  }

  if (!response) {
    std::fprintf(stderr, "sparvctl: %s\n", response.error().describe().c_str());
    return 1;
  }
  if (arguments.raw) {
    std::printf("%s\n", response->to_string().c_str());
    return 0;
  }

  if (arguments.command == "ping") {
    std::printf("pong\n");
  } else if (arguments.command == "version") {
    std::printf("%s %s (protocol %s)\n", string_field(*response, "daemon", "Sparverius").c_str(),
                string_field(*response, "version").c_str(),
                string_field(*response, "protocol").c_str());
    std::printf("host: %s, pid: %lld\n", string_field(*response, "hostname").c_str(),
                static_cast<long long>(int_field(*response, "pid", -1)));
  } else if (arguments.command == "list-units") {
    print_unit_table(*response);
  } else if (arguments.command == "status") {
    print_unit(*response);
  } else if (arguments.command == "start") {
    print_string_array(*response, "started");
  } else if (arguments.command == "stop") {
    print_string_array(*response, "stopped");
  } else if (arguments.command == "restart") {
    if (response->find("restarting") != nullptr) {
      std::printf("%s\n", string_field(*response, "restarting").c_str());
    } else {
      print_string_array(*response, "started");
    }
  } else if (arguments.command == "reload") {
    std::printf("reloaded %lld unit(s)\n",
                static_cast<long long>(int_field(*response, "units", 0)));
  } else if (arguments.command == "enable" || arguments.command == "disable") {
    std::printf("%s %s\n", arguments.command.c_str(), string_field(*response, "unit").c_str());
    const auto* links = response->find("links");
    if (links != nullptr && links->get_array() != nullptr) {
      for (const auto& link : *links->get_array()) {
        if (link.get_string() != nullptr) {
          std::printf("  %s\n", link.get_string()->c_str());
        }
      }
    }
  } else if (arguments.command == "validate") {
    std::printf("%lld unit(s) validated in %s\n",
                static_cast<long long>(int_field(*response, "units", 0)),
                string_field(*response, "path").c_str());
    const auto* warnings = response->find("warnings");
    if (warnings != nullptr && warnings->get_array() != nullptr) {
      for (const auto& warning : *warnings->get_array()) {
        if (warning.get_string() != nullptr) {
          std::printf("warning: %s\n", warning.get_string()->c_str());
        }
      }
    }
  } else if (arguments.command == "shutdown") {
    std::printf("shutdown requested\n");
  }
  return 0;
}
