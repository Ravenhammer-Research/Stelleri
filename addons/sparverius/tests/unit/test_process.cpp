#include "check.hpp"

#include <fcntl.h>
#include <filesystem>
#include <format>
#include <fstream>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

#include "sparv/process.hpp"

void test_Spawn_RunsACommand() {
  sparv::SpawnOptions options;
  options.argv = {"/bin/sh", "-c", "exit 0"};
  auto pid = sparv::spawn(options);
  REQUIRE_TRUE(pid.has_value()) << pid.error().describe();
  int status = 0;
  REQUIRE_EQ(::waitpid(*pid, &status, 0), *pid);
  CHECK_TRUE(WIFEXITED(status));
  CHECK_EQ(WEXITSTATUS(status), 0);
}

void test_Spawn_ReportsExecFailure() {
  sparv::SpawnOptions options;
  options.argv = {"/definitely/not/here"};
  auto pid = sparv::spawn(options);
  CHECK_FALSE(pid.has_value());
  CHECK_EQ(pid.error().code, sparv::ErrorCode::not_found);
}

void test_Spawn_RejectsEmptyCommandLine() {
  sparv::SpawnOptions options;
  CHECK_FALSE(sparv::spawn(options).has_value());
}

void test_Spawn_AppliesWorkingDirectoryAndRedirection() {
  const auto directory = std::filesystem::temp_directory_path();
  const auto output_path = directory / std::format("sparv-spawn-{}.out", ::getpid());
  const int output_fd = ::open(output_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  REQUIRE_GE(output_fd, 0);

  sparv::SpawnOptions options;
  options.argv = {"/bin/pwd"};
  options.working_directory = directory.string();
  options.stdout_fd = output_fd;
  auto pid = sparv::spawn(options);
  ::close(output_fd);
  REQUIRE_TRUE(pid.has_value()) << pid.error().describe();

  int status = 0;
  REQUIRE_EQ(::waitpid(*pid, &status, 0), *pid);
  REQUIRE_TRUE(WIFEXITED(status));
  CHECK_EQ(WEXITSTATUS(status), 0);

  std::ifstream input(output_path);
  std::string line;
  std::getline(input, line);
  CHECK_EQ(std::filesystem::canonical(directory).string(), line);
  std::filesystem::remove(output_path);
}

void test_ResolveExecutable_FindsCommandsInPath() {
  auto resolved = sparv::resolve_executable("sh");
  REQUIRE_TRUE(resolved.has_value()) << resolved.error().describe();
  CHECK_EQ(resolved->find("/sh"), resolved->size() - 3);
}

void test_ResolveExecutable_ReturnsAbsolutePathsUnchanged() {
  auto resolved = sparv::resolve_executable("/bin/sh");
  REQUIRE_TRUE(resolved.has_value()) << resolved.error().describe();
  CHECK_EQ(*resolved, "/bin/sh");
}

void test_ResolveIdentity_ResolvesRoot() {
  auto identity = sparv::resolve_identity("root", "");
  REQUIRE_TRUE(identity.has_value()) << identity.error().describe();
  CHECK_EQ(identity->uid, 0U);
  CHECK_EQ(identity->user, "root");
}

void test_ResolveIdentity_RejectsUnknownUser() {
  auto identity = sparv::resolve_identity("sparv-no-such-user", "");
  CHECK_FALSE(identity.has_value());
  CHECK_EQ(identity.error().code, sparv::ErrorCode::not_found);
}


int main(int argc, char** argv) {
  return sparv_test::run(argc, argv, {
      {"Spawn.RunsACommand", test_Spawn_RunsACommand},
      {"Spawn.ReportsExecFailure", test_Spawn_ReportsExecFailure},
      {"Spawn.RejectsEmptyCommandLine", test_Spawn_RejectsEmptyCommandLine},
      {"Spawn.AppliesWorkingDirectoryAndRedirection",
       test_Spawn_AppliesWorkingDirectoryAndRedirection},
      {"ResolveExecutable.FindsCommandsInPath", test_ResolveExecutable_FindsCommandsInPath},
      {"ResolveExecutable.ReturnsAbsolutePathsUnchanged",
       test_ResolveExecutable_ReturnsAbsolutePathsUnchanged},
      {"ResolveIdentity.ResolvesRoot", test_ResolveIdentity_ResolvesRoot},
      {"ResolveIdentity.RejectsUnknownUser", test_ResolveIdentity_RejectsUnknownUser},
  });
}
