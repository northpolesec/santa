/// Copyright 2026 North Pole Security, Inc.
///
/// Licensed under the Apache License, Version 2.0 (the "License");
/// you may not use this file except in compliance with the License.
/// You may obtain a copy of the License at
///
///     http://www.apache.org/licenses/LICENSE-2.0
///
/// Unless required by applicable law or agreed to in writing, software
/// distributed under the License is distributed on an "AS IS" BASIS,
/// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
/// See the License for the specific language governing permissions and
/// limitations under the License.

// Cost of the configured process annotator. No time gate, but it fails on a
// wrong annotation. NOT in :unit_tests;
// numbers are only meaningful optimized:
//   bazel test -c opt --test_output=all
//   //Source/common/processtree/annotations:ConfiguredAnnotatorPerfTest
// Look for "PERF " lines. continuous.yml runs it weekly.
//
// The no-match cases exec a third-party signed program, so every kSigningID
// and kCDHash identity is compared with its code signature. A platform binary
// has no team ID and skips the kSigningID compare.

#import <XCTest/XCTest.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <memory>
#include <random>
#include <string>
#include <vector>

#include "Source/common/processtree/annotations/configured.h"
#include "Source/common/processtree/process_tree_test_helpers.h"
#include "absl/container/flat_hash_map.h"

using namespace santa::santad::process_tree;

// libmalloc's stack logging hook. It is exported but not in the SDK headers.
// An operator new override would miss allocations inside libc++.dylib, such as
// std::string growth.
extern "C" void (*malloc_logger)(uint32_t type, uintptr_t, uintptr_t, uintptr_t, uintptr_t,
                                 uint32_t);

namespace {

constexpr uint32_t kMallocLogAllocate = 2;  // MALLOC_LOG_TYPE_ALLOCATE
std::atomic<uint64_t> g_allocs{0};

void CountAllocation(uint32_t type, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uint32_t) {
  if (type & kMallocLogAllocate) g_allocs.fetch_add(1, std::memory_order_relaxed);
}

using Kind = ProcessAnnotationRule::Kind;
using Rules = std::shared_ptr<std::vector<ProcessAnnotationRule>>;

constexpr int kReps = 7;
constexpr auto kMinBatch = std::chrono::milliseconds(50);
constexpr uint32_t kSeed = 0x53414E54;
constexpr char kAgentTeam[] = "EXAMPLE123";
constexpr char kAgentSigningID[] = "com.example.agent";
constexpr pid_t kAgentPid = 2;

std::string CDHashBytes(uint8_t fill) {
  return std::string(20, static_cast<char>(fill));
}

Program AgentProgram() {
  return {.executable = "/Applications/Agent.app/Contents/MacOS/agent",
          .code_signing = CodeSigningInfo{
              .signing_id = kAgentSigningID, .team_id = kAgentTeam, .cdhash = CDHashBytes(0xAA)}};
}

// Third-party signed, matches nothing, with the session inputs of a child.
Program ChildProgram(pid_t agent) {
  return {.executable = "/usr/local/bin/tool",
          .code_signing = CodeSigningInfo{.signing_id = "com.example.tool",
                                          .team_id = "OTHERTEAM1",
                                          .cdhash = CDHashBytes(0x55)},
          .environment = {{"SESSION", "0123456789abcdef"}},
          .agent_pids = {{"AGENT_PID", std::to_string(agent)}}};
}

std::string IdentityValue(Kind kind, size_t n) {
  char buf[64];
  if (kind == ProcessAnnotationRule::Kind::kCDHash) {
    snprintf(buf, sizeof(buf), "%040zx", n);
  } else {
    snprintf(buf, sizeof(buf), "TEAM%06zu:com.example.agent%zu", n, n);
  }
  return buf;
}

// `rules` rules with `ids` identities each that match nothing. With
// last_matches, the last identity of the last rule matches AgentProgram().
Rules MakeRules(size_t rules, size_t ids, Kind kind, bool last_matches = false,
                santa::ProcessAnnotatorPropagation propagation =
                    santa::ProcessAnnotatorPropagation::kUnspecified) {
  auto out = std::make_shared<std::vector<ProcessAnnotationRule>>();
  size_t n = 0;
  for (size_t r = 0; r < rules; ++r) {
    ProcessAnnotationRule rule{.name = "agent" + std::to_string(r) + ":{id}",
                               .propagation = propagation,
                               .pid_env = "AGENT_PID",
                               .decorators = {{"id", "SESSION"}}};
    for (size_t i = 0; i < ids; ++i)
      rule.identities.push_back({kind, IdentityValue(kind, n++)});
    out->push_back(std::move(rule));
  }
  if (last_matches) {
    out->back().identities.back() = {ProcessAnnotationRule::Kind::kSigningID,
                                     std::string(kAgentTeam) + ":" + kAgentSigningID};
  }
  return out;
}

// Runs op in a batch big enough to time, then kReps timed batches, then one
// untimed batch that counts mallocs of all threads. Logs ns and mallocs per op.
template <typename Op>
double Bench(const char* name, Op op) {
  uint64_t sink = 0;
  size_t iters = 1;
  for (;;) {
    auto t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < iters; ++i)
      sink += op();
    if (std::chrono::steady_clock::now() - t0 >= kMinBatch) break;
    iters *= 2;
  }
  std::vector<double> reps;
  for (int k = 0; k < kReps; ++k) {
    auto t0 = std::chrono::steady_clock::now();
    for (size_t i = 0; i < iters; ++i)
      sink += op();
    auto t1 = std::chrono::steady_clock::now();
    reps.push_back(std::chrono::duration<double, std::nano>(t1 - t0).count() / iters);
  }
  g_allocs = 0;
  malloc_logger = CountAllocation;
  for (size_t i = 0; i < iters; ++i)
    sink += op();
  malloc_logger = nullptr;
  double allocs = double(g_allocs) / iters;
  std::sort(reps.begin(), reps.end());
  double med = reps[reps.size() / 2];
  NSLog(@"PERF %s: min=%.1fns med=%.1fns allocs=%.1f per exec (n=%zu sink=%llu)", name,
        reps.front(), med, allocs, iters, (unsigned long long)sink);
  return med;
}

// AnnotateExecLocked alone, on a fresh process that inherits nothing.
void BenchAnnotate(const char* name, Program program, const Rules& rules) {
  program.annotation_rules = rules;
  Process proc({100, 1}, {}, std::make_shared<const Program>(std::move(program)), nullptr);
  const ConfiguredAnnotator annotator;
  Bench(name, [&] { return annotator.AnnotateExecLocked(proc, proc) != nullptr; });
}

// A tree whose agent (pid 2) runs a shell (pid 3) with a session name.
struct Session {
  std::shared_ptr<ProcessTreeTestPeer> tree;
  uint64_t time = 1;
  Pid shell;

  explicit Session(const Rules& rules) {
    std::vector<std::unique_ptr<Annotator>> annotators;
    annotators.push_back(std::make_unique<ConfiguredAnnotator>());
    // A grace of 1 tick reaps exited children, so the tree size stays flat.
    tree = std::make_shared<ProcessTreeTestPeer>(std::move(annotators), 1);
    tree->InsertInit();
    Program agent = AgentProgram();
    agent.annotation_rules = rules;
    Pid agent_pid = Exec(Fork({1, 1}, kAgentPid), std::move(agent));
    Program shell_program = ChildProgram(kAgentPid);
    shell_program.annotation_rules = rules;
    shell = Exec(Fork(agent_pid, 3), std::move(shell_program));
  }
  Pid Fork(Pid parent, pid_t pid) {
    Pid child{pid, time++};
    tree->HandleFork(time++, *tree->Get(parent), child);
    return child;
  }
  Pid Exec(Pid previous, Program program) {
    Pid next{previous.pid, time++};
    tree->HandleExec(time++, **tree->Get(previous), next, std::move(program), {});
    return next;
  }
  // Fork, exec and exit of one child of the shell.
  uint64_t Lifecycle(const Program& program) {
    Pid child = Exec(Fork(shell, 1000), program);
    auto proc = *tree->Get(child);
    tree->HandleExit(time++, *proc);
    return proc->program_ != nullptr;
  }
};

// A tree of `size` processes where the last of every 250 is an agent. Parents
// are random earlier processes, so a late agent has a small subtree, as on a
// host where agents start after the system.
struct ScanTree {
  std::shared_ptr<ProcessTreeTestPeer> tree;
  absl::flat_hash_map<pid_t, pid_t> agent_of;
  size_t agents = 0;

  explicit ScanTree(size_t size) {
    std::vector<std::unique_ptr<Annotator>> annotators;
    annotators.push_back(std::make_unique<ConfiguredAnnotator>());
    // A grace of 1 tick reaps each pre-exec image, so the tree has `size`
    // processes plus init.
    tree = std::make_shared<ProcessTreeTestPeer>(std::move(annotators), 1);
    tree->InsertInit();
    std::mt19937 rng(kSeed);
    std::vector<Pid> pids{{1, 1}};
    uint64_t time = 2;
    for (size_t i = 0; i < size; ++i) {
      Pid parent = pids[rng() % pids.size()];
      pid_t pid = static_cast<pid_t>(i + 2);
      Pid forked{pid, time++};
      tree->HandleFork(time++, *tree->Get(parent), forked);
      bool agent = i % 250 == 249;
      Program program = agent ? AgentProgram() : ChildProgram(0);
      if (!agent && i % 3) program.code_signing->team_id.clear();  // platform binary
      Pid next{pid, time++};
      tree->HandleExec(time++, **tree->Get(forked), next, std::move(program), {});
      agents += agent;
      agent_of[pid] = agent ? pid : agent_of[parent.pid];
      pids.push_back(next);
    }
  }
};

}  // namespace

@interface ConfiguredAnnotatorPerfTest : XCTestCase
@end

@implementation ConfiguredAnnotatorPerfTest

- (void)setUp {
  [super setUp];
#ifndef NDEBUG
  XCTFail(@"Perf numbers require an optimized build; re-run:\n"
          @"  bazel test -c opt --test_output=all "
          @"//Source/common/processtree/annotations:ConfiguredAnnotatorPerfTest");
#endif
}

- (void)testExecWithoutMatch {
  BenchAnnotate("no_rules", ChildProgram(0), nullptr);
  BenchAnnotate("1_rule_1_id_no_match", ChildProgram(0),
                MakeRules(1, 1, ProcessAnnotationRule::Kind::kSigningID));
  BenchAnnotate("16_rules_1_id_no_match", ChildProgram(0),
                MakeRules(16, 1, ProcessAnnotationRule::Kind::kSigningID));
  for (size_t ids : {100, 1000}) {
    for (Kind kind :
         {ProcessAnnotationRule::Kind::kCDHash, ProcessAnnotationRule::Kind::kSigningID}) {
      std::string name =
          "16_rules_" + std::to_string(ids) +
          (kind == ProcessAnnotationRule::Kind::kCDHash ? "_cdhash" : "_signing_id") + "_no_match";
      BenchAnnotate(name.c_str(), ChildProgram(0), MakeRules(16, ids, kind));
    }
  }
}

- (void)testAgentExecMatchesLastRule {
  auto rules = MakeRules(16, 1, ProcessAnnotationRule::Kind::kSigningID, /*last_matches=*/true);
  Program agent = AgentProgram();
  agent.annotation_rules = rules;
  Process proc({kAgentPid, 1}, {}, std::make_shared<const Program>(std::move(agent)), nullptr);
  XCTAssertTrue(ConfiguredAnnotator().AnnotateExecLocked(proc, proc) != nullptr,
                @"The agent exec matches the last rule");
  BenchAnnotate("16_rules_1_id_last_matches", AgentProgram(), rules);
}

// Fork, exec and exit of a child under a tagged agent, through the tree. The
// baseline tree has no rules, so the difference is the annotator cost of one
// child (inheritance, Propagate, match, Render and name indexing).
- (void)testChildExecUnderTaggedAgent {
  Session baseline(nullptr);
  Program untagged = ChildProgram(kAgentPid);
  double base = Bench("child_lifecycle_no_rules", [&] { return baseline.Lifecycle(untagged); });
  // kUnspecified shares the parent's annotator. kExecOnly makes each fork call
  // Propagate to drop the name.
  for (auto propagation : {santa::ProcessAnnotatorPropagation::kUnspecified,
                           santa::ProcessAnnotatorPropagation::kExecOnly}) {
    auto rules = MakeRules(16, 1, ProcessAnnotationRule::Kind::kSigningID, true, propagation);
    Session session(rules);
    XCTAssertTrue(session.tree->HasAnnotation(session.shell, "agent15:0123456789abcdef"));
    Program tagged = ChildProgram(kAgentPid);
    tagged.annotation_rules = rules;
    Pid child = session.Exec(session.Fork(session.shell, 999), tagged);
    XCTAssertTrue(session.tree->HasAnnotation(child, "agent15:0123456789abcdef"),
                  @"A child exec under the tagged agent gets the session name");
    std::string name =
        "child_lifecycle_tagged_propagation_" + std::to_string(static_cast<int>(propagation));
    double med = Bench(name.c_str(), [&] { return session.Lifecycle(tagged); });
    NSLog(@"PERF %s_delta: med=%.1fns over child_lifecycle_no_rules", name.c_str(), med - base);
  }
}

// The scan that tags running processes once per configuration change. Each
// rep scans a new untagged tree, as the first scan after startup does.
- (void)testScanRunningProcesses {
  for (size_t size : {1000, 5000}) {
    std::vector<double> reps;
    size_t reads = 0, agents = 0;
    for (int k = 0; k < kReps; ++k) {
      ScanTree t(size);
      agents = t.agents;
      auto rules = MakeRules(16, 1, ProcessAnnotationRule::Kind::kSigningID, true);
      reads = 0;
      auto t0 = std::chrono::steady_clock::now();
      ConfiguredAnnotator::Scan(*t.tree, rules, [&](const Pid& pid, Program& program) {
        ++reads;
        program.environment["SESSION"] = "0123456789abcdef";
        program.agent_pids["AGENT_PID"] = std::to_string(t.agent_of[pid.pid]);
        return true;
      });
      auto t1 = std::chrono::steady_clock::now();
      reps.push_back(std::chrono::duration<double, std::micro>(t1 - t0).count());
    }
    XCTAssertGreaterThan(reads, agents, @"The scan reads agent subtrees");
    std::sort(reps.begin(), reps.end());
    NSLog(@"PERF scan_%zu_procs_16_rules: min=%.1fus med=%.1fus (agents=%zu reads=%zu, "
          @"read_inputs is a stub)",
          size, reps.front(), reps[reps.size() / 2], agents, reads);
  }
}

@end
