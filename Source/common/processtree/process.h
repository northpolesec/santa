/// Copyright 2023 Google LLC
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

#ifndef SANTA_COMMON_PROCESSTREE_PROCESS_H
#define SANTA_COMMON_PROCESSTREE_PROCESS_H

#include <sys/types.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <typeindex>
#include <utility>
#include <vector>

#include "Source/common/processtree/annotations/annotator.h"
#include "absl/container/flat_hash_map.h"

namespace santa::santad::process_tree {

struct Pid {
  pid_t pid;
  uint64_t pidversion;

  friend bool operator==(const struct Pid& lhs, const struct Pid& rhs) {
    return lhs.pid == rhs.pid && lhs.pidversion == rhs.pidversion;
  }
  friend bool operator!=(const struct Pid& lhs, const struct Pid& rhs) {
    return !(lhs == rhs);
  }
};

template <typename H>
H AbslHashValue(H h, const struct Pid& p) {
  return H::combine(std::move(h), p.pid, p.pidversion);
}

enum class EventKind : uint32_t { kFork, kExec, kExit };

// Identity of a tree-mutating event, used to dedup redelivery across clients.
// Keying on the full identity (not bare mach_time) is required because
// mach_time has coarse (~41 ns) granularity on a system-wide counter, so two
// distinct events on different cores can share a stamp; keying on mach_time
// alone would silently drop one of them.
struct EventKey {
  uint64_t mach_time;
  EventKind kind;
  // parent (fork) / execing proc (exec) / exiting proc (exit)
  struct Pid actor;
  // child (fork) / target (exec) / {} for exit
  struct Pid other;

  friend bool operator==(const struct EventKey& lhs,
                         const struct EventKey& rhs) {
    return lhs.mach_time == rhs.mach_time && lhs.kind == rhs.kind &&
           lhs.actor == rhs.actor && lhs.other == rhs.other;
  }
};

template <typename H>
H AbslHashValue(H h, const struct EventKey& k) {
  return H::combine(std::move(h), k.mach_time, static_cast<uint32_t>(k.kind),
                    k.actor, k.other);
}

struct Cred {
  uid_t uid;
  gid_t gid;

  friend bool operator==(const struct Cred& lhs, const struct Cred& rhs) {
    return lhs.uid == rhs.uid && lhs.gid == rhs.gid;
  }
  friend bool operator!=(const struct Cred& lhs, const struct Cred& rhs) {
    return !(lhs == rhs);
  }
};

struct CodeSigningInfo {
  std::string signing_id;
  std::string team_id;
  std::string cdhash;  // raw CS_CDHASH_LEN bytes; hex-encoded lazily at use
  bool is_platform_binary;

  friend bool operator==(const struct CodeSigningInfo& lhs,
                         const struct CodeSigningInfo& rhs) {
    return lhs.signing_id == rhs.signing_id && lhs.team_id == rhs.team_id &&
           lhs.cdhash == rhs.cdhash &&
           lhs.is_platform_binary == rhs.is_platform_binary;
  }
};

struct ProcessAnnotationRule;

struct Program {
  std::string executable;
  std::vector<std::string> arguments;
  std::optional<CodeSigningInfo> code_signing;
  absl::flat_hash_map<std::string, std::string> environment;
  // PID check inputs are discarded before the process is published.
  absl::flat_hash_map<std::string, std::string> agent_pids;
  std::shared_ptr<const std::vector<ProcessAnnotationRule>> annotation_rules;

  friend bool operator==(const struct Program& lhs, const struct Program& rhs) {
    return lhs.executable == rhs.executable && lhs.arguments == rhs.arguments &&
           lhs.code_signing == rhs.code_signing &&
           lhs.environment == rhs.environment;
  }
};

// Lightweight container for process data loaded during backfill, before
// a Process is constructed and inserted into the tree.
struct BackfilledProcess {
  struct Pid pid;
  struct Cred cred;
  std::shared_ptr<const Program> program;
};

// Fwd decls
class ProcessTree;

class Process {
 public:
  explicit Process(const Pid pid, const Cred cred,
                   std::shared_ptr<const Program> program,
                   std::shared_ptr<const Process> parent)
      : pid_(pid),
        effective_cred_(cred),
        program_(std::move(program)),
        annotations_(),
        parent_(std::move(parent)),
        refcnt_(0),
        tombstoned_(false),
        indexed_(false) {}
  Process(const Process&) = delete;
  Process& operator=(const Process&) = delete;
  Process(Process&&) = delete;
  Process& operator=(Process&&) = delete;

  ~Process() {
    // Unwind the parent chain iteratively.
    std::shared_ptr<const Process> parent = std::move(parent_);
    while (parent && parent.use_count() == 1) {
      // use_count() == 1 means we hold the only reference: it is not in the
      // tree's map, nor any other proc's parent_, and nothing can mint a new
      // one (there is no weak_ptr<Process> and Process does not use
      // enable_shared_from_this). So it dies at reset() below and no one else
      // can reach it. use_count() is a relaxed load, though, so pair it with an
      // acquire fence: a lock-free reader (e.g. RootSlice) reads this
      // ancestor's parent_ while holding it, then releases its handle with a
      // release decrement; the fence makes that read happen-before our move-out
      // below, exactly as shared_ptr's own zero-count teardown would.
      std::atomic_thread_fence(std::memory_order_acquire);
      // const_cast is safe: the object was heap-allocated (not
      // const-qualified), we uniquely own it, and it is about to be destroyed.
      std::shared_ptr<const Process> grandparent =
          std::move(const_cast<Process&>(*parent).parent_);
      parent.reset();
      parent = std::move(grandparent);
    }
  }

  // Const "attributes" are public
  const struct Pid pid_;
  const struct Cred effective_cred_;
  const std::shared_ptr<const Program> program_;

 private:
  // This is not API.
  // The tree helper methods are the API, and we just happen to implement
  // annotation storage and the parent relation in memory on the process right
  // now.
  friend class ProcessTree;
  friend class ConfiguredAnnotator;
  absl::flat_hash_map<std::type_index, std::shared_ptr<const Annotator>>
      annotations_;
  std::shared_ptr<const Process> parent_;
  std::atomic<int> refcnt_;
  // If the process is tombstoned, the event removing it from the tree has been
  // processed, but refcnt>0 keeps it alive.
  bool tombstoned_;
  // True while this process's annotation names are counted in the tree's
  // annotation index. Makes index/unindex idempotent, so a duplicate event
  // delivery running the same path twice cannot drift the counts.
  bool indexed_;
};

}  // namespace santa::santad::process_tree

#endif  // SANTA_COMMON_PROCESSTREE_PROCESS_H
