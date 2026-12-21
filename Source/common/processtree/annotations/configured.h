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

#ifndef SANTA_COMMON_PROCESSTREE_ANNOTATIONS_CONFIGURED_H
#define SANTA_COMMON_PROCESSTREE_ANNOTATIONS_CONFIGURED_H

#include <sys/types.h>

#include <memory>
#include <string>
#include <vector>

#include "Source/common/ProcessAnnotatorConfig.h"
#include "Source/common/processtree/annotations/annotator.h"
#include "Source/common/processtree/process.h"
#include "absl/functional/function_ref.h"

namespace santa::santad::process_tree {

struct ProcessAnnotationRule {
  using Kind = ProcessAnnotatorIdentityKind;
  struct Identity {
    Kind kind;
    std::string value;
    bool operator==(const Identity&) const = default;
  };
  struct Decorator {
    std::string key;
    std::string env;
    bool operator==(const Decorator&) const = default;
  };
  std::string name;
  std::vector<Identity> identities;
  ProcessAnnotatorPropagation propagation =
      ProcessAnnotatorPropagation::kUnspecified;
  std::string pid_env;
  std::vector<Decorator> decorators;
  bool operator==(const ProcessAnnotationRule&) const = default;
};

// Markers start at observed execs, and Scan adds them to processes that
// already run. Agent markers survive independently of the rendered name's
// propagation. Instances attached to processes are immutable and can be shared
// by descendants.
class ConfiguredAnnotator : public Annotator {
 public:
  struct Entry {
    std::string owner;
    pid_t agent_pid = 0;
    std::string name;
    ProcessAnnotatorPropagation propagation =
        ProcessAnnotatorPropagation::kUnspecified;
    pid_t source_pid = 0;
    std::shared_ptr<const std::vector<ProcessAnnotationRule::Identity>>
        identities;
    std::shared_ptr<const ProcessAnnotationRule> rule;
  };
  static constexpr size_t kMaxValueBytes = 128;

  ConfiguredAnnotator() = default;
  explicit ConfiguredAnnotator(std::vector<Entry> entries)
      : entries_(std::move(entries)) {}
  void AnnotateFork(ProcessTree&, const Process&, const Process&) override {}
  void AnnotateExec(ProcessTree&, const Process&, const Process&) override {}
  std::shared_ptr<const Annotator> AnnotateExecLocked(
      const Process&, const Process&) const override;
  std::shared_ptr<const Annotator> Propagate(bool across_exec) const override;
  bool PropagatesWholly(bool across_exec) const override;
  bool Has(std::string_view name) const override;
  void ForEachSourcePID(std::string_view name,
                        absl::FunctionRef<void(pid_t)> f) const override;
  void ForEachIndexedName(
      absl::FunctionRef<void(std::string_view)> f) const override;
  std::optional<::santa::telemetry::v1::Annotations> Proto() const override;

  // Applies rules to running processes as if the processes that match an
  // identity, and their descendants, exec'd again. Other processes are not
  // read. read_inputs runs outside the tree lock. It fills the environment and
  // agent PIDs of a process and returns false if the process is gone. Names
  // that a process already has stay.
  static void Scan(
      ProcessTree& tree,
      const std::shared_ptr<const std::vector<ProcessAnnotationRule>>& rules,
      absl::FunctionRef<bool(const Pid&, Program&)> read_inputs);

 private:
  std::vector<Entry> entries_;
};

}  // namespace santa::santad::process_tree
#endif
