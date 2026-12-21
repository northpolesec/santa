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

#include "Source/common/processtree/annotations/configured.h"

#include <algorithm>
#include <cassert>
#include <string_view>

#include "Source/common/processtree/annotations/cel.h"
#include "Source/common/processtree/process.h"
#include "Source/common/processtree/process_tree.h"
#include "absl/container/flat_hash_map.h"
#include "absl/container/flat_hash_set.h"
#include "absl/strings/match.h"
#include "internal/utf8.h"

namespace santa::santad::process_tree {
namespace {
bool Survives(ProcessAnnotatorPropagation propagation, bool exec) {
  switch (propagation) {
    case ProcessAnnotatorPropagation::kUnspecified:
    case ProcessAnnotatorPropagation::kForkAndExec:
      return true;
    case ProcessAnnotatorPropagation::kForkOnly:
      return !exec;
    case ProcessAnnotatorPropagation::kExecOnly:
      return exec;
    case ProcessAnnotatorPropagation::kNone:
      return false;
  }
  return false;
}

bool IsLowerHexOf(std::string_view hex, std::string_view bytes) {
  static constexpr char kDigits[] = "0123456789abcdef";
  if (hex.size() != 2 * bytes.size()) return false;
  for (size_t i = 0; i < bytes.size(); ++i) {
    const auto b = static_cast<unsigned char>(bytes[i]);
    if (hex[2 * i] != kDigits[b >> 4] || hex[2 * i + 1] != kDigits[b & 0xf])
      return false;
  }
  return true;
}

// Runs on each exec for each identity, so it must not allocate.
bool MatchesExecutable(const ProcessAnnotationRule::Identity& identity,
                       const Program& p) {
  if (identity.value.empty()) return false;
  switch (identity.kind) {
    case ProcessAnnotationRule::Kind::kSigningID: {
      if (!p.code_signing) return false;
      const std::string& team = p.code_signing->team_id;
      const std::string& sid = p.code_signing->signing_id;
      std::string_view v = identity.value;
      return !team.empty() && !sid.empty() &&
             v.size() == team.size() + 1 + sid.size() &&
             v[team.size()] == ':' && absl::StartsWith(v, team) &&
             absl::EndsWith(v, sid);
    }
    case ProcessAnnotationRule::Kind::kTeamID:
      return p.code_signing && identity.value == p.code_signing->team_id;
    case ProcessAnnotationRule::Kind::kCDHash:
      return p.code_signing &&
             IsLowerHexOf(identity.value, p.code_signing->cdhash);
    case ProcessAnnotationRule::Kind::kPath:
      return identity.value == p.executable;
    case ProcessAnnotationRule::Kind::kFileName:
      return identity.value == std::string_view(p.executable)
                                   .substr(p.executable.find_last_of('/') + 1);
    case ProcessAnnotationRule::Kind::kAnnotation:
      return false;
  }
  return false;
}

std::optional<std::string> Render(const ProcessAnnotationRule& rule,
                                  const Program& p) {
  for (const auto& decorator : rule.decorators) {
    auto it = p.environment.find(decorator.env);
    if (decorator.key.empty() || it == p.environment.end() ||
        it->second.empty() ||
        it->second.size() > ConfiguredAnnotator::kMaxValueBytes)
      return std::nullopt;
  }
  std::string name;
  for (size_t pos = 0; pos < rule.name.size();) {
    if (rule.name[pos] != '{') {
      name += rule.name[pos++];
    } else {
      size_t end = rule.name.find('}', pos + 1);
      if (end == std::string::npos) return std::nullopt;
      std::string_view key(rule.name.data() + pos + 1, end - pos - 1);
      auto decorator =
          std::find_if(rule.decorators.begin(), rule.decorators.end(),
                       [&](const auto& d) { return d.key == key; });
      if (decorator == rule.decorators.end()) return std::nullopt;
      name += p.environment.at(decorator->env);
      pos = end + 1;
    }
    if (name.size() > CELAnnotator::kMaxNameLength) return std::nullopt;
  }
  if (name.empty() || !::cel::internal::Utf8IsValid(name)) return std::nullopt;
  return name;
}
}  // namespace

std::shared_ptr<const Annotator> ConfiguredAnnotator::AnnotateExecLocked(
    const Process&, const Process& process) const {
  const Program& program = *process.program_;
  auto inherited_it =
      process.annotations_.find(std::type_index(typeid(ConfiguredAnnotator)));
  const auto* inherited =
      inherited_it == process.annotations_.end()
          ? nullptr
          : static_cast<const ConfiguredAnnotator*>(inherited_it->second.get());
  if (!program.annotation_rules || program.annotation_rules->empty()) {
    // Replacing inherited state also makes an empty live configuration clear
    // it.
    return inherited ? std::make_shared<const ConfiguredAnnotator>() : nullptr;
  }
  assert(program.annotation_rules->size() <= kMaxProcessAnnotators);
  std::vector<Entry> entries;
  entries.reserve(program.annotation_rules->size());
  for (const auto& rule : *program.annotation_rules) {
    Entry entry{.owner = rule.name, .propagation = rule.propagation};
    if (inherited) {
      auto previous = std::find_if(
          inherited->entries_.begin(), inherited->entries_.end(),
          [&](const Entry& e) {
            return e.rule && (e.rule.get() == &rule || *e.rule == rule);
          });
      // A changed rule can use its template as identity only when it is unique
      // in both snapshots. Otherwise it could inherit a sibling rule's state.
      if (previous == inherited->entries_.end() &&
          std::count_if(inherited->entries_.begin(), inherited->entries_.end(),
                        [&](const Entry& e) { return e.owner == rule.name; }) ==
              1 &&
          std::count_if(program.annotation_rules->begin(),
                        program.annotation_rules->end(),
                        [&](const auto& candidate) {
                          return candidate.name == rule.name;
                        }) == 1) {
        previous =
            std::find_if(inherited->entries_.begin(), inherited->entries_.end(),
                         [&](const Entry& e) { return e.owner == rule.name; });
      }
      if (previous != inherited->entries_.end()) entry = *previous;
      entry.propagation = rule.propagation;
      if (!entry.identities ||
          !std::any_of(entry.identities->begin(), entry.identities->end(),
                       [&](const auto& identity) {
                         return std::find(rule.identities.begin(),
                                          rule.identities.end(),
                                          identity) != rule.identities.end();
                       }))
        entry.agent_pid = 0;
    }
    entry.rule = std::shared_ptr<const ProcessAnnotationRule>(
        program.annotation_rules, &rule);
    auto nearer = [&](pid_t candidate, pid_t current) {
      if (!candidate || candidate == current) return current;
      if (!current) return candidate;
      for (const Process* ancestor = &process; ancestor;
           ancestor = ancestor->parent_.get()) {
        if (ancestor->pid_.pid == candidate) return candidate;
        if (ancestor->pid_.pid == current) return current;
      }
      return current;
    };
    std::vector<ProcessAnnotationRule::Identity> executable_matches;
    pid_t annotation_source = 0;
    for (const auto& identity : rule.identities) {
      if (MatchesExecutable(identity, program))
        executable_matches.push_back(identity);
      if (identity.kind == ProcessAnnotationRule::Kind::kAnnotation &&
          !identity.value.empty()) {
        for (const auto& [_, annotation] : process.annotations_) {
          annotation->ForEachSourcePID(identity.value, [&](pid_t pid) {
            annotation_source = nearer(pid, annotation_source);
          });
        }
      }
    }
    pid_t source = nearer(annotation_source, entry.agent_pid);
    if (rule.identities.empty()) source = 0;
    if (source) {
      auto pid = program.agent_pids.find(rule.pid_env);
      bool pid_matches =
          rule.pid_env.empty() || (pid != program.agent_pids.end() &&
                                   pid->second == std::to_string(source));
      if (pid_matches) {
        if (auto name = Render(rule, program)) {
          entry.name = std::move(*name);
          entry.source_pid = process.pid_.pid;
        }
      }
    }
    if (!executable_matches.empty()) {
      entry.agent_pid = process.pid_.pid;
      entry.identities =
          std::make_shared<const std::vector<ProcessAnnotationRule::Identity>>(
              std::move(executable_matches));
    } else if (source && (source != entry.agent_pid || !entry.identities)) {
      entry.agent_pid = source;
      std::vector<ProcessAnnotationRule::Identity> matches;
      for (const auto& identity : rule.identities) {
        if (identity.kind != ProcessAnnotationRule::Kind::kAnnotation) continue;
        for (const auto& [_, annotation] : process.annotations_) {
          bool matched = false;
          annotation->ForEachSourcePID(
              identity.value, [&](pid_t pid) { matched |= pid == source; });
          if (matched) {
            matches.push_back(identity);
            break;
          }
        }
      }
      entry.identities =
          std::make_shared<const std::vector<ProcessAnnotationRule::Identity>>(
              std::move(matches));
    }
    if (entry.agent_pid || !entry.name.empty())
      entries.push_back(std::move(entry));
  }
  if (entries.empty() && !inherited) return nullptr;
  return std::make_shared<const ConfiguredAnnotator>(std::move(entries));
}

bool ConfiguredAnnotator::PropagatesWholly(bool across_exec) const {
  for (const auto& entry : entries_) {
    if (!entry.name.empty() && !Survives(entry.propagation, across_exec))
      return false;
  }
  return !entries_.empty();
}

std::shared_ptr<const Annotator> ConfiguredAnnotator::Propagate(
    bool across_exec) const {
  auto entries = entries_;
  for (auto& entry : entries) {
    if (!Survives(entry.propagation, across_exec)) entry.name.clear();
  }
  if (entries.empty()) return nullptr;
  return std::make_shared<const ConfiguredAnnotator>(std::move(entries));
}

bool ConfiguredAnnotator::Has(std::string_view name) const {
  return std::any_of(entries_.begin(), entries_.end(), [&](const Entry& entry) {
    return entry.name == name && !entry.name.empty();
  });
}

void ConfiguredAnnotator::ForEachSourcePID(
    std::string_view name, absl::FunctionRef<void(pid_t)> f) const {
  for (const auto& entry : entries_) {
    if (!entry.name.empty() && entry.name == name) f(entry.source_pid);
  }
}

void ConfiguredAnnotator::ForEachIndexedName(
    absl::FunctionRef<void(std::string_view)> f) const {
  for (const auto& entry : entries_)
    if (!entry.name.empty()) f(entry.name);
}

std::optional<::santa::telemetry::v1::Annotations> ConfiguredAnnotator::Proto()
    const {
  ::santa::telemetry::v1::Annotations proto;
  for (const auto& entry : entries_)
    if (!entry.name.empty()) proto.add_cel(entry.name);
  if (proto.cel_size() == 0) return std::nullopt;
  return proto;
}

void ConfiguredAnnotator::Scan(
    ProcessTree& tree,
    const std::shared_ptr<const std::vector<ProcessAnnotationRule>>& rules,
    absl::FunctionRef<bool(const Pid&, Program&)> read_inputs) {
  if (!rules || rules->empty()) return;
  std::vector<std::shared_ptr<const Process>> procs;
  tree.Iterate(
      [&](std::shared_ptr<const Process> p) { procs.push_back(std::move(p)); });
  auto matches = [&](const Process& p) {
    for (const auto& rule : *rules) {
      for (const auto& identity : rule.identities) {
        if (identity.kind == ProcessAnnotationRule::Kind::kAnnotation
                ? !identity.value.empty() &&
                      tree.HasAnnotation(p.pid_, identity.value)
                : MatchesExecutable(identity, *p.program_))
          return true;
      }
    }
    return false;
  };
  absl::flat_hash_set<const Process*> matched, live;
  absl::flat_hash_map<const Process*,
                      std::vector<std::shared_ptr<const Process>>>
      children;
  for (const auto& p : procs) {
    live.insert(p.get());
    if (matches(*p)) matched.insert(p.get());
    if (p->parent_) children[p->parent_.get()].push_back(p);
  }
  // Walk from the topmost matches, parents before children. A nested match is
  // marked by the same replay as a live exec.
  std::vector<std::shared_ptr<const Process>> queue;
  absl::flat_hash_set<const Process*> roots;
  for (const auto& p : procs) {
    if (!matched.contains(p.get())) continue;
    // The walk cannot pass a reaped ancestor, so stop at one.
    const Process* ancestor = p->parent_.get();
    while (ancestor && !matched.contains(ancestor))
      ancestor = live.contains(ancestor) ? ancestor->parent_.get() : nullptr;
    if (!ancestor) {
      queue.push_back(p);
      roots.insert(p.get());
    }
  }
  const std::type_index key(typeid(ConfiguredAnnotator));
  for (size_t i = 0; i < queue.size(); ++i) {
    const auto proc = queue[i];
    const bool exec = roots.contains(proc.get()) || !proc->parent_ ||
                      proc->program_ != proc->parent_->program_;
    std::shared_ptr<Program> program;
    if (exec) {
      program = std::make_shared<Program>(
          Program{.executable = proc->program_->executable,
                  .code_signing = proc->program_->code_signing,
                  .annotation_rules = rules});
      if (!read_inputs(proc->pid_, *program)) {
        // The subtree is skipped, but nested matches start their own walks.
        std::vector<const Process*> pending{proc.get()};
        while (!pending.empty()) {
          const Process* parent = pending.back();
          pending.pop_back();
          auto it = children.find(parent);
          if (it == children.end()) continue;
          for (const auto& child : it->second) {
            // A fork that did not exec belongs to the gone process.
            if (matched.contains(child.get()) &&
                child->program_ != child->parent_->program_) {
              queue.push_back(child);
              roots.insert(child.get());
            } else {
              pending.push_back(child.get());
            }
          }
        }
        continue;
      }
    }
    tree.UpdateAnnotation<ConfiguredAnnotator>(
        proc->pid_,
        [&](const ConfiguredAnnotator* current)
            -> std::shared_ptr<const ConfiguredAnnotator> {
          std::shared_ptr<const Annotator> next;
          if (proc->parent_) {
            auto it = proc->parent_->annotations_.find(key);
            if (it != proc->parent_->annotations_.end()) {
              // An exec'd process was forked first, so it takes both of the
              // live steps: a fork, then an exec.
              auto step = [](std::shared_ptr<const Annotator> a,
                             bool across_exec) {
                return !a || a->PropagatesWholly(across_exec)
                           ? a
                           : a->Propagate(across_exec);
              };
              next = step(it->second, /*across_exec=*/false);
              if (exec) next = step(std::move(next), /*across_exec=*/true);
            }
          }
          if (exec) {
            Process replay(proc->pid_, proc->effective_cred_, program,
                           proc->parent_);
            replay.annotations_ = proc->annotations_;
            if (next) {
              replay.annotations_.insert_or_assign(key, next);
            } else {
              replay.annotations_.erase(key);
            }
            next = ConfiguredAnnotator().AnnotateExecLocked(replay, replay);
          }
          std::vector<Entry> entries;
          if (next)
            entries = static_cast<const ConfiguredAnnotator&>(*next).entries_;
          if (!current) {
            return entries.empty()
                       ? nullptr
                       : std::make_shared<const ConfiguredAnnotator>(
                             std::move(entries));
          }
          // Rules can share a template, so each kept name takes a distinct
          // entry, by rule first and then by template.
          std::vector<bool> taken(entries.size());
          auto pick = [&](auto same) {
            for (size_t j = 0; j < entries.size(); ++j)
              if (!taken[j] && same(entries[j])) return j;
            return entries.size();
          };
          for (const auto& kept : current->entries_) {
            if (kept.name.empty()) continue;
            size_t j = pick([&](const Entry& e) {
              return e.rule && kept.rule && *e.rule == *kept.rule;
            });
            if (j == entries.size())
              j = pick([&](const Entry& e) { return e.owner == kept.owner; });
            if (j == entries.size()) {
              entries.push_back(kept);
              taken.push_back(true);
            } else {
              taken[j] = true;
              entries[j].name = kept.name;
              entries[j].source_pid = kept.source_pid;
            }
          }
          if (entries.empty()) return nullptr;
          return std::make_shared<const ConfiguredAnnotator>(
              std::move(entries));
        });
    if (auto it = children.find(proc.get()); it != children.end()) {
      queue.insert(queue.end(), it->second.begin(), it->second.end());
    }
  }
}

}  // namespace santa::santad::process_tree
