/// Copyright 2022 Google LLC
/// Copyright 2025 North Pole Security, Inc.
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

#ifndef SANTA_COMMON_FAA_WATCHITEMPOLICY_H
#define SANTA_COMMON_FAA_WATCHITEMPOLICY_H

#import <Foundation/Foundation.h>
#include <Kernel/kern/cs_blobs.h>

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "Source/common/CodeSigningIdentifierUtils.h"
#import "Source/common/Glob.h"
#import "Source/common/PrefixTree.h"
#import "Source/common/SNTError.h"
#import "Source/common/String.h"
#import "Source/common/Unit.h"
#include "absl/container/flat_hash_set.h"

namespace santa {

// Forward declarations
enum class WatchItemPathType;
enum class WatchItemRuleType;
struct DataWatchItemPolicy;
struct ProcessWatchItemPolicy;
struct WatchItemProcess;

template <typename T>
struct SharedPtrValueHash;
template <typename T>
struct SharedPtrValueEqual;

// Helper type aliases
using PairPathAndType = std::pair<std::string, WatchItemPathType>;
using SetPairPathAndType = absl::flat_hash_set<PairPathAndType>;
// Note: This is an ordered list, not a set, because process matching is
// first-match-wins. Entries parsed from `ProcessesWithOptions` are placed
// ahead of entries parsed from `Processes` so that the former take precedence.
using WatchItemProcessList = std::vector<WatchItemProcess>;
using SetSharedDataWatchItemPolicy = absl::flat_hash_set<std::shared_ptr<DataWatchItemPolicy>,
                                                         SharedPtrValueHash<DataWatchItemPolicy>,
                                                         SharedPtrValueEqual<DataWatchItemPolicy>>;
using SetSharedProcessWatchItemPolicy =
    absl::flat_hash_set<std::shared_ptr<ProcessWatchItemPolicy>,
                        SharedPtrValueHash<ProcessWatchItemPolicy>,
                        SharedPtrValueEqual<ProcessWatchItemPolicy>>;

enum class WatchItemPathType {
  kPrefix,
  kLiteral,
};

enum class WatchItemRuleType {
  kPathsWithAllowedProcesses,
  kPathsWithDeniedProcesses,
  kProcessesWithAllowedPaths,
  kProcessesWithDeniedPaths,
};

/// How a rule treats renaming or cloning a directory that contains one of its
/// paths, at any depth. Such an operation moves or copies the rule's paths
/// along with the directory. Has no effect on kProcessesWithAllowedPaths rules.
enum class WatchItemParentDirectoryProtection {
  // The operation is not evaluated against the rule.
  kDisabled,
  // The operation is evaluated against the rule, and a violation is logged
  // but not blocked.
  kAudit,
  // The operation is evaluated as if it accessed the rule's paths directly.
  kEnforce,
};

static constexpr WatchItemPathType kWatchItemPolicyDefaultPathType = WatchItemPathType::kLiteral;
static constexpr bool kWatchItemPolicyDefaultAllowReadAccess = false;
static constexpr bool kWatchItemPolicyDefaultAuditOnly = true;
static constexpr WatchItemRuleType kWatchItemPolicyDefaultRuleType =
    WatchItemRuleType::kPathsWithAllowedProcesses;
static constexpr bool kWatchItemPolicyDefaultEnableSilentMode = false;
static constexpr bool kWatchItemPolicyDefaultEnableSilentTTYMode = false;
static constexpr WatchItemParentDirectoryProtection
    kWatchItemPolicyDefaultParentDirectoryProtection = WatchItemParentDirectoryProtection::kAudit;

/// The outcome a `ProcessesWithOptions` entry states for itself, bypassing the
/// rule's `rule_type` and `audit_only` options. `kInherit` defers to the rule
/// entirely, which is the behavior of every process listed under `Processes`.
///
/// What the outcome applies to depends on what the entry describes:
///   - Under the `PathsWith*` rule types the entry describes the instigating
///     process, so the action is that process's verdict for the rule's paths.
///     This is how a process can be denied under a `PathsWithAllowedProcesses`
///     rule.
///   - Under the `ProcessesWith*` rule types the entry describes the watched
///     process, and the rule's path list decides each access. The action states
///     what happens when that process violates the rule, so it can e.g. put one
///     process of a `ProcessesWithAllowedPaths` rule into audit while the rest
///     stay enforcing. Accesses the rule permits are unaffected.
enum class WatchItemProcessAction {
  kInherit,
  kAllow,
  kAudit,
  kDeny,
};

static constexpr WatchItemProcessAction kWatchItemPolicyDefaultProcessAction =
    WatchItemProcessAction::kInherit;

/// The set of options a rule carries, and that a `ProcessesWithOptions` entry
/// can override. Overrides are merged against the rule's own options while
/// parsing the config, so every field always holds an effective value - both
/// here and on `WatchItemPolicyBase::options`.
struct WatchItemProcessOptions {
  WatchItemProcessAction action = kWatchItemPolicyDefaultProcessAction;
  bool allow_read_access = kWatchItemPolicyDefaultAllowReadAccess;
  bool silent = kWatchItemPolicyDefaultEnableSilentMode;
  bool silent_tty = kWatchItemPolicyDefaultEnableSilentTTYMode;
  std::optional<std::string> custom_message;
  std::optional<NSString*> event_detail_url;
  std::optional<NSString*> event_detail_text;

  bool operator==(const WatchItemProcessOptions& other) const {
    // Note: Matching WatchItemPolicyBase, custom_message, event_detail_url and
    // event_detail_text are not currently considered for equality purposes.
    return action == other.action && allow_read_access == other.allow_read_access &&
           silent == other.silent && silent_tty == other.silent_tty;
  }

  bool operator!=(const WatchItemProcessOptions& other) const { return !(*this == other); }
};

struct WatchItemProcess {
  static std::optional<WatchItemProcess> Create(NSString* bp, NSString* sid, NSString* tid,
                                                NSString* cdh, NSString* ch, bool pb,
                                                std::optional<WatchItemProcessOptions> opts,
                                                NSError** error) {
    // Ensure at least one attribute set
    if (!bp && !sid && !tid && !cdh && !ch && !pb) {
      [SNTError populateError:error withFormat:@"No valid attributes set in process dictionary"];
      return std::nullopt;
    }

    // Both PlatformBinary and TeamID cannot be set, unless the TID is "platform"
    if (pb && tid.length > 0 && ![[tid lowercaseString] isEqualToString:kPlatformTeamID]) {
      [SNTError populateError:error
                   withFormat:@"Both PlatformBinary and TeamID attributes cannot be set"];
      return std::nullopt;
    }

    // If a SigningID is supplied, and neither TeamID nor PlatformBinary
    // are specified, attempt to extract the TID from the SID value.
    if (sid.length > 0 && (!pb && tid.length == 0)) {
      // Expected format "TID:SID". Lengh of TID is 10 (or the hardcoded
      // value "platform"). We require 2 extra characters for a colon and
      // a SID of at least length 1.
      if (sid.length > (kTeamIDLength + 1) && [sid characterAtIndex:kTeamIDLength] == ':') {
        tid = [sid substringToIndex:kTeamIDLength];
        sid = [sid substringFromIndex:kTeamIDLength + 1];
      } else if (sid.length > kPlatformTeamID.length + 1 &&
                 [sid characterAtIndex:kPlatformTeamID.length] == ':' &&
                 [[sid lowercaseString] hasPrefix:kPlatformTeamID]) {
        tid = [sid substringToIndex:kPlatformTeamID.length];
        sid = [sid substringFromIndex:kPlatformTeamID.length + 1];
      } else {
        // If an SID is specified but no TID/PB is specified, it is an
        // error if the TID cannot be extracted.
        [SNTError populateError:error
                     withFormat:@"A SigningID attribute was specified, but no TeamID was provided"];
        return std::nullopt;
      }
    }

    if ([[tid lowercaseString] isEqualToString:@"platform"]) {
      tid = nil;
      pb = true;
    }

    std::string sid_str = NSStringToUTF8String(sid ?: @"");
    size_t wildcard_pos = sid_str.find('*');

    return WatchItemProcess(NSStringToUTF8String(bp ?: @""), std::move(sid_str),
                            NSStringToUTF8String(tid ?: @""), HexStringToBuf(cdh),
                            NSStringToUTF8String(ch ?: @""), pb, wildcard_pos, std::move(opts));
  }

#ifdef DEBUG
  // This interface is intended to only be used by tests
  WatchItemProcess(std::string bp, std::string sid, std::string tid, std::vector<uint8_t> cdh,
                   std::string ch, bool pb,
                   std::optional<WatchItemProcessOptions> opts = std::nullopt)
      : binary_path(bp),
        signing_id(sid),
        team_id(tid),
        cdhash(std::move(cdh)),
        certificate_sha256(ch),
        platform_binary(pb),
        options(std::move(opts)) {
    signing_id_wildcard_pos = signing_id.find('*');
  }
#endif

  bool operator==(const WatchItemProcess& other) const {
    return binary_path == other.binary_path && signing_id == other.signing_id &&
           team_id == other.team_id && cdhash == other.cdhash &&
           certificate_sha256 == other.certificate_sha256 &&
           platform_binary == other.platform_binary && options == other.options;
  }

  bool operator!=(const WatchItemProcess& other) const { return !(*this == other); }

#ifdef DEBUG
  /// This interface should only be used for testing
  void UnsafeUpdateSigningId(std::string new_signing_id) {
    const std::string& ref_sid = signing_id;
    const_cast<std::string&>(ref_sid) = new_signing_id;
    signing_id_wildcard_pos = signing_id.find('*');
  }
#endif

  std::string binary_path;
  const std::string signing_id;
  std::string team_id;
  std::vector<uint8_t> cdhash;
  std::string certificate_sha256;
  bool platform_binary;
  size_t signing_id_wildcard_pos;
  // Only set for entries parsed from the `ProcessesWithOptions` key. Entries
  // from `Processes` have no overrides and defer entirely to the rule.
  std::optional<WatchItemProcessOptions> options;

 private:
  // This object is intended to be created via the factory method
  WatchItemProcess(std::string bp, std::string sid, std::string tid, std::vector<uint8_t> cdh,
                   std::string ch, bool pb, size_t wc, std::optional<WatchItemProcessOptions> opts)
      : binary_path(bp),
        signing_id(sid),
        team_id(tid),
        cdhash(std::move(cdh)),
        certificate_sha256(ch),
        platform_binary(pb),
        signing_id_wildcard_pos(wc),
        options(std::move(opts)) {}
};

struct WatchItemPolicyBase {
  WatchItemPolicyBase(
      std::string_view n, std::string_view v, bool ao = kWatchItemPolicyDefaultAuditOnly,
      WatchItemRuleType rt = kWatchItemPolicyDefaultRuleType, WatchItemProcessOptions opts = {},
      WatchItemProcessList procs = {}, int64_t rid = 0,
      WatchItemParentDirectoryProtection pdp = kWatchItemPolicyDefaultParentDirectoryProtection)
      : name(n),
        version(v),
        audit_only(ao),
        rule_type(rt),
        parent_directory_protection(pdp),
        options(std::move(opts)),
        processes(std::move(procs)),
        rule_id(rid) {
    for (const WatchItemProcess& process : processes) {
      if (process.options && process.options->allow_read_access != options.allow_read_access) {
        has_read_access_override = true;
        break;
      }
    }
  }

  virtual ~WatchItemPolicyBase() = default;

  virtual bool operator==(const WatchItemPolicyBase& other) const {
    // Note: WatchItemProcessOptions::operator== does not consider custom_message,
    // event_detail_url or event_detail_text.
    return name == other.name && version == other.version && audit_only == other.audit_only &&
           rule_type == other.rule_type &&
           parent_directory_protection == other.parent_directory_protection &&
           options == other.options && processes == other.processes;
  }

  virtual bool operator!=(const WatchItemPolicyBase& other) const { return !(*this == other); }

  template <typename H>
  friend H AbslHashValue(H h, const WatchItemPolicyBase& p) {
    return H::combine(std::move(h), p.name);
  }

  std::string name;
  std::string version;  // WIP - No current way to control via config
  // Note: audit_only, rule_type and parent_directory_protection are
  // deliberately not part of `options` - they are the things a per-process
  // entry cannot override. WatchItemProcessAction exists to state an outcome
  // in place of the first two.
  bool audit_only;
  WatchItemRuleType rule_type;
  WatchItemParentDirectoryProtection parent_directory_protection;
  // The rule's own options, used for any event where the matched process had no
  // overrides of its own. `action` is always kInherit here.
  WatchItemProcessOptions options;
  WatchItemProcessList processes;
  int64_t rule_id;
  // True when some configured process sets a different AllowReadAccess than the
  // rule. Discovering such an override is the only reason the process match has
  // to be computed before a read-only access can be answered, so when this is
  // false FAAPolicyProcessor::ApplyPolicy can skip the match entirely and
  // short-circuit on the rule's own value. Derived from `options` and
  // `processes` by the constructor; neither is mutated afterwards.
  bool has_read_access_override = false;
};

// Returns the path to watch for one glob expansion of a rule path. A trailing
// slash restricts glob expansion to directories, but Endpoint Security reports a
// directory without one, so a literal drops it after expansion. A prefix keeps
// it, since "/a/" and "/a" match different sets. A path ending in "//" is one
// the parser kept because it has no safe rewrite, so it is left alone rather
// than stripped, which could turn "//" into a live rule on "/".
inline std::string WatchPathForMatch(std::string match, WatchItemPathType path_type) {
  if (path_type == WatchItemPathType::kLiteral && match.size() > 1 && match.back() == '/' &&
      match[match.size() - 2] != '/') {
    match.pop_back();
  }
  return match;
}

// Returns each ancestor directory of `path`, shortest first, excluding "/". A
// trailing slash marks the path itself as a directory, so it is included.
// A path the parser kept because it has no safe rewrite (a "." or ".."
// component, or only slashes) matches no event, so it has no ancestors: they
// could be real directories the rule never names.
inline std::vector<std::string> AncestorDirectories(std::string_view path) {
  std::string bounded = std::string(path) + "/";
  if (path.find("//") != std::string_view::npos || bounded.find("/./") != std::string::npos ||
      bounded.find("/../") != std::string::npos) {
    return {};
  }

  std::vector<std::string> ancestors;
  for (size_t i = path.find('/', 1); i != std::string_view::npos; i = path.find('/', i + 1)) {
    ancestors.emplace_back(path.substr(0, i));
  }
  return ancestors;
}

struct DataWatchItemPolicy : public WatchItemPolicyBase {
  DataWatchItemPolicy(
      std::string_view n, std::string_view v, std::string_view p,
      WatchItemPathType pt = kWatchItemPolicyDefaultPathType,
      bool ao = kWatchItemPolicyDefaultAuditOnly,
      WatchItemRuleType rt = kWatchItemPolicyDefaultRuleType, WatchItemProcessOptions opts = {},
      WatchItemProcessList procs = {}, int64_t rid = 0,
      WatchItemParentDirectoryProtection pdp = kWatchItemPolicyDefaultParentDirectoryProtection)
      : WatchItemPolicyBase(n, v, ao, rt, std::move(opts), std::move(procs), rid, pdp),
        path(p),
        path_type(pt) {}

  bool operator==(const WatchItemPolicyBase& other) const override {
    const DataWatchItemPolicy* otherPolicy = dynamic_cast<const DataWatchItemPolicy*>(&other);
    if (!otherPolicy) {
      return false;
    }

    // Now compare base and derived class attributes
    return WatchItemPolicyBase::operator==(*otherPolicy) && path_type == otherPolicy->path_type &&
           path == otherPolicy->path;
  }

  bool operator!=(const WatchItemPolicyBase& other) const override { return !(*this == other); }

  // Every path of a rule is an item of its own with the rule's name, so the path
  // is part of the hash. With the name alone, all paths of a rule would collide.
  template <typename H>
  friend H AbslHashValue(H h, const DataWatchItemPolicy& p) {
    return H::combine(std::move(h), p.name, p.path, p.path_type);
  }

  std::string path;
  WatchItemPathType path_type;
};

struct ProcessWatchItemPolicy : public WatchItemPolicyBase {
  ProcessWatchItemPolicy(
      std::string_view n, std::string_view v, SetPairPathAndType pt,
      bool ao = kWatchItemPolicyDefaultAuditOnly,
      WatchItemRuleType rt = kWatchItemPolicyDefaultRuleType, WatchItemProcessOptions opts = {},
      WatchItemProcessList procs = {}, int64_t rid = 0,
      WatchItemParentDirectoryProtection pdp = kWatchItemPolicyDefaultParentDirectoryProtection)
      : WatchItemPolicyBase(n, v, ao, rt, std::move(opts), std::move(procs), rid, pdp),
        path_type_pairs(std::move(pt)),
        tree(std::make_unique<santa::PrefixTree<santa::Unit>>()) {
    // Build tree
    for (const auto& pt_pair : path_type_pairs) {
      std::vector<std::string> matches = FindMatches(@(pt_pair.first.c_str()));

      for (const std::string& expanded : matches) {
        const std::string match = WatchPathForMatch(expanded, pt_pair.second);
        if (pt_pair.second == WatchItemPathType::kPrefix) {
          tree->InsertPrefix(match.c_str(), santa::Unit{});
        } else {
          tree->InsertLiteral(match.c_str(), santa::Unit{});
        }

        if (parent_directory_protection != WatchItemParentDirectoryProtection::kDisabled) {
          for (std::string& dir : AncestorDirectories(match)) {
            ancestor_dirs.insert(std::move(dir));
          }
        }
      }
    }
  }

  bool operator==(const WatchItemPolicyBase& other) const override {
    const ProcessWatchItemPolicy* otherPolicy = dynamic_cast<const ProcessWatchItemPolicy*>(&other);
    if (!otherPolicy) {
      return false;
    }

    // Now compare base and derived class attributes
    return WatchItemPolicyBase::operator==(*otherPolicy) &&
           path_type_pairs == otherPolicy->path_type_pairs;
  }

  bool operator!=(const WatchItemPolicyBase& other) const override { return !(*this == other); }

  enum class TargetMatch {
    kNone,
    kDirect,
    kAncestor,
  };

  // Returns how an operation on `path` is covered by this policy's paths.
  // When the operation moves or clones a directory tree, ancestor directories
  // of those paths are covered too, but only for ProcessesWithDeniedPaths. For
  // ProcessesWithAllowedPaths, covering an ancestor would allow its whole tree.
  TargetMatch MatchesTarget(std::string_view path, bool directory_tree_op) const {
    // Note: Paths vended by Message::PathTarget are null-terminated.
    if (tree->Contains(path.data())) {
      return TargetMatch::kDirect;
    }
    if (directory_tree_op && rule_type == WatchItemRuleType::kProcessesWithDeniedPaths &&
        ancestor_dirs.contains(path)) {
      return TargetMatch::kAncestor;
    }
    return TargetMatch::kNone;
  }

  SetPairPathAndType path_type_pairs;
  std::unique_ptr<santa::PrefixTree<Unit>> tree;
  // Empty when parent_directory_protection is kDisabled.
  absl::flat_hash_set<std::string> ancestor_dirs;
};

// Hash and equality call operators for values of shared_ptr types
template <typename T>
struct SharedPtrValueHash {
  std::size_t operator()(const std::shared_ptr<T>& ptr) const { return absl::Hash<T>()(*ptr); }
};

template <typename T>
struct SharedPtrValueEqual {
  bool operator()(const std::shared_ptr<T>& a, const std::shared_ptr<T>& b) const {
    // Handle null pointer cases
    if (!a && !b) return true;
    if (!a || !b) return false;

    // Compare the actual Items contents
    return *a == *b;
  }
};

}  // namespace santa

#endif  // SANTA_COMMON_FAA_WATCHITEMPOLICY_H
