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

#include "Source/common/processtree/SNTEndpointSecurityAdapter.h"

#include <CommonCrypto/CommonDigest.h>
#include <EndpointSecurity/EndpointSecurity.h>
#import <Foundation/Foundation.h>
#include <Kernel/kern/cs_blobs.h>
#include <bsm/libbsm.h>

#include <algorithm>
#include <atomic>
#include <memory>
#include <mutex>
#include <optional>
#include <string_view>
#include <vector>

#import "Source/common/SNTConfigurator.h"
#import "Source/common/SNTLogging.h"
#import "Source/common/SNTProcessAnnotator.h"

#include "Source/common/String.h"
#include "Source/common/es/EndpointSecurityAPI.h"
#include "Source/common/es/Message.h"
#include "Source/common/processtree/annotations/configured.h"
#include "Source/common/processtree/process_tree.h"
#include "Source/common/processtree/process_tree_macos.h"
#include "absl/status/statusor.h"

using santa::EndpointSecurityAPI;
using santa::Message;

namespace santa::santad::process_tree {
namespace {

struct AnnotationInputs {
  std::shared_ptr<const std::vector<ProcessAnnotationRule>> rules;
  std::vector<std::string> env_names;
  std::vector<std::string> pid_names;
};

// Accessed only through the std::atomic_*_explicit shared_ptr functions.
std::shared_ptr<const AnnotationInputs> published_inputs;

std::shared_ptr<const AnnotationInputs> PublishedInputs() {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  return std::atomic_load_explicit(&published_inputs, std::memory_order_acquire);
#pragma clang diagnostic pop
}

std::shared_ptr<const AnnotationInputs> BuildAnnotationInputs(
    NSArray<SNTProcessAnnotator*>* values) {
  if (values.count == 0) return nullptr;
  size_t unknown_identities = 0;
  auto inputs = std::make_shared<AnnotationInputs>();
  auto rules = std::make_shared<std::vector<ProcessAnnotationRule>>();
  for (SNTProcessAnnotator* value in values) {
    ProcessAnnotationRule rule;
    rule.name = NSStringToUTF8String(value.name);
    rule.propagation = value.propagation;
    rule.pid_env = NSStringToUTF8String(value.pidEnv ?: @"");
    if (!rule.pid_env.empty()) inputs->pid_names.push_back(rule.pid_env);
    for (NSDictionary<NSNumber*, NSString*>* identity in value.identities) {
      for (NSNumber* kind in identity) {
        if (!santa::IsKnownProcessAnnotatorIdentityKind(kind.longLongValue)) {
          ++unknown_identities;
          continue;
        }
        rule.identities.push_back({static_cast<ProcessAnnotationRule::Kind>(kind.intValue),
                                   NSStringToUTF8String(identity[kind])});
      }
    }
    for (NSString* key in value.decorators) {
      std::string env = NSStringToUTF8String(value.decorators[key]);
      inputs->env_names.push_back(env);
      rule.decorators.push_back({NSStringToUTF8String(key), std::move(env)});
    }
    std::sort(rule.identities.begin(), rule.identities.end(), [](const auto& a, const auto& b) {
      return a.kind == b.kind ? a.value < b.value : a.kind < b.kind;
    });
    std::sort(rule.decorators.begin(), rule.decorators.end(), [](const auto& a, const auto& b) {
      return a.key == b.key ? a.env < b.env : a.key < b.key;
    });
    rules->push_back(std::move(rule));
  }
  if (unknown_identities) {
    LOGW(@"Process annotators skipped %zu unknown identities", unknown_identities);
  }
  inputs->rules = std::move(rules);
  return inputs;
}

bool Contains(const std::vector<std::string>& names, std::string_view name) {
  return std::find(names.begin(), names.end(), name) != names.end();
}

// Keeps a "NAME=value" entry in program only if a rule names NAME. Returns
// false if the value is over the cap.
bool KeepAnnotationEnv(const AnnotationInputs& inputs, std::string_view env, Program& program) {
  size_t separator = env.find('=');
  if (separator == std::string_view::npos) return true;
  std::string_view name = env.substr(0, separator);
  bool decorator = Contains(inputs.env_names, name);
  bool pid = Contains(inputs.pid_names, name);
  if (!decorator && !pid) return true;
  std::string_view value = env.substr(separator + 1);
  if (value.size() > ConfiguredAnnotator::kMaxValueBytes) return false;
  if (decorator) program.environment.emplace(name, value);
  if (pid) program.agent_pids.emplace(name, value);
  return true;
}

void WarnOversized(size_t dropped) {
  if (!dropped) return;
  static std::once_flag warned;
  std::call_once(warned, [dropped] {
    LOGW(@"Process annotators dropped %zu oversized environment values", dropped);
  });
}

void ReadAnnotationInputs(const std::shared_ptr<const AnnotationInputs>& inputs, const Message& msg,
                          Program& program) {
  if (!inputs) return;
  program.annotation_rules = inputs->rules;
  if (inputs->env_names.empty() && inputs->pid_names.empty()) return;
  size_t dropped = 0;
  auto esapi = msg.ESAPI();
  const uint32_t count = esapi->ExecEnvCount(&msg->event.exec);
  for (uint32_t i = 0; i < count; ++i) {
    dropped += !KeepAnnotationEnv(
        *inputs, StringTokenToStringView(esapi->ExecEnv(&msg->event.exec, i)), program);
  }
  WarnOversized(dropped);
}

}  // namespace

void InformFromESEvent(ProcessTree& tree, const Message& msg) {
  struct Pid event_pid = PidFromAuditToken(msg->process->audit_token);

  switch (msg->event_type) {
    case ES_EVENT_TYPE_AUTH_EXEC:
    case ES_EVENT_TYPE_NOTIFY_EXEC: {
      const es_process_t* target = msg->event.exec.target;
      struct Pid target_pid = PidFromAuditToken(target->audit_token);

      // One reader lock: learn whether this exact exec was already recorded and,
      // if not, fetch the execing process. The same exec is delivered to every
      // tree-aware client (and to the Authorizer as both AUTH_EXEC and
      // NOTIFY_EXEC); building the arg list and Program below is the expensive
      // part, so skip it for a duplicate delivery. HandleExec re-checks under
      // the write lock, so a racing novel exec is never dropped.
      auto [proc, already_seen] = tree.GetExecActor(msg->mach_time, event_pid, target_pid);
      if (already_seen) {
        break;
      }
      if (!proc) {
        return;
      }

      std::shared_ptr<EndpointSecurityAPI> esapi = msg.ESAPI();
      uint32_t arg_count = esapi->ExecArgCount(&msg->event.exec);
      std::vector<std::string> args;
      args.reserve(arg_count);
      for (uint32_t i = 0; i < arg_count; i++) {
        es_string_token_t arg = esapi->ExecArg(&msg->event.exec, i);
        args.push_back(StringTokenToString(arg));
      }

      es_string_token_t executable = target->executable->path;

      // Extract code signing info from the target process. cdhash is stored as
      // raw bytes; it is hex-encoded lazily where it is consumed (CEL).
      CodeSigningInfo cs_info{
          .cdhash =
              std::string(reinterpret_cast<const char*>(target->cdhash), sizeof(target->cdhash)),
          .is_platform_binary = target->is_platform_binary,
      };

      // Only add TeamID and SigningID if production-signed.
      if ((target->codesigning_flags & CS_ADHOC) == 0) {
        cs_info.team_id = StringTokenToString(target->team_id);
        cs_info.signing_id = StringTokenToString(target->signing_id);
      }

      Program program{.executable = StringTokenToString(executable),
                      .arguments = std::move(args),
                      .code_signing = std::move(cs_info)};
      ReadAnnotationInputs(PublishedInputs(), msg, program);
      tree.HandleExec(msg->mach_time, **proc, target_pid, std::move(program),
                      (struct Cred){
                          .uid = audit_token_to_euid(target->audit_token),
                          .gid = audit_token_to_egid(target->audit_token),
                      });
      break;
    }
    case ES_EVENT_TYPE_NOTIFY_FORK: {
      auto proc = tree.Get(event_pid);
      if (!proc) {
        return;
      }
      tree.HandleFork(msg->mach_time, *proc, PidFromAuditToken(msg->event.fork.child->audit_token));
      break;
    }
    case ES_EVENT_TYPE_NOTIFY_EXIT: {
      auto proc = tree.Get(event_pid);
      if (!proc) {
        return;
      }
      tree.HandleExit(msg->mach_time, **proc);
      break;
    }
    default: return;
  }
}

void PublishProcessAnnotators(NSArray<SNTProcessAnnotator*>* annotators) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  std::atomic_store_explicit(&published_inputs, BuildAnnotationInputs(annotators),
                             std::memory_order_release);
#pragma clang diagnostic pop
}

dispatch_block_t MakeProcessAnnotationScanCallback(SNTConfigurator* configurator,
                                                   dispatch_queue_t queue, dispatch_block_t scan) {
  __block NSData* last_scanned_hash;
  return ^{
    dispatch_async(queue, ^{
      // One read feeds the hash, the publish and the scan. The serial queue orders the
      // publishes, so the last one is the newest stored list.
      NSData* data = configurator.processAnnotatorsData;
      unsigned char digest[CC_SHA256_DIGEST_LENGTH];
      CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
      NSData* hash = [NSData dataWithBytes:digest length:sizeof(digest)];
      if ([hash isEqualToData:last_scanned_hash]) return;
      PublishProcessAnnotators([SNTProcessAnnotator deserializeArray:data]);
      scan();
      last_scanned_hash = hash;
    });
  };
}

void ScanProcessAnnotations(ProcessTree& tree) {
  auto inputs = PublishedInputs();
  if (!inputs) return;
  size_t dropped = 0;
  ConfiguredAnnotator::Scan(tree, inputs->rules, [&](const Pid& pid, Program& program) {
    return ProcessEnvironmentForPID(
        pid, [&](std::string_view env) { dropped += !KeepAnnotationEnv(*inputs, env, program); });
  });
  WarnOversized(dropped);
}

}  // namespace santa::santad::process_tree
