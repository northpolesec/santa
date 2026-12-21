/// Copyright 2015-2022 Google Inc. All rights reserved.
/// Copyright 2024 North Pole Security, Inc.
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

#import "Source/santad/SNTExecutionController.h"

#import <Foundation/Foundation.h>

#include <bsm/libbsm.h>
#include <libproc.h>
#include <mach/machine.h>
#include <sys/param.h>
#include <utmpx.h>

#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "Source/common/AccountLookup.h"
#include "Source/common/BranchPrediction.h"
#include "Source/common/CodeSigningIdentifierUtils.h"
#import "Source/common/MOLCodesignChecker.h"
#include "Source/common/PrefixTree.h"
#import "Source/common/SNTBlockMessage.h"
#import "Source/common/SNTCachedDecision.h"
#import "Source/common/SNTCommonEnums.h"
#import "Source/common/SNTConfigState.h"
#import "Source/common/SNTConfigurator.h"
#import "Source/common/SNTFileInfo.h"
#import "Source/common/SNTLogging.h"
#import "Source/common/SNTMetricSet.h"
#import "Source/common/SNTRule.h"
#import "Source/common/SNTStoredExecutionEvent.h"
#include "Source/common/SantaCache.h"
#include "Source/common/SantaVnode.h"
#import "Source/common/SigningIDHelpers.h"
#include "Source/common/String.h"
#include "Source/common/SystemResources.h"
#include "Source/common/Unit.h"
#include "Source/common/es/EndpointSecurityAPI.h"
#include "Source/common/processtree/annotations/cel.h"
#include "Source/common/processtree/process.h"
#include "Source/common/processtree/process_tree.h"
#include "Source/common/processtree/process_tree_macos.h"
#include "Source/santad/CELActivation.h"
#import "Source/santad/DataLayer/SNTEventTable.h"
#import "Source/santad/DataLayer/SNTRuleTable.h"
#import "Source/santad/SNTBelievableClock.h"
#import "Source/santad/SNTDecisionCache.h"
#import "Source/santad/SNTNotificationQueue.h"
#import "Source/santad/SNTSyncdQueue.h"
#import "Source/santad/SNTTimedRuleKills.h"
#include "absl/synchronization/mutex.h"
#include "absl/time/clock.h"
#include "absl/time/time.h"

using santa::Message;
using santa::PrefixTree;
using santa::ProcessControl;
using santa::TTYWriter;
using santa::Unit;

static const size_t kMaxAllowedPathLength = MAXPATHLEN - 1;  // -1 to account for null terminator

// Only a binary born this recently is held for a transitive rule: compiler
// output is brand new, and this is generous relative to a build's final link.
static const time_t kTransitiveHoldMaxFileAgeSeconds = 60;

@interface SNTExecutionController ()
@property SNTEventTable* eventTable;
@property SNTNotificationQueue* notifierQueue;
@property SNTPolicyProcessor* policyProcessor;
@property(readwrite) SNTRuleTable* ruleTable;
@property SNTSyncdQueue* syncdQueue;
@property SNTTimedRuleKills* timedRuleKills;
@property SNTMetricCounter* events;
@property SNTMetricCounter* unverifiedExecutions;
@property SNTMetricCounter* transitiveRuleHolds;
@property santa::ProcessControlBlock processControlBlock;

@property dispatch_queue_t eventQueue;
@end

// Convert a block decision to the corresponding allow decision, preserving the rule type.
//
// The result is not merely a label: the caller assigns it to cd.decision and the action is
// formulated from (SNTEventStateAllow & cd.decision), so mapping a state to an allow here
// authorizes the execution.
// The name of an authorization method, as it appears in decisionExtra (and so
// in the telemetry `explain` field).
static NSString* AuthorizationMethodName(SNTAuthorizationMethod method) {
  switch (method) {
    case SNTAuthorizationMethodSecurityKey: return @"Security Key";
    case SNTAuthorizationMethodPresence: return @"Presence";
    // Spelled without a space for continuity with the telemetry Santa emitted
    // before any other method existed.
    case SNTAuthorizationMethodTouchID: break;
  }
  return @"TouchID";
}

static NSString* DecisionExtra(SNTAuthorizationMethod method, NSString* outcome) {
  return [NSString stringWithFormat:@"%@ %@", AuthorizationMethodName(method), outcome];
}

// A cooldown approval: the content hash, the slice that ran (as in AuthResultKey),
// and the authorization method.
struct AuthApprovalKey {
  std::string sha256;
  cpu_type_t cputype = 0;
  cpu_subtype_t cpusubtype = 0;
  SNTAuthorizationMethod method = SNTAuthorizationMethodTouchID;

  bool operator==(const AuthApprovalKey& rhs) const {
    return sha256 == rhs.sha256 && cputype == rhs.cputype && cpusubtype == rhs.cpusubtype &&
           method == rhs.method;
  }

  template <typename H>
  friend H AbslHashValue(H h, const AuthApprovalKey& k) {
    return H::combine(std::move(h), k.sha256, k.cputype, k.cpusubtype, k.method);
  }
};

static AuthApprovalKey AuthApprovalKeyFor(SNTCachedDecision* cd, const es_event_exec_t& exec) {
  return {
      .sha256 = santa::NSStringToUTF8String(cd.sha256),
      .cputype = exec.image_cputype,
      // Capability bits are dropped, as in AuthResultKey.
      .cpusubtype = static_cast<cpu_subtype_t>(exec.image_cpusubtype & ~CPU_SUBTYPE_MASK),
      .method = cd.authorizationMethod,
  };
}

static SNTEventState BlockToAllowDecision(SNTEventState blockDecision) {
  switch (blockDecision) {
    case SNTEventStateBlockUnknown: return SNTEventStateAllowUnknown;
    case SNTEventStateBlockBinary: return SNTEventStateAllowBinary;
    case SNTEventStateBlockCertificate: return SNTEventStateAllowCertificate;
    case SNTEventStateBlockScope: return SNTEventStateAllowScope;
    case SNTEventStateBlockTeamID: return SNTEventStateAllowTeamID;
    case SNTEventStateBlockSigningID: return SNTEventStateAllowSigningID;
    case SNTEventStateBlockCDHash: return SNTEventStateAllowCDHash;
    case SNTEventStateBlockCELFallback: return SNTEventStateAllowCELFallback;
    case SNTEventStateBlockLongPath: return SNTEventStateAllowUnknown;  // No direct equivalent
    default:
      // No allow counterpart, so do not invent one: returning the block state unchanged
      // leaves the SNTEventStateAllow bit clear and denies.
      return blockDecision;
  }
}

// Returns true if two processes execute the same binary.
//   * Strict: when both are CdhashStrictlyEnforced the kernel-reported cdhash is
//     authoritative (the kernel guarantees it binds to executed content).
//   * Otherwise: prefer a SHA-256 comparison when both hashes are known. Santa
//     computes a SHA-256 when authorizing each exec; the target's is `bSHA256`
//     (cd.sha256) and the source's is read back from SNTDecisionCache by the
//     caller. SHA-256 binds to content, which is stronger than (dev, ino)
//     against inode reuse. Fall back to (dev, ino) when a hash is unavailable.
static bool SameBinary(const es_process_t* a, NSString* aSHA256, const es_process_t* b,
                       NSString* bSHA256) {
  if (santa::CdhashStrictlyEnforced(a->codesigning_flags) &&
      santa::CdhashStrictlyEnforced(b->codesigning_flags)) {
    return memcmp(a->cdhash, b->cdhash, CS_CDHASH_LEN) == 0;
  }
  if (aSHA256.length > 0 && bSHA256.length > 0) {
    return [aSHA256 isEqualToString:bSHA256];
  }
  return a->executable->stat.st_dev == b->executable->stat.st_dev &&
         a->executable->stat.st_ino == b->executable->stat.st_ino;
}

@implementation SNTExecutionController {
  LogExecutionBlock _logger;
  std::shared_ptr<TTYWriter> _ttyWriter;
  std::unique_ptr<SantaCache<std::pair<pid_t, int>, bool>> _procSignalCache;
  std::shared_ptr<santa::PendingExecCoordinator> _pendingExecCoordinator;

  // Cooldown approvals: key -> approval time (nanoseconds since boot).
  std::unique_ptr<SantaCache<AuthApprovalKey, uint64_t>> _authApprovalCache;

  std::shared_ptr<santa::santad::process_tree::ProcessTree> _processTree;
  std::shared_ptr<santa::SandboxExpectations> _sandboxExpectations;

  // Set of (pid, pidversion) of processes Santa authorized as sandboxed seatbelt
  // processes. Because the OS sandbox is irreversible, membership implies the
  // process is still sandboxed; it is used to relax the seatbelt requirement
  // when such a process re-execs the same binary. Keyed like _procSignalCache;
  // stale entries from exited processes are harmless because (pid, pidversion)
  // is globally unique and never recurs.
  std::unique_ptr<SantaCache<std::pair<pid_t, int>, bool>> _sandboxedSeatbeltProcs;

  // The evaluation time every CEL activation this controller builds is given,
  // which is what policy_for_range() judges its windows against.
  std::function<absl::Time()> _celNow;
}

#pragma mark Initializers

- (instancetype)
         initWithRuleTable:(SNTRuleTable*)ruleTable
                eventTable:(SNTEventTable*)eventTable
             notifierQueue:(SNTNotificationQueue*)notifierQueue
                syncdQueue:(SNTSyncdQueue*)syncdQueue
                    logger:(LogExecutionBlock)logger
                 ttyWriter:(std::shared_ptr<TTYWriter>)ttyWriter
           policyProcessor:(SNTPolicyProcessor*)policyProcessor
       processControlBlock:(santa::ProcessControlBlock)processControlBlock
               processTree:(std::shared_ptr<santa::santad::process_tree::ProcessTree>)processTree
       sandboxExpectations:(std::shared_ptr<santa::SandboxExpectations>)sandboxExpectations
            timedRuleKills:(SNTTimedRuleKills*)timedRuleKills
           believableClock:(SNTBelievableClock*)believableClock
    pendingExecCoordinator:(std::shared_ptr<santa::PendingExecCoordinator>)pendingExecCoordinator {
  self = [super init];
  if (self) {
    _ruleTable = ruleTable;
    _eventTable = eventTable;
    _notifierQueue = notifierQueue;
    _syncdQueue = syncdQueue;
    _logger = logger;
    _ttyWriter = std::move(ttyWriter);
    _policyProcessor = policyProcessor;
    _procSignalCache = std::make_unique<SantaCache<std::pair<pid_t, int>, bool>>(100000);
    _authApprovalCache = std::make_unique<SantaCache<AuthApprovalKey, uint64_t>>(100);
    _sandboxedSeatbeltProcs = std::make_unique<SantaCache<std::pair<pid_t, int>, bool>>(100000);
    _processControlBlock = processControlBlock;
    _processTree = std::move(processTree);
    _sandboxExpectations = std::move(sandboxExpectations);
    _timedRuleKills = timedRuleKills;
    _pendingExecCoordinator = std::move(pendingExecCoordinator);

    // Built once: a time window must be judged against the believable clock, or
    // a system clock moved backwards would re-open one that has closed.
    if (believableClock) {
      _celNow = [believableClock] {
        return absl::UnixEpoch() + absl::Seconds([believableClock now].timeIntervalSince1970);
      };
    } else {
      // Only tests reach this; the daemon always has a clock.
      LOGE(@"No believable clock: CEL time windows will be evaluated against the system clock, "
           @"which a clock change can move");
      _celNow = absl::Now;
    }

    _eventQueue =
        dispatch_queue_create("com.northpolesec.santa.daemon.event_upload", DISPATCH_QUEUE_SERIAL);

    // This establishes the XPC connection between libsecurity and syspolicyd.
    // Not doing this causes a deadlock as establishing this link goes through xpcproxy.
    (void)[[MOLCodesignChecker alloc] initWithSelf];

    SNTMetricSet* metricSet = [SNTMetricSet sharedInstance];
    _events = [metricSet counterWithName:@"/santa/events"
                              fieldNames:@[ @"action_response" ]
                                helpText:@"Events processed by Santa per response"];
    _unverifiedExecutions =
        [metricSet counterWithName:@"/santa/unverified_executions"
                        fieldNames:@[ @"reason", @"decision" ]
                          helpText:@"Executions Santa could not confirm are of the file it "
                                   @"evaluated, per reason and decision"];
    _transitiveRuleHolds =
        [metricSet counterWithName:@"/santa/transitive_rule_holds"
                        fieldNames:@[ @"result" ]
                          helpText:@"Executions held waiting for a transitive rule, per result"];
  }
  return self;
}

- (void)applyAnnotationsForDecision:(SNTCachedDecision*)cd process:(audit_token_t)token {
  if (!_processTree) return;
  for (const auto& annotation : cd.pendingAnnotations) {
    AddCELAnnotation(
        *_processTree, santa::santad::process_tree::PidFromAuditToken(token), annotation.name,
        {.fork = annotation.fork, .exec = annotation.exec, .session = annotation.session});
  }
}

/// Records the kill this decision carries, if any, for the process `token` names.
/// Called only from the paths where the execution actually proceeds.
- (void)recordTimedRuleKillForDecision:(SNTCachedDecision*)cd process:(audit_token_t)token {
  if (!cd.timedRuleKillDeadline) {
    return;
  }
  [self.timedRuleKills recordKillForDecision:cd process:token];
}

// Counts every execution exactly once in /santa/events, by its decision. An
// unconfirmed identity is not a decision: it is counted separately, by
// unverifiedReason, which is nil when the identity was confirmed.
- (void)incrementEventCounters:(SNTEventState)eventType
              unverifiedReason:(const NSString*)unverifiedReason {
  if (unverifiedReason) {
    [_unverifiedExecutions incrementForFieldValues:@[
      (NSString*)unverifiedReason, (eventType & SNTEventStateAllow) ? @"Allow" : @"Block"
    ]];
  }

  const NSString* eventTypeStr;

  switch (eventType) {
    case SNTEventStateBlockBinary: eventTypeStr = kBlockBinary; break;
    case SNTEventStateAllowBinary: eventTypeStr = kAllowBinary; break;
    case SNTEventStateAllowLocalBinary: eventTypeStr = kAllowLocalBinary; break;
    case SNTEventStateBlockCertificate: eventTypeStr = kBlockCertificate; break;
    case SNTEventStateAllowCertificate: eventTypeStr = kAllowCertificate; break;
    case SNTEventStateBlockTeamID: eventTypeStr = kBlockTeamID; break;
    case SNTEventStateAllowTeamID: eventTypeStr = kAllowTeamID; break;
    case SNTEventStateBlockSigningID: eventTypeStr = kBlockSigningID; break;
    case SNTEventStateAllowSigningID: eventTypeStr = kAllowSigningID; break;
    case SNTEventStateBlockCDHash: eventTypeStr = kBlockCDHash; break;
    case SNTEventStateAllowCDHash: eventTypeStr = kAllowCDHash; break;
    case SNTEventStateBlockScope: eventTypeStr = kBlockScope; break;
    case SNTEventStateAllowScope: eventTypeStr = kAllowScope; break;
    case SNTEventStateBlockUnknown: eventTypeStr = kBlockUnknown; break;
    case SNTEventStateAllowUnknown: eventTypeStr = kAllowUnknown; break;
    case SNTEventStateAllowCompilerBinary: eventTypeStr = kAllowCompilerBinary; break;
    case SNTEventStateAllowCompilerCDHash: eventTypeStr = kAllowCompilerCDHash; break;
    case SNTEventStateAllowCompilerSigningID: eventTypeStr = kAllowCompilerSigningID; break;
    case SNTEventStateAllowCompilerCELFallback: eventTypeStr = kAllowCompilerCELFallback; break;
    case SNTEventStateAllowTransitive: eventTypeStr = kAllowTransitive; break;
    case SNTEventStateBlockLongPath: eventTypeStr = kBlockLongPath; break;
    case SNTEventStateBlockCELFallback: eventTypeStr = kBlockCELFallback; break;
    case SNTEventStateBlockBinaryMismatch: eventTypeStr = kBlockBinaryMismatch; break;
    case SNTEventStateAllowCELFallback: eventTypeStr = kAllowCELFallback; break;
    case SNTEventStateAllowPlatform: eventTypeStr = kAllowPlatform; break;
    default: eventTypeStr = kUnknownEventState; break;
  }

  [_events incrementForFieldValues:@[ (NSString*)eventTypeStr ]];
}

#pragma mark Binary Validation

- (bool)synchronousShouldProcessExecEvent:(const Message&)esMsg {
  if (unlikely(esMsg->event_type != ES_EVENT_TYPE_AUTH_EXEC)) {
    LOGE(@"Attempt to validate unhandled event. Event type: %d", esMsg->event_type);
    [NSException
         raise:@"Invalid event type"
        format:@"synchronousShouldProcessExecEvent: Unexpected event type: %d", esMsg->event_type];
  }

  const es_process_t* targetProc = esMsg->event.exec.target;

  if (targetProc->executable->path.length > kMaxAllowedPathLength ||
      targetProc->executable->path_truncated) {
    // Store a SNTCachedDecision so that this event gets properly logged
    SNTCachedDecision* cd =
        [[SNTCachedDecision alloc] initWithEndpointSecurityFile:targetProc->executable];
    cd.decision = SNTEventStateBlockLongPath;
    cd.customMsg = [NSString stringWithFormat:@"Path exceeded max length for processing (%zu)",
                                              targetProc->executable->path.length];

    if (targetProc->team_id.data) {
      cd.teamID = [NSString stringWithUTF8String:targetProc->team_id.data];
    }

    // TODO(mlw): We should be able to grab signing info to have more-enriched log messages in the
    // future. The code to do this should probably be abstracted from the SNTPolicyProcessor.

    [[SNTDecisionCache sharedCache] cacheDecision:cd];

    return NO;
  }

  // An SNTCachedDecision will be created later on during full processing
  return YES;
}

// Returns YES if `instigator` is, or descends via fork/exec from, a process
// Santa authorized as a sandboxed seatbelt process. The OS sandbox is inherited
// by all descendants, so a process that forked — possibly several times, e.g.
// the classic double-fork daemonization — from a recorded sandboxed seatbelt
// process is itself sandboxed even though its own (pid, pidversion) was never
// recorded. The process tree's parent chain is held by shared_ptr, so the
// ancestry remains walkable even after intermediate ancestors exit.
- (BOOL)isSandboxedSeatbeltDescendant:(const es_process_t*)instigator {
  // Fast path / fallback when the process tree is unavailable: the instigator
  // itself was recorded (a direct self-exec with no intervening fork).
  if (_sandboxedSeatbeltProcs->get(
          std::make_pair(audit_token_to_pid(instigator->audit_token),
                         audit_token_to_pidversion(instigator->audit_token)))) {
    return YES;
  }

  if (!_processTree) {
    return NO;
  }

  auto proc = _processTree->Get(santa::santad::process_tree::Pid{
      .pid = audit_token_to_pid(instigator->audit_token),
      .pidversion = (uint64_t)audit_token_to_pidversion(instigator->audit_token)});
  if (!proc) {
    return NO;
  }

  // RootSlice walks from the process up to the root (it includes the process
  // itself as the first element).
  for (const auto& ancestor : _processTree->RootSlice(*proc)) {
    if (_sandboxedSeatbeltProcs->get(
            std::make_pair(ancestor->pid_.pid, (int)ancestor->pid_.pidversion))) {
      return YES;
    }
  }
  return NO;
}

// Returns YES if `instigator` is executing the same binary as `target`. For
// strictly cdhash-enforced binaries the cdhash is authoritative, so the
// (relatively expensive) source-hash lookup is skipped. Otherwise the SHA-256
// Santa computed for the instigator's image is read back from SNTDecisionCache
// and compared against the target's. A recorded hash whose identity was never
// confirmed is skipped: it describes a different file.
- (BOOL)isSameBinaryAsInstigator:(const es_process_t*)instigator
                          target:(const es_process_t*)target
                    targetSHA256:(NSString*)targetSHA256 {
  if (santa::CdhashStrictlyEnforced(instigator->codesigning_flags)) {
    return SameBinary(instigator, nil, target, targetSHA256);
  }

  SNTCachedDecision* instigatorCd = [[SNTDecisionCache sharedCache]
      cachedDecisionForVnode:SantaVnode::VnodeForFile(instigator->executable)];
  // Not fail-closed: SameBinary does not reject a nil hash, it falls back to the
  // kernel-reported identity of both processes.
  NSString* instigatorSHA256 = instigatorCd.identityMismatched ? nil : instigatorCd.sha256;
  return SameBinary(instigator, instigatorSHA256, target, targetSHA256);
}

- (void)forgetSandboxedSeatbeltProc:(const audit_token_t&)token {
  _sandboxedSeatbeltProcs->remove(
      std::make_pair(audit_token_to_pid(token), audit_token_to_pidversion(token)));
}

// Whether the file on disk presents the same signed identity the kernel reported
// for the image it loaded.
//
// Only a qualified identity counts: a signing identifier alone is chosen freely
// by whoever signed, so it must be qualified by a team identifier or platform
// status -- the same form Santa treats as an identity everywhere else.
//
// An absent value on any side is never a match. CS_SIGNED and CS_VALID are set
// for signatures carrying no team identifier, so the presence checks below are
// not implied by the flags check.
static BOOL SignedIdentityMatchesReported(const es_process_t* targetProc,
                                          MOLCodesignChecker* csInfo) {
  if (!(targetProc->codesigning_flags & CS_SIGNED) || !(targetProc->codesigning_flags & CS_VALID)) {
    return NO;
  }

  if (targetProc->signing_id.length == 0 || csInfo.signingID.length == 0 ||
      santa::StringTokenToStringView(targetProc->signing_id) !=
          santa::NSStringToUTF8StringView(csInfo.signingID)) {
    return NO;
  }

  if (targetProc->team_id.length > 0 && csInfo.teamID.length > 0) {
    return santa::StringTokenToStringView(targetProc->team_id) ==
           santa::NSStringToUTF8StringView(csInfo.teamID);
  }

  // Reached by system code carrying no team identifier. Live, not vestigial:
  // cryptex-resident binaries are system protected but sit on the Preboot
  // device, which SNTFileInfo's zero-syscall path excludes.
  return targetProc->is_platform_binary && csInfo.platformBinary;
}

// Report and Ignore let an unconfirmed execution proceed, not allow: rule evaluation runs
// against the on-disk content, or failClosed decides when nothing was read. SEATBELT
// targets are denied regardless; see the cd.seatbeltRequired block.
static BOOL ExecutableIntegrityPolicyAllowsMismatch(SNTExecutableIntegrityPolicy policy) {
  return policy == SNTExecutableIntegrityPolicyReport ||
         policy == SNTExecutableIntegrityPolicyIgnore;
}

// Whether an execution's event is written to the event table. Report adds one
// clause: an unconfirmed read stores its event even when it was allowed, so the
// condition stays measurable where the upload settings would suppress it.
static BOOL ShouldStoreEventForDecision(SNTCachedDecision* cd, SNTConfigurator* config,
                                        SNTConfigState* configState) {
  return config.enableAllEventUpload ||
         (cd.decision == SNTEventStateAllowUnknown && !config.disableUnknownEventUpload) ||
         cd.auditReturn || (cd.decision & SNTEventStateAllow) == 0 ||
         (configState.executableIntegrityPolicy == SNTExecutableIntegrityPolicyReport &&
          cd.identityMismatched);
}

// Suppresses the block UI for an execution the kernel will kill for code
// signature invalidity: the exec cannot succeed no matter what Santa decides,
// and the user would otherwise blame Santa for a kill it didn't cause. The
// policy still applies and the block is still logged and uploaded.
static void SuppressBlockUIIfKernelWillKill(SNTCachedDecision* cd, const es_process_t* targetProc,
                                            cpu_type_t imageCPUType) {
  if (!santa::KernelWillKillForCodeSigning(targetProc->codesigning_flags, imageCPUType) ||
      (cd.decision & SNTEventStateAllow) != 0) {
    return;
  }

  cd.silentBlockGUI = YES;
  cd.silentBlockTTY = YES;
  cd.holdAndAsk = NO;
  NSString* extra = @"Kernel will kill the process for code signature invalidity; "
                    @"suppressing block UI";
  cd.decisionExtra =
      cd.decisionExtra ? [NSString stringWithFormat:@"%@; %@", cd.decisionExtra, extra] : extra;
  LOGW(@"Denying %@ but suppressing block UI: the kernel will kill this process for code "
       @"signature invalidity (codesigning_flags=0x%x). The exec would have failed regardless of "
       @"Santa's decision.",
       santa::StringTokenToNSString(targetProc->executable->path), targetProc->codesigning_flags);
}

// Returns YES when the decision grants compiler status
static BOOL DecisionIsCompiler(SNTEventState decision) {
  return decision == SNTEventStateAllowCompilerBinary ||
         decision == SNTEventStateAllowCompilerSigningID ||
         decision == SNTEventStateAllowCompilerCDHash ||
         decision == SNTEventStateAllowCompilerCELFallback;
}

// How long to hold this execution waiting for a transitive rule, or 0 not to
// hold it. A compiler's output gets its rule when the compiler's NOTIFY_CLOSE,
// NOTIFY_RENAME, or NOTIFY_CLONE is processed, which can be after the output is
// executed. Only a fresh binary blocked because no rule matched, while a
// compiler is active, is held. The hold decides only when the block takes
// effect: the execution resumes only once a rule allows exactly the content
// evaluated here.
- (uint32_t)transitiveRuleHoldMillisecondsForDecision:(SNTCachedDecision*)cd
                                           targetProc:(const es_process_t*)targetProc {
  // A hold waits for a rule naming the content evaluated here, so only an
  // execution whose identity was confirmed is held.
  if (cd.decision != SNTEventStateBlockUnknown || cd.holdAndAsk || cd.identityMismatched ||
      cd.sha256.length == 0 || !_pendingExecCoordinator ||
      !_pendingExecCoordinator->CompilerActiveRecently()) {
    return 0;
  }

  time_t born = targetProc->executable->stat.st_birthtimespec.tv_sec;
  time_t now = time(NULL);
  if (born == 0 || now < born || now - born > kTransitiveHoldMaxFileAgeSeconds) {
    return 0;
  }

  SNTConfigurator* config = [SNTConfigurator configurator];
  return config.enableTransitiveRules ? config.compilerTransitiveWaitMilliseconds : 0;
}

- (void)validateExecEvent:(const Message&)esMsg
           cachedDecision:(SNTCachedDecision*)existingDecision
               postAction:(bool (^)(SNTAction, SNTCachedDecision*))postAction {
  if (unlikely(esMsg->event_type != ES_EVENT_TYPE_AUTH_EXEC)) {
    // Programming error. Bail.
    LOGE(@"Attempt to validate non-EXEC event. Event type: %d", esMsg->event_type);
    [NSException
         raise:@"Invalid event type"
        format:@"validateExecEvent:postAction: Unexpected event type: %d", esMsg->event_type];
  }

  SNTConfigurator* config = [SNTConfigurator configurator];
  SNTConfigState* configState = [[SNTConfigState alloc] initWithConfig:config];

  const es_process_t* targetProc = esMsg->event.exec.target;

  // A carried-over decision is reused to skip recomputing identity. If that
  // identity was never confirmed, it cannot stand in for this execution's.
  // Cleared unconditionally, not just when this execution is itself
  // unconfirmed: the restrictions on the evaluation that produced these values
  // do not travel with them.
  if (unlikely(existingDecision.identityMismatched)) {
    existingDecision = nil;
  }

  // Get info about the file. If we can't get this info, respond appropriately and log an error.
  NSError* fileInfoError;
  SNTFileInfo* binInfo = [[SNTFileInfo alloc] initWithEndpointSecurityFile:targetProc->executable
                                                                     error:&fileInfoError];
  if (unlikely(!binInfo)) {
    // Nothing was read that a rule could match: either the file could not be
    // read, or SNTFileInfo confirmed a mismatch before giving up. The integrity
    // policy may deny outright; otherwise failClosed decides, as for any unknown.
    BOOL identityMismatch = fileInfoError.code == SNTErrorCodeIdentityMismatch;
    BOOL policyDenies =
        !ExecutableIntegrityPolicyAllowsMismatch(configState.executableIntegrityPolicy);

    SNTCachedDecision* cd = [self unverifiedIdentityDecisionForProcess:targetProc
                                                           configState:configState];
    if (!policyDenies) {
      cd.decision = configState.failClosed ? SNTEventStateBlockUnknown : SNTEventStateAllowUnknown;
    }
    if (!identityMismatch) {
      cd.decisionExtra = @"Executable could not be read";
    }
    BOOL allowed = (cd.decision & SNTEventStateAllow) != 0;

    NSString* path = @(targetProc->executable->path.data);
    NSString* reason = identityMismatch
                           ? [NSString stringWithFormat:@"Failed to confirm identity of %@", path]
                           : [NSString stringWithFormat:@"Failed to read file %@: %@", path,
                                                        fileInfoError.localizedDescription];
    if (allowed) {
      LOGW(@"%@ but allowing action", reason);
    } else {
      LOGE(@"%@ and denying action", reason);
    }
    // Never cached and never held: the disposition came from policy, not a
    // rule, and a read that fails once must not govern a later exec of the vnode.
    [self respondAndReportTerminalDecision:cd
                                    action:allowed ? SNTActionRespondAllowNoCache
                                                   : SNTActionRespondDenyOnce
                          unverifiedReason:identityMismatch ? kUnverifiedChangedUnevaluable
                                                            : kUnverifiedUnreadable
                                   binInfo:nil
                                targetProc:targetProc
                                     esMsg:esMsg
                               configState:configState
                                postAction:postAction];
    return;
  }

  // The stat the event carried did not describe the file that was opened, so
  // every content-derived value below describes a different file. Evaluation still
  // proceeds when the file on disk presents the signing vendor the kernel reported
  // (the vendor match), keeping it within a vendor an administrator has already made
  // a policy statement about.
  BOOL identityMismatched = binInfo.identityVerification == SNTFileInfoIdentityMismatch;
  BOOL identityVendorMatched = NO;
  if (unlikely(identityMismatched)) {
    MOLCodesignChecker* csInfo = [binInfo codesignCheckerWithError:NULL];
    identityVendorMatched = SignedIdentityMatchesReported(targetProc, csInfo);
    if (!identityVendorMatched &&
        !ExecutableIntegrityPolicyAllowsMismatch(configState.executableIntegrityPolicy)) {
      // The effective integrity policy decides. Enforce denies because the file
      // that would be evaluated is not the one that ran. Monitor mode caps the
      // effective policy at Report, so this deny never fires there.
      SNTCachedDecision* cd = [self unverifiedIdentityDecisionForProcess:targetProc
                                                             configState:configState];
      [self respondAndReportTerminalDecision:cd
                                      action:SNTActionRespondDenyOnce
                            unverifiedReason:kUnverifiedChanged
                                     binInfo:binInfo
                                  targetProc:targetProc
                                       esMsg:esMsg
                                 configState:configState
                                  postAction:postAction];
      return;
    }
    // A previous evaluation's identity describes a different file.
    existingDecision = nil;
  }
  const NSString* unverifiedReason = !identityMismatched     ? nil
                                     : identityVendorMatched ? kUnverifiedVendorMatched
                                                             : kUnverifiedChanged;

  // TODO(markowsky): Maybe add a metric here for how many large executables we're seeing.
  // if (binInfo.fileSize > SomeUpperLimit) ...

  // CEL sees the identity rules are matched on: the kernel's, under the same
  // CS_SIGNED and CS_VALID gate. Content-derived values come from the file, or
  // from a cached decision's pre-computed signing metadata, which avoids
  // expensive codesign verification.
  //
  // Built when called rather than here: a critical system binary is decided
  // before any rule or CEL evaluation, and that decision must not depend on
  // static code validation. The policy processor validates the file before it
  // calls this, and SNTFileInfo caches the result, so the call adds none. The
  // block captures esMsg by reference and must not outlive this method.
  ActivationCallbackBlock activationBlock =
      ^std::unique_ptr<::google::api::expr::runtime::BaseActivation>(bool useV2) {
    BOOL kernelSigned =
        (targetProc->codesigning_flags & CS_SIGNED) && (targetProc->codesigning_flags & CS_VALID);
    NSString* signingID = kernelSigned ? santa::StringTokenToNSString(targetProc->signing_id) : nil;
    NSString* teamID = kernelSigned ? santa::StringTokenToNSString(targetProc->team_id) : nil;
    if (existingDecision) {
      return santa::CreateCELActivationBlock(
          esMsg, signingID, teamID, targetProc->is_platform_binary, existingDecision.signingTime,
          existingDecision.secureSigningTime, existingDecision.rawEntitlements, self->_processTree,
          self->_celNow)(useV2);
    } else {
      // The file's content-derived values are withheld only when CEL would pair
      // them with a kernel identity they may not belong to. Without one, they give
      // CEL nothing an ad hoc signature couldn't.
      BOOL withholdContent = identityMismatched && !identityVendorMatched &&
                             (teamID || targetProc->is_platform_binary);
      MOLCodesignChecker* csInfo = withholdContent ? nil : [binInfo codesignCheckerWithError:NULL];
      return santa::CreateCELActivationBlock(
          esMsg, signingID, teamID, targetProc->is_platform_binary, csInfo.signingTime,
          csInfo.secureSigningTime, csInfo.entitlements, self->_processTree, self->_celNow)(useV2);
    }
  };

  SNTCachedDecision* cd = [self.policyProcessor decisionForFileInfo:binInfo
                                                      targetProcess:targetProc
                                                       imageCPUType:esMsg->event.exec.image_cputype
                                                        configState:configState
                                                 activationCallback:activationBlock
                                                     cachedDecision:existingDecision];

  cd.codesigningFlags = targetProc->codesigning_flags;
  cd.vnodeId = SantaVnode::VnodeForFile(targetProc->executable);

  if (unlikely(identityMismatched)) {
    cd.identityMismatched = YES;
    cd.identityVendorMatched = identityVendorMatched;
    // The evaluation ran against a file that was matched to the event by
    // signing vendor at best, so its result applies to this invocation alone.
    cd.cacheable = NO;
    // Compiler status is a statement about a specific file, so it cannot follow
    // from an evaluation of a different one. Clearing the bits matters:
    // cacheable = NO alone still yields a compiler action at the mapping below.
    if (DecisionIsCompiler(cd.decision)) {
      switch (cd.decision) {
        case SNTEventStateAllowCompilerBinary: cd.decision = SNTEventStateAllowBinary; break;
        case SNTEventStateAllowCompilerSigningID: cd.decision = SNTEventStateAllowSigningID; break;
        case SNTEventStateAllowCompilerCDHash: cd.decision = SNTEventStateAllowCDHash; break;
        case SNTEventStateAllowCompilerCELFallback:
          cd.decision = SNTEventStateAllowCELFallback;
          break;
        default: break;
      }
    }
    NSString* extra = identityVendorMatched
                          ? @"Executable identity confirmed by signing vendor only"
                          : @"Executable identity could not be confirmed";
    cd.decisionExtra =
        cd.decisionExtra ? [NSString stringWithFormat:@"%@; %@", cd.decisionExtra, extra] : extra;
  }

  // Seatbelt expectation check: the sandboxed exec is authorized iff
  // santactl pre-registered an expectation for the caller's audit token,
  // and the expectation matches the exec target under one of two modes:
  //   * Strict (CS_VALID & (CS_HARD|CS_KILL)): the kernel refuses or kills
  //     on any page-hash mismatch (verified against XNU cs_invalid_page),
  //     so cdhash is a strong binding to executed content.
  //   * Fallback: the kernel does not enforce page integrity, so binary
  //     identity is verified via (dev, ino, sha256). `(dev, ino)` binds
  //     the exec'd vnode to the inode santactl pinned; sha256 binds
  //     content at santad's read time to santactl's hash. This matches
  //     Santa's posture for every other rule state (see SNTPolicyProcessor).
  // No expectation -> deny, unless the transitive self-exec relaxation below
  // applies.
  //
  // Transitive sandbox relaxation: the OS sandbox is transitive and
  // irreversible, so a process Santa already authorized as a sandboxed seatbelt
  // process (recorded in _sandboxedSeatbeltProcs) — or any process that forked
  // from it, possibly several times (e.g. double-fork daemonization), and is
  // still running that same binary's image — stays under the profile originally
  // applied for that binary. Such a re-exec carries no expectation (santactl is
  // not involved), so relax the requirement for it. Scope is limited to a
  // same-binary self-exec by a sandboxed descendant: a different
  // seatbelt-required binary would inherit an unrelated profile and must still
  // go through santactl. Membership can only be seeded by first passing the
  // expectation check, so this introduces no new trust boundary. See
  // -isSandboxedSeatbeltDescendant: for the fork-aware ancestry walk.
  //
  // Cache safety: flipping the decision here must not let a later exec of
  // the same vnode be auto-allowed without re-checking its expectation.
  // SNTPolicyProcessor sets cd.cacheable=NO for every SEATBELT rule hit,
  // so the action below becomes SNTActionRespondAllowNoCache rather than
  // SNTActionRespondAllow.
  if (cd.seatbeltRequired) {
    // A profile is registered for a specific file, so an unconfirmed read cannot satisfy it:
    // the fallback comparison below uses the on-disk hash. Checked here, not in the identity
    // gate above, because seatbeltRequired is known only after rule evaluation.
    if (unlikely(identityMismatched)) {
      cd.decision = SNTEventStateBlockBinaryMismatch;
      cd.cacheable = NO;
      NSString* extra = @"Sandbox profile requires a confirmed executable identity";
      cd.decisionExtra =
          cd.decisionExtra ? [NSString stringWithFormat:@"%@; %@", cd.decisionExtra, extra] : extra;
      [self respondAndReportTerminalDecision:cd
                                      action:SNTActionRespondDenyOnce
                            unverifiedReason:unverifiedReason
                                     binInfo:binInfo
                                  targetProc:targetProc
                                       esMsg:esMsg
                                 configState:configState
                                  postAction:postAction];
      return;
    }

    auto maybeExp = _sandboxExpectations->Consume(esMsg->process->audit_token);
    bool authorized = false;

    if (maybeExp) {
      if (santa::CdhashStrictlyEnforced(targetProc->codesigning_flags)) {
        authorized = memcmp(maybeExp->cdhash.data(), targetProc->cdhash, CS_CDHASH_LEN) == 0;
      } else {
        authorized = maybeExp->dev == targetProc->executable->stat.st_dev &&
                     maybeExp->ino == targetProc->executable->stat.st_ino && cd.sha256.length > 0 &&
                     !maybeExp->sha256.empty() &&
                     santa::NSStringToUTF8String(cd.sha256) == maybeExp->sha256;
      }

      if (!authorized) {
        // Intentionally opaque: distinguishing which specific check failed
        // would give an attacker a tuning signal.
        cd.decisionExtra = @"Seatbelt expectation verification failed";
      }
    } else if ([self isSandboxedSeatbeltDescendant:esMsg->process] &&
               [self isSameBinaryAsInstigator:esMsg->process
                                       target:targetProc
                                 targetSHA256:cd.sha256]) {
      authorized = true;
      cd.decisionExtra = @"Seatbelt requirement relaxed: sandboxed self-exec";
    } else {
      cd.decisionExtra = @"Binary requires seatbelt sandbox but no expectation was registered";
    }

    if (authorized) {
      cd.decision = BlockToAllowDecision(cd.decision);
      // Record the now-sandboxed target so it may later re-exec itself. Covers
      // both the expectation path (santactl -> binary) and the relaxed path.
      _sandboxedSeatbeltProcs->set(
          std::make_pair(audit_token_to_pid(targetProc->audit_token),
                         audit_token_to_pidversion(targetProc->audit_token)),
          true);
    }
  }

  SuppressBlockUIIfKernelWillKill(cd, targetProc, esMsg->event.exec.image_cputype);

  // Non-cacheable denials must re-evaluate live state on the next exec.
  // A seatbelt denial also cannot outlive its one-shot expectation.
  SNTAction action = (SNTEventStateAllow & cd.decision)
                         ? (cd.cacheable ? SNTActionRespondAllow : SNTActionRespondAllowNoCache)
                     : (cd.seatbeltRequired || !cd.cacheable) ? SNTActionRespondDenyOnce
                                                              : SNTActionRespondDeny;

  // Marked before the decision is first cached, so that no reader of the cache
  // sees a held execution unmarked.
  uint32_t transitiveHoldMs = [self transitiveRuleHoldMillisecondsForDecision:cd
                                                                   targetProc:targetProc];
  cd.heldForTransitiveRule = transitiveHoldMs > 0;

  // Save decision details for logging the execution later.  For transitive rules, we also use
  // the shasum stored in the decision details to update the rule's timestamp whenever an
  // ACTION_NOTIFY_EXEC message related to the transitive rule is received.
  [[SNTDecisionCache sharedCache] cacheDecision:cd];

  // Upgrade the action to a compiler action when appropriate, because we want the
  // kernel to track this information in its decision cache. A compiler decision is
  // always already an allow, so this only ever refines an allow.
  //
  // Cacheability must survive the upgrade. A compiler decision from a non-cacheable
  // evaluation, such as a CEL rule that read argv or the environment, authorizes
  // only this invocation. Caching it as a terminal entry would let a later
  // execution of the same vnode inherit both the allow and the compiler status
  // without re-evaluating the rule.
  if (DecisionIsCompiler(cd.decision)) {
    action = cd.cacheable ? SNTActionRespondAllowCompiler : SNTActionRespondAllowCompilerNoCache;
  }

  const audit_token_t newProcToken = targetProc->audit_token;
  pid_t newProcPid = audit_token_to_pid(newProcToken);
  BOOL stoppedProc = false;
  std::pair<pid_t, int> pidAndVersion =
      std::make_pair(newProcPid, audit_token_to_pidversion(targetProc->audit_token));

  // Check the authorization approval cache (only when a cooldown is set). Skipped for an
  // unconfirmed read: a hit converts this exec to an allow, but the key is the hash of the
  // file read, not the loaded image. The reply block below records an approval only
  // under approvalKey, so the write is skipped wherever this lookup is.
  std::optional<AuthApprovalKey> approvalKey;
  if (cd.holdAndAsk && cd.sha256 && !cd.identityMismatched && cd.authCooldownMinutes != nil) {
    uint64_t cooldownMinutes = [cd.authCooldownMinutes unsignedLongLongValue];
    if (cooldownMinutes > 0) {
      approvalKey = AuthApprovalKeyFor(cd, esMsg->event.exec);
      uint64_t cachedTimestamp = _authApprovalCache->get(*approvalKey);
      if (cachedTimestamp > 0) {
        uint64_t expiryTime = cachedTimestamp + (cooldownMinutes * 60 * NSEC_PER_SEC);
        if (GetCurrentUptime() < expiryTime) {
          // Cache hit - skip the authorization prompt
          cd.holdAndAsk = NO;
          cd.decisionExtra = DecisionExtra(cd.authorizationMethod, @"Cached");
          cd.decision = BlockToAllowDecision(cd.decision);
          action = (cd.cacheable ? SNTActionRespondAllow : SNTActionRespondAllowNoCache);
          // Update the cached decision with the new state
          [[SNTDecisionCache sharedCache] cacheDecision:cd];
        }
      }
    }
  }

  // Only allow a user in standalone mode to override a block if an
  // explicit block rule is not set when using a sync service.
  if (cd.holdAndAsk) {
    // In standalone mode we want hold off on making a decision until the user has had a chance to
    // approve. ES won't let us do this, we'd hit the response deadline. Instead, we suspend the
    // new process to stop the binary from executing but we respond to ES with an allow decision.
    // If the user authorizes execution we resume the process. Any attempts to resume the paused
    // binary outside of the auth flow will be blocked.
    _procSignalCache->set(pidAndVersion, true);
    stoppedProc = self.processControlBlock(newProcToken, ProcessControl::Suspend);
    postAction(SNTActionRespondHold, cd);
  } else if (cd.heldForTransitiveRule && [self holdForTransitiveRule:cd
                                                           timeoutMs:transitiveHoldMs
                                                             binInfo:binInfo
                                                               esMsg:esMsg
                                                         configState:configState
                                                          postAction:postAction]) {
    // The hold's resolution responds, counts, logs, and reports the execution.
    return;
  } else {
    // Publish before the auth reply lets the target fork or exec.
    if (ACTION_IS_ALLOW(action)) {
      [self applyAnnotationsForDecision:cd process:targetProc->audit_token];
    } else {
      cd.pendingAnnotations = {};
    }
    postAction(action, cd);

    // Only recorded for an execution that proceeds: an in-window policy that
    // blocks records nothing, and a held exec records it from the reply below.
    if (ACTION_IS_ALLOW(action)) {
      [self recordTimedRuleKillForDecision:cd process:targetProc->audit_token];
    }
  }

  // Increment metric counters
  [self incrementEventCounters:cd.decision unverifiedReason:unverifiedReason];

  // Log to database if necessary.
  if (ShouldStoreEventForDecision(cd, config, configState)) {
    SNTStoredExecutionEvent* se = [self storedExecutionEventForDecision:cd
                                                                binInfo:binInfo
                                                             targetProc:targetProc
                                                                  esMsg:esMsg
                                                                    pid:newProcPid];
    // Only store events if there is a sync server configured.
    if (config.syncBaseURL) {
      dispatch_async(_eventQueue, ^{
        [self.eventTable addStoredEvent:se];
      });
    }

    // If binary was blocked, do the needful
    if (!ACTION_IS_ALLOW(action)) {
      NotificationReplyBlock replyBlock = nil;

      // holdAndAsk (TouchID) is never combined with a silent block, so its reply
      // block is built unconditionally here and only fires via the GUI below.
      if (cd.holdAndAsk) {
        // Copy the esMsg to ensure that when the passed-in ref goes away
        // we're still holding a valid Message object inside the replyBlock.
        __block Message esMsgCopy(esMsg);
        replyBlock = ^(BOOL authenticated) {
          LOGD(@"User responded to block event for %@ with authenticated: %d", se.filePath,
               authenticated);
          // The window closed while the prompt was up: its kill is already due,
          // so the process never runs.
          BOOL allowed = authenticated;
          if (authenticated && cd.timedRuleKillDeadline) {
            NSDate* now =
                [NSDate dateWithTimeIntervalSince1970:absl::ToDoubleSeconds(self->_celNow() -
                                                                            absl::UnixEpoch())];
            allowed = [cd.timedRuleKillDeadline compare:now] == NSOrderedDescending;
          }
          if (allowed) {
            if (cd.decisionClientMode == SNTClientModeStandalone &&
                cd.decision == SNTEventStateBlockUnknown) {
              // Create a rule for the binary that was allowed by the user in
              // standalone mode and notify the sync service.
              [self createRuleForStandaloneModeEvent:se];
            }

            // Update decision to reflect that it was allowed via TouchID,
            // preserving the rule type (e.g., BlockSigningID -> AllowSigningID)
            cd.decision = BlockToAllowDecision(cd.decision);
            cd.decisionExtra = DecisionExtra(cd.authorizationMethod, @"Approved");

            // Cache the approval so subsequent executions within the cooldown period
            // don't require re-authorization.
            if (approvalKey) {
              self->_authApprovalCache->set(*approvalKey, GetCurrentUptime());
            }

            if (stoppedProc) {
              _ttyWriter->Write(targetProc, @"Authorized, allowing execution\n---\n\n");
            }

            // Allow the binary to begin running. A hold that could not stop the
            // process already killed it.
            if (stoppedProc) {
              [self applyAnnotationsForDecision:cd process:targetProc->audit_token];
              self.processControlBlock(newProcToken, ProcessControl::Resume);
            }

            // The execution is allowed, so record it whatever the resume
            // reported: a resume that failed left it stopped, and SIGKILL takes
            // a stopped process at the deadline. The record names the process
            // by audit token, so it never reaches a process that reused the pid.
            [self recordTimedRuleKillForDecision:cd process:targetProc->audit_token];
          } else {
            cd.pendingAnnotations = {};
            // Decision stays as-is; only the extra field says why.
            cd.decisionExtra = DecisionExtra(cd.authorizationMethod,
                                             authenticated ? @"Approved After Expiry" : @"Denied");

            // Nothing approved this execution in time, so kill the stopped
            // process. One the hold could not stop was killed then.
            if (stoppedProc) {
              _ttyWriter->Write(
                  targetProc,
                  authenticated ? @"Authorized after the window closed, denying execution\n---\n\n"
                                : @"Authorization not given, denying execution\n---\n\n");
              self.processControlBlock(newProcToken, ProcessControl::Kill);
            }
          }

          // Clear holdAndAsk and update cache so it's recorded as a final decision
          cd.holdAndAsk = NO;
          [[SNTDecisionCache sharedCache] cacheDecision:cd];

          // Log the execution event (since NOTIFY was suppressed during holdAndAsk)
          self->_logger(std::move(esMsgCopy));

          _procSignalCache->remove(pidAndVersion);
          postAction(allowed ? SNTActionHoldAllowed : SNTActionHoldDenied, cd);
        };
      }

      [self reportBlockedExecutionEvent:se
                               decision:cd
                                binInfo:binInfo
                             targetProc:targetProc
                            configState:configState
                            stoppedProc:stoppedProc
                             replyBlock:replyBlock];
    }
  }
}

// Suspends the target and waits for a transitive rule for the content that was
// evaluated: it resumes if one is created within `timeoutMs` and is killed
// otherwise. Returns NO, holding nothing, if the target could not be suspended.
- (BOOL)holdForTransitiveRule:(SNTCachedDecision*)cd
                    timeoutMs:(uint32_t)timeoutMs
                      binInfo:(SNTFileInfo*)binInfo
                        esMsg:(const Message&)esMsg
                  configState:(SNTConfigState*)configState
                   postAction:(bool (^)(SNTAction, SNTCachedDecision*))postAction {
  const audit_token_t token = esMsg->event.exec.target->audit_token;
  pid_t pid = audit_token_to_pid(token);
  std::pair<pid_t, int> pidAndVersion = std::make_pair(pid, audit_token_to_pidversion(token));

  _procSignalCache->set(pidAndVersion, true);
  if (!self.processControlBlock(token, ProcessControl::Suspend)) {
    // ProcessControl killed the target it could not stop. Deny it like any
    // other block, which logs its NOTIFY_EXEC as usual.
    _procSignalCache->remove(pidAndVersion);
    cd.heldForTransitiveRule = NO;
    return NO;
  }

  // Marked before the Hold response: ES sends this execution's NOTIFY_EXEC
  // only once it has a response, so the Recorder finds the mark unless the ES
  // deadline already responded.
  [[SNTDecisionCache sharedCache] holdExecution:token];

  // Respond before arming the wait. Every resolution runs asynchronously, so
  // the Hold entry is in AuthResultCache before the HoldAllowed or HoldDenied
  // that removes it.
  postAction(SNTActionRespondHold, cd);

  __block Message esMsgCopy(esMsg);
  _pendingExecCoordinator->Wait(
      santa::NSStringToUTF8String(cd.sha256), timeoutMs, ^(bool ruleCreated) {
        // Runs exactly once, on the coordinator's queue. Nothing on the synchronous
        // path touches `cd` once the wait is armed. It is still the decision cached
        // for the vnode unless a later execution replaced it, which is left alone.
        //
        // A rule created for this content allows it only if it still governs it: it
        // may have been removed since, or a rule of higher precedence may match.
        BOOL allowed = ruleCreated && [self.policyProcessor transitiveRuleAllowsDecision:cd];
        NSString* result;
        if (allowed) {
          result = @"Allowed";
          cd.decision = SNTEventStateAllowTransitive;
          cd.decisionExtra = @"Transitive rule created during exec hold";
        } else {
          result = ruleCreated ? @"RuleDoesNotApply" : @"TimedOut";
          cd.pendingAnnotations = {};
          cd.decisionExtra = ruleCreated
                                 ? @"Transitive rule created during exec hold does not apply"
                                 : @"No transitive rule created before timeout";
        }

        // Readers of the cache, the logger among them, look the decision up by
        // vnode, and the cache may have dropped it during the hold. Restored
        // before the process runs, and only if absent, so a later execution's
        // decision is left alone.
        [[SNTDecisionCache sharedCache] cacheDecisionIfNotSet:cd];

        // Resumes by other processes stay denied until the outcome is applied:
        // allowed again just before a resume, and only after a kill, so the
        // process never runs unless it is allowed.
        if (allowed) {
          [self applyAnnotationsForDecision:cd process:token];
          self->_procSignalCache->remove(pidAndVersion);
          self.processControlBlock(token, ProcessControl::Resume);
        } else {
          self.processControlBlock(token, ProcessControl::Kill);
          self->_procSignalCache->remove(pidAndVersion);
        }
        [self.transitiveRuleHolds incrementForFieldValues:@[ result ]];

        // A hold that is not allowed is reported like any other block. Reported
        // before the logger consumes the message the target process is read from.
        [self countAndReportDecision:cd
                             allowed:allowed
                    unverifiedReason:nil
                             binInfo:binInfo
                          targetProc:esMsgCopy->event.exec.target
                               esMsg:esMsgCopy
                         configState:configState];
        // The Recorder skips this execution's NOTIFY_EXEC (-holdExecution:).
        self->_logger(std::move(esMsgCopy));
        // Logged, so the compiler controller may now replace this decision.
        cd.heldForTransitiveRule = NO;

        // Last: removing the Hold entry lets other executions of the file be
        // evaluated, and one could replace the decision the logger reads.
        postAction(allowed ? SNTActionHoldAllowed : SNTActionHoldDenied, cd);
      });
  return YES;
}

// Decision for an execution Santa could not confirm is the loaded image (a confirmed mismatch
// or an unreadable file). Built from kernel-reported values only; content-derived ones
// are the caller's to add. decision and decisionExtra default to a mismatch deny.
- (SNTCachedDecision*)unverifiedIdentityDecisionForProcess:(const es_process_t*)targetProc
                                               configState:(SNTConfigState*)configState {
  SNTCachedDecision* cd =
      [[SNTCachedDecision alloc] initWithEndpointSecurityFile:targetProc->executable];
  cd.decision = SNTEventStateBlockBinaryMismatch;
  cd.decisionClientMode = configState.clientMode;
  cd.cacheable = NO;
  cd.identityMismatched = YES;
  cd.codesigningFlags = targetProc->codesigning_flags;
  cd.teamID = santa::StringTokenToNSString(targetProc->team_id);
  // Normalized like every cd.signingID producer: an ID with neither a team ID nor platform
  // status cannot match or mint a rule, so it is nil.
  cd.signingID = FormatSigningID(santa::StringTokenToNSString(targetProc->signing_id), cd.teamID,
                                 targetProc->is_platform_binary);
  // There may be no content hash to describe this execution with. The CDHash is
  // then the only identifier the stored event can dedup on, and without one the
  // event table drops it. See -[SNTStoredExecutionEvent uniqueID].
  if (targetProc->codesigning_flags & CS_SIGNED) {
    cd.cdhash = santa::StringToNSString(
        santa::BufToHexString(targetProc->cdhash, sizeof(targetProc->cdhash)));
  }
  cd.decisionExtra = @"Executable identity could not be confirmed";
  return cd;
}

// Responds to and reports an execution that returns before the common path's tail in
// -validateExecEvent:cachedDecision:postAction:, mirroring it. binInfo is nil when the
// target could not be read.
//
// Order: cache, respond, report. Reporting is unbounded work. Caching comes first because
// NOTIFY_EXEC for a denied exec recovers the decision by vnode. DenyOnce, unlike Deny, is
// not retained, so it cannot apply to later execs of the vnode.
- (void)respondAndReportTerminalDecision:(SNTCachedDecision*)cd
                                  action:(SNTAction)action
                        unverifiedReason:(const NSString*)unverifiedReason
                                 binInfo:(SNTFileInfo*)binInfo
                              targetProc:(const es_process_t*)targetProc
                                   esMsg:(const Message&)esMsg
                             configState:(SNTConfigState*)configState
                              postAction:(bool (^)(SNTAction, SNTCachedDecision*))postAction {
  // Callers return before the common path's call to this.
  SuppressBlockUIIfKernelWillKill(cd, targetProc, esMsg->event.exec.image_cputype);

  if (!ACTION_IS_ALLOW(action)) cd.pendingAnnotations = {};
  [[SNTDecisionCache sharedCache] cacheDecision:cd];
  postAction(action, cd);

  // Report-only, and after the response because hashing scales with file size. On a mismatch
  // deny it names the file read, not the loaded image. Telemetry reads it from the cached
  // decision. Nothing authorizes on it: no response here leaves a reusable allow in
  // AuthResultCache, and readers that could act on it check identityMismatched first.
  if (!cd.sha256) {
    cd.sha256 = binInfo.SHA256;
  }

  [self countAndReportDecision:cd
                       allowed:ACTION_IS_ALLOW(action)
              unverifiedReason:unverifiedReason
                       binInfo:binInfo
                    targetProc:targetProc
                         esMsg:esMsg
                   configState:configState];
}

// Counts an execution that has been responded to and, when its event is stored,
// stores it and reports it if it was blocked. Not for a Touch ID hold, whose
// report needs a reply block for its prompt.
- (void)countAndReportDecision:(SNTCachedDecision*)cd
                       allowed:(BOOL)allowed
              unverifiedReason:(const NSString*)unverifiedReason
                       binInfo:(SNTFileInfo*)binInfo
                    targetProc:(const es_process_t*)targetProc
                         esMsg:(const Message&)esMsg
                   configState:(SNTConfigState*)configState {
  [self incrementEventCounters:cd.decision unverifiedReason:unverifiedReason];

  SNTConfigurator* config = [SNTConfigurator configurator];
  if (!ShouldStoreEventForDecision(cd, config, configState)) {
    return;
  }

  SNTStoredExecutionEvent* se =
      [self storedExecutionEventForDecision:cd
                                    binInfo:binInfo
                                 targetProc:targetProc
                                      esMsg:esMsg
                                        pid:audit_token_to_pid(targetProc->audit_token)];
  if (config.syncBaseURL) {
    dispatch_async(_eventQueue, ^{
      [self.eventTable addStoredEvent:se];
    });
  }

  if (!allowed) {
    [self reportBlockedExecutionEvent:se
                             decision:cd
                              binInfo:binInfo
                           targetProc:targetProc
                          configState:configState
                          stoppedProc:false
                           replyBlock:nil];
  }
}

// Builds the stored event describing an execution. Shared by the common
// reporting path and by the early-return denials, so both describe an
// execution the same way.
- (SNTStoredExecutionEvent*)storedExecutionEventForDecision:(SNTCachedDecision*)cd
                                                    binInfo:(SNTFileInfo*)binInfo
                                                 targetProc:(const es_process_t*)targetProc
                                                      esMsg:(const Message&)esMsg
                                                        pid:(pid_t)newProcPid {
  SNTStoredExecutionEvent* se = [[SNTStoredExecutionEvent alloc] init];
  se.occurrenceDate = [[NSDate alloc] init];
  se.fileSHA256 = cd.sha256;
  // binInfo is nil when the file could not be read at all; fall back to the
  // path the event carried so the event still identifies something.
  se.filePath = binInfo.path ?: santa::StringTokenToNSString(targetProc->executable->path);
  se.decision = cd.decision;
  se.auditReturn = cd.auditReturn;
  se.identityUnverified = cd.identityMismatched;
  se.identityVendorMatched = cd.identityVendorMatched;
  se.holdAndAsk = cd.holdAndAsk;
  se.silentAuthorization = cd.silentAuthorization;
  se.authorizationMethod = cd.authorizationMethod;
  se.seatbeltRequired = cd.seatbeltRequired;
  se.staticRule = cd.staticRule;
  se.ruleId = cd.ruleId;

  se.signingChain = cd.certChain;
  se.teamID = cd.teamID;
  se.signingID = cd.signingID;
  se.cdhash = cd.cdhash;
  se.codesigningFlags = cd.codesigningFlags;
  se.signingStatus = cd.signingStatus;
  se.pid = @(newProcPid);
  se.ppid = @(audit_token_to_pid(targetProc->parent_audit_token));
  se.parentName = @(esMsg.ParentProcessName().c_str());
  se.entitlements = cd.entitlements;
  se.entitlementsFiltered = cd.entitlementsFiltered;
  se.secureSigningTime = cd.secureSigningTime;
  se.signingTime = cd.signingTime;

  if (_processTree) {
    if (auto annotations = _processTree->ExportAnnotations(
            santa::santad::process_tree::PidFromAuditToken(targetProc->audit_token))) {
      NSMutableArray<NSString*>* names = [NSMutableArray arrayWithCapacity:annotations->cel_size()];
      for (const std::string& name : annotations->cel()) {
        [names addObject:santa::StringToNSString(name)];
      }
      se.annotations = names;
    }
  }

  // Bundle data
  se.fileBundleID = [binInfo bundleIdentifier];
  se.fileBundleName = [binInfo bundleName];
  se.fileBundlePath = [binInfo bundlePath];
  if ([binInfo bundleShortVersionString]) {
    se.fileBundleVersionString = [binInfo bundleShortVersionString];
  }
  if ([binInfo bundleVersion]) {
    se.fileBundleVersion = [binInfo bundleVersion];
  }
  se.fileBundleCategory = [binInfo bundleCategory];

  // User data
  std::optional<std::string> user =
      santa::account::UsernameForUID(audit_token_to_ruid(targetProc->audit_token));
  if (user.has_value()) se.executingUser = @(user->c_str());
  NSArray *loggedInUsers, *currentSessions;
  [self loggedInUsers:&loggedInUsers sessions:&currentSessions];
  se.currentSessions = currentSessions;
  se.loggedInUsers = loggedInUsers;

  // Quarantine data
  se.quarantineDataURL = binInfo.quarantineDataURL;
  se.quarantineRefererURL = binInfo.quarantineRefererURL;
  se.quarantineTimestamp = binInfo.quarantineTimestamp;
  se.quarantineAgentBundleID = binInfo.quarantineAgentBundleID;

  return se;
}

// Reports an execution that was blocked: bundle hashing or an immediate sync
// upload, the TTY message, and the GUI notification. `replyBlock` is non-nil
// only for an execution being held for approval.
- (void)reportBlockedExecutionEvent:(SNTStoredExecutionEvent*)se
                           decision:(SNTCachedDecision*)cd
                            binInfo:(SNTFileInfo*)binInfo
                         targetProc:(const es_process_t*)targetProc
                        configState:(SNTConfigState*)configState
                        stoppedProc:(bool)stoppedProc
                         replyBlock:(NotificationReplyBlock)replyBlock {
  SNTConfigurator* config = [SNTConfigurator configurator];
  if (config.enableBundles && binInfo.bundle) {
    // If the binary is part of a bundle, find and hash all the related binaries in the bundle.
    // Let the GUI know hashing is needed. Once the hashing is complete the GUI will send a
    // message to santad to perform the upload logic for bundles.
    // See syncBundleEvent:relatedEvents: for more info.
    se.needsBundleHash = YES;
  } else if (config.syncBaseURL) {
    // So the server has something to show the user straight away, initiate an event
    // upload for the blocked binary rather than waiting for the next sync.
    dispatch_async(_eventQueue, ^{
      [self.syncdQueue addStoredEvent:se];
    });
  }

  // A block without its own message uses UnknownBlockMessage or BannedBlockMessage, which a
  // sync server can set. The GUI can't read synced values from its own process, so resolve the
  // message here and pass it on as the custom message, choosing as
  // +[SNTBlockMessage attributedBlockMessageForEvent:customMessage:] does. Hold-and-ask blocks
  // keep their own message.
  NSString* customMsg = cd.customMsg;
  if (!customMsg.length && !cd.holdAndAsk) {
    customMsg = se.decision == SNTEventStateBlockUnknown ? config.unknownBlockMessage
                                                         : config.bannedBlockMessage;
  }

  if (!cd.silentBlockTTY) {
    _ttyWriter->Write(targetProc, ^NSString* {
      if (cd.holdAndAsk) {
        if (stoppedProc) {
          return @"---\n\033[1mSanta\033[0m\n\nHolding execution of this "
                 @"binary until approval is granted in the GUI...\n";
        } else {
          return @"---\n\033[1mSanta\033[0m\n\nUnable to hold execution so "
                 @"the process was killed\n---\n\n";
        }
      }

      // Let the user know what happened on the terminal
      NSAttributedString* s = [SNTBlockMessage attributedBlockMessageForEvent:se
                                                                customMessage:customMsg];

      NSMutableString* msg = [NSMutableString stringWithCapacity:1024];
      // Escape sequences `\033[1m` and `\033[0m` begin/end bold lettering
      [msg appendFormat:@"\n\033[1mSanta\033[0m\n\n%@\n\n", s.string];
      [msg appendFormat:@"\033[1mReason:    \033[0m %@\n"
                        @"\033[1mPath:      \033[0m %@\n",
                        [SNTBlockMessage blockReasonForEvent:se], se.filePath];
      // Omitted without a hash, or for an unconfirmed read, whose hash describes the file read,
      // which may not be the loaded image, so it is not offered as an identifier to allowlist
      // (matches the GUI). CDHash is not substituted: it is kernel-sourced only for signed
      // images.
      if (se.fileSHA256.length && !se.contentAttributesUnverified) {
        [msg appendFormat:@"\033[1mIdentifier:\033[0m %@\n", se.fileSHA256];
      }
      [msg appendFormat:@"\033[1mParent:    \033[0m %@ (%@)\n\n", se.parentName, se.ppid];
      NSURL* detailURL =
          [SNTBlockMessage eventDetailURLForEvent:se
                                        customURL:(cd.customURL ?: config.eventDetailURL)];
      if (detailURL) {
        [msg appendFormat:@"More info:\n%@\n", detailURL.absoluteString];
      }
      return msg;
    });
  }

  // Suppress the GUI for a silent-GUI block, but never when holding for
  // approval: a held process depends on the GUI reply to resume or be killed,
  // so it must always be shown even if the flags were somehow combined.
  if (!cd.silentBlockGUI || cd.holdAndAsk) {
    // Let the user know what happened in the GUI.
    [self.notifierQueue addEvent:se
               withCustomMessage:customMsg
                       customURL:cd.customURL ?: config.eventDetailURL
           eventDetailButtonText:cd.eventDetailButtonText
                     configState:configState
                        andReply:replyBlock];
  }
}

#pragma mark Signal Validation

- (void)validateSuspendResumeEvent:(const santa::Message&)esMsg
                        postAction:(void (^)(bool))postAction {
  audit_token_t at = esMsg->event.proc_suspend_resume.target->audit_token;
  pid_t pid = audit_token_to_pid(at);
  int pidVersion = audit_token_to_pidversion(at);
  if (_procSignalCache->get(std::make_pair(pid, pidVersion))) {
    return postAction(false);
  }
  postAction(true);
}

#pragma mark Helpers

- (void)loggedInUsers:(NSArray**)users sessions:(NSArray**)sessions {
  NSMutableSet* loggedInUsers = [NSMutableSet set];
  NSMutableArray* loggedInHosts = [NSMutableArray array];

  struct utmpx* nxt;
  while ((nxt = getutxent())) {
    if (nxt->ut_type != USER_PROCESS) continue;

    NSString* userName = @(nxt->ut_user);
    NSString* sessionName;
    if (strnlen(nxt->ut_host, 1) > 0) {
      sessionName = [NSString stringWithFormat:@"%@@%s", userName, nxt->ut_host];
    } else {
      sessionName = [NSString stringWithFormat:@"%@@%s", userName, nxt->ut_line];
    }

    if (userName.length) [loggedInUsers addObject:userName];
    if (sessionName.length) [loggedInHosts addObject:sessionName];
  }
  endutxent();

  *users = [loggedInUsers allObjects];
  *sessions = [loggedInHosts copy];
}

// Creates a rule for the binary that was allowed by the user in standalone mode.
//
// A vendor-unmatched unverified read gets its own branch: se.signingStatus describes the
// on-disk file, which may not be the loaded image. Vendor-matched and verified reads fall
// through: the vendor match already corroborated the vendor.
- (void)createRuleForStandaloneModeEvent:(SNTStoredExecutionEvent*)se {
  SNTRuleType ruleType;
  NSString* ruleIdentifier;
  SNTRuleState newRuleState;

  if (se.identityUnverified && !se.identityVendorMatched) {
    // Only a kernel-vouched, certificate-backed identity may mint a rule: page integrity
    // enforced, signed, not ad hoc, and team-qualified. Ad hoc signatures are not
    // certificate-backed, so their identifiers are not trusted (as in
    // SNTEndpointSecurityAdapter.mm and process_tree_macos.mm).
    if (santa::CdhashStrictlyEnforced(se.codesigningFlags) && (se.codesigningFlags & CS_SIGNED) &&
        !(se.codesigningFlags & CS_ADHOC) && se.teamID.length && se.signingID.length) {
      ruleType = SNTRuleTypeSigningID;
      ruleIdentifier = se.signingID;
      newRuleState = SNTRuleStateAllowLocalSigningID;
    } else {
      LOGW(@"Not creating standalone rule for unverified execution of %@", se.filePath);
      return;
    }
  } else if (se.signingStatus == SNTSigningStatusProduction && se.signingID) {
    ruleType = SNTRuleTypeSigningID;
    ruleIdentifier = se.signingID;
    newRuleState = SNTRuleStateAllowLocalSigningID;
  } else if (se.fileSHA256 && !se.identityUnverified) {
    // A hash names what was read, not what ran, so neither mismatch shape (including
    // vendor-matched) mints one.
    ruleType = SNTRuleTypeBinary;
    ruleIdentifier = se.fileSHA256;
    newRuleState = SNTRuleStateAllowLocalBinary;
  } else {
    LOGE(@"No appropriate identifiers available to add rule in standalone mode for %@",
         se.filePath);
    return;
  }

  NSString* commentStr = [NSString stringWithFormat:@"%@", se.filePath];

  // Add rule to allow binary same as santactl rule.
  NSError* err;
  SNTRule* newRule = [[SNTRule alloc] initWithIdentifier:ruleIdentifier
                                                   state:newRuleState
                                                    type:ruleType
                                               customMsg:nil
                                               customURL:nil
                                   eventDetailButtonText:nil
                                               timestamp:[[NSDate now] timeIntervalSince1970]
                                                 comment:commentStr
                                                 celExpr:nil
                                          seatbeltPolicy:nil
                                                  ruleId:0
                                                   error:&err];
  if (err) {
    LOGE(@"Failed to add rule in standalone mode for %@: %@", se.filePath,
         err.localizedDescription);
    return;
  }

  NSArray<NSError*>* errors;
  BOOL success = [self.ruleTable addExecutionRules:@[ newRule ]
                                       ruleCleanup:SNTRuleCleanupNone
                                            errors:&errors];
  if (errors.count > 0 || !success) {
    LOGW(@"%@ encountered while adding a rule in standalone mode for: %@:",
         success ? @"Issues" : @"Errors", se.filePath);
    for (NSError* error in errors) {
      LOGE(@"\t %@", error.localizedDescription);
    }
  }

  // TODO: Notify the sync service of the new rule.
}

- (void)flushAuthApprovalCache {
  _authApprovalCache->clear();
}

@end
