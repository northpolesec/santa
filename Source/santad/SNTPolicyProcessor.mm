/// Copyright 2015 Google Inc. All rights reserved.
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

#import "Source/santad/SNTPolicyProcessor.h"
#import "Source/common/SNTCommonEnums.h"

#import <Foundation/Foundation.h>
#include <Kernel/kern/cs_blobs.h>
#import <Security/SecCode.h>
#import <Security/Security.h>

#import "Source/common/CertificateHelpers.h"
#include "Source/common/CodeSigningIdentifierUtils.h"
#import "Source/common/MOLCodesignChecker.h"
#import "Source/common/SNTCELFallbackRule.h"
#import "Source/common/SNTCachedDecision.h"
#import "Source/common/SNTConfigurator.h"
#import "Source/common/SNTDeepCopy.h"
#import "Source/common/SNTFileInfo.h"
#import "Source/common/SNTKVOManager.h"
#import "Source/common/SNTLogging.h"
#import "Source/common/SNTRule.h"
#include "Source/common/String.h"
#include "Source/common/cel/CELPlanCache.h"
#include "Source/common/cel/CELV1.h"
#include "Source/common/cel/Evaluator.h"
#include "Source/santad/CELv2Engine.h"
#import "Source/santad/DataLayer/SNTRuleTable.h"
#include "absl/container/flat_hash_map.h"
#include "absl/status/statusor.h"
#include "absl/time/time.h"
#include "cel/v1.pb.h"

static constexpr uint64_t kCELPlanCacheMaxSize = 128;

enum class PlatformBinaryState {
  kRuntimeTrue = 0,
  kRuntimeFalse,
};

using santa::ApplySilentBlock;
using santa::CELEvaluationResult;

static NSDate* NSDateFromAbslTime(absl::Time t) {
  return [NSDate dateWithTimeIntervalSince1970:absl::ToDoubleSeconds(t - absl::UnixEpoch())];
}

static NSArray<NSNumber*>* NSArrayFromDays(const std::vector<int64_t>& days) {
  NSMutableArray<NSNumber*>* out = [NSMutableArray arrayWithCapacity:days.size()];
  for (int64_t day : days) {
    [out addObject:@(day)];
  }
  return out;
}

// Drops whatever an earlier rule left on the decision about a timed rule kill: a
// deadline may only ever be attributed to the rule that governed the execution
// recording it.
static void ClearTimedRuleKill(SNTCachedDecision* cd) {
  cd.timedRuleKillDeadline = nil;
  cd.timedRuleKillNotifyAt = nil;
  cd.timedRuleKillRuleType = SNTRuleTypeUnknown;
  cd.timedRuleKillIdentifier = nil;
  cd.timedRuleKillWindowDays = nil;
  cd.timedRuleKillWindowStart = nil;
  cd.timedRuleKillWindowEnd = nil;
  cd.timedRuleKillWindowZone = nil;
}

struct RuleIdentifiers CreateRuleIDs(SNTCachedDecision* cd) {
  return [SNTRuleIdentifiers filterIdentifiers:{
                                                   .cdhash = cd.cdhash,
                                                   .binarySHA256 = cd.sha256,
                                                   .signingID = cd.signingID,
                                                   .certificateSHA256 = cd.certSHA256,
                                                   .teamID = cd.teamID,
                                               }
                              forSigningStatus:cd.signingStatus];
}

@interface SNTPolicyProcessor () {
  std::unique_ptr<santa::cel::Evaluator<santa::cel::CELV1>> celEvaluatorV1_;
  // nullptr in a build without CEL v2, or if its evaluator failed to build.
  std::unique_ptr<santa::CELv2Engine> celV2_;
  std::shared_ptr<santa::EntitlementsFilter> entitlementsFilter_;
  std::unique_ptr<santa::cel::CELPlanCache<santa::cel::CELV1>> celPlanCacheV1_;
}
@property SNTRuleTable* ruleTable;
@property SNTConfigurator* configurator;
@property SNTKVOManager* celFallbackRulesObserver;
@end

@implementation SNTPolicyProcessor

- (instancetype)init {
  self = [super init];
  if (self) {
    _configurator = [SNTConfigurator configurator];

    auto evaluatorV1 = santa::cel::Evaluator<santa::cel::CELV1>::Create();
    if (evaluatorV1.ok()) {
      celEvaluatorV1_ = std::move(*evaluatorV1);
      celPlanCacheV1_ = std::make_unique<santa::cel::CELPlanCache<santa::cel::CELV1>>(
          celEvaluatorV1_.get(), kCELPlanCacheMaxSize);
    } else {
      LOGW(@"Failed to create CEL v1 evaluator: %s",
           std::string(evaluatorV1.status().message()).c_str());
    }

    celV2_ = santa::CELv2Engine::Create();

    // Pre-compile any existing fallback rules
    [self compileFallbackRules:_configurator.celFallbackRules];

    // Observe changes to fallback rules
    __weak __typeof(self) weakSelf = self;
    _celFallbackRulesObserver = [[SNTKVOManager alloc]
        initWithObject:_configurator
              selector:@selector(celFallbackRules)
                  type:[NSArray class]
              callback:^(NSArray* oldValue, NSArray* newValue) {
                if ((!oldValue && !newValue) || [oldValue isEqualToArray:newValue]) {
                  return;
                }
                [weakSelf compileFallbackRules:newValue];
              }];
  }
  return self;
}

- (instancetype)initWithRuleTable:(SNTRuleTable*)ruleTable
               entitlementsFilter:(std::shared_ptr<santa::EntitlementsFilter>)entitlementsFilter {
  self = [self init];
  if (self) {
    _ruleTable = ruleTable;
    entitlementsFilter_ = std::move(entitlementsFilter);
  }
  return self;
}

- (void)compileFallbackRules:(NSArray<SNTCELFallbackRule*>*)rules {
  if (celV2_) {
    celV2_->SetFallbackRules(rules);
  }
}

- (BOOL)evaluateCELFallbackExpressions:(SNTCachedDecision*)cd
                            failClosed:(BOOL)failClosed
                    activationCallback:(ActivationCallbackBlock)activationCallback {
  // HasFallbackRules() first: passing `cd` and the block to EvaluateFallbacks
  // retains them again, and most decisions get here with no fallback rules.
  if (!celV2_ || !activationCallback || !celV2_->HasFallbackRules()) {
    return NO;
  }
  if (!celV2_->EvaluateFallbacks(cd, failClosed, activationCallback)) {
    return NO;
  }
  if (cd.decision == SNTEventStateAllowCompilerCELFallback &&
      !self.configurator.enableTransitiveRules) {
    cd.decision = SNTEventStateAllowCELFallback;
  }
  return YES;
}

- (CELEvaluationResult)
    evaluateCompiledCELExpression:(const ::google::api::expr::runtime::CelExpression*)expression
                   cachedDecision:(SNTCachedDecision*)cd
                       activation:(const ::google::api::expr::runtime::BaseActivation&)activation
                        evalArena:(google::protobuf::Arena*)evalArena
                       failClosed:(BOOL)failClosed {
  const auto& v1Activation =
      static_cast<const santa::cel::Activation<santa::cel::CELV1>&>(activation);
  assert(dynamic_cast<const santa::cel::Activation<santa::cel::CELV1>*>(&activation) != nullptr);
  auto evalResult = celEvaluatorV1_->Evaluate(expression, v1Activation, evalArena);

  if (!evalResult.ok()) {
    LOGE(@"Failed to evaluate CEL expression: %s",
         std::string(evalResult.status().message()).c_str());
    cd.cacheable = NO;
    if (failClosed) {
      cd.decision = SNTEventStateBlockUnknown;
      return {.succeeded = false, .decisionMade = true, .resultState = {}};
    }
    return {.succeeded = false, .decisionMade = false, .resultState = {}};
  }

  // Apply cacheability before the switch below so that an early return from a
  // particular return value doesn't drop a non-cacheable result.
  if (!evalResult->cacheable) {
    cd.cacheable = NO;
  }

  SNTRuleState resultState;
  using ReturnValue = santa::cel::CELV1::ReturnValue;
  switch (evalResult->value) {
    case ReturnValue::ALLOWLIST: resultState = SNTRuleStateAllow; break;
    case ReturnValue::ALLOWLIST_COMPILER: resultState = SNTRuleStateAllowCompiler; break;
    case ReturnValue::BLOCKLIST: resultState = SNTRuleStateBlock; break;
    case ReturnValue::SILENT_BLOCKLIST: resultState = SNTRuleStateSilentBlock; break;
    case ReturnValue::SILENT_GUI_BLOCKLIST: resultState = SNTRuleStateSilentBlockGUI; break;
    case ReturnValue::SILENT_TTY_BLOCKLIST: resultState = SNTRuleStateSilentBlockTTY; break;
    default:
      LOGW(@"Unexpected return value from CEL expression: %d", static_cast<int>(evalResult->value));
      return {.succeeded = false, .decisionMade = false, .resultState = {}};
  }

  ApplySilentBlock(cd, resultState);

  // V1 doesn't support TouchID or policy_for_range(), so the cooldown and the
  // pending kill are always nullopt
  return {.succeeded = true, .decisionMade = false, .resultState = resultState};
}

- (CELEvaluationResult)evaluateCELExpressionForRule:(SNTRule*)rule
                                     cachedDecision:(SNTCachedDecision*)cd
                                         failClosed:(BOOL)failClosed
                                 activationCallback:(ActivationCallbackBlock)activationCallback {
  bool useV2 = (rule.state == SNTRuleStateCELv2);

  // Checked before the activation is built, so a build without CEL v2 never
  // asks for one.
  if ((useV2 && !celV2_) || (!useV2 && !celPlanCacheV1_)) {
    LOGE(@"CEL v%d evaluator unavailable", useV2 ? 2 : 1);
    if (failClosed) {
      cd.decision = SNTEventStateBlockUnknown;
      return {.succeeded = false, .decisionMade = true, .resultState = {}};
    }
    return {.succeeded = false, .decisionMade = false, .resultState = {}};
  }

  auto activation = activationCallback(useV2);

  if (useV2) {
    if (!activation) {
      LOGE(@"No CEL activation for rule (%@)", rule.celExpr);
      if (failClosed) {
        cd.decision = SNTEventStateBlockUnknown;
        return {.succeeded = false, .decisionMade = true, .resultState = {}};
      }
      return {.succeeded = false, .decisionMade = false, .resultState = {}};
    }
    return celV2_->EvaluateRule(santa::NSStringToUTF8StringView(rule.celExpr), cd, *activation,
                                failClosed);
  }

  std::string expr = santa::NSStringToUTF8String(rule.celExpr);
  absl::StatusOr<santa::cel::PlanPtr> planResult = celPlanCacheV1_->GetOrCompile(expr);

  if (!planResult.ok()) {
    LOGE(@"Failed to compile CEL rule (%@): %s", rule.celExpr,
         std::string(planResult.status().message()).c_str());
    if (failClosed) {
      cd.decision = SNTEventStateBlockUnknown;
      return {.succeeded = false, .decisionMade = true, .resultState = {}};
    }
    return {.succeeded = false, .decisionMade = false, .resultState = {}};
  }

  if (!activation) {
    LOGE(@"No CEL activation for rule (%@)", rule.celExpr);
    if (failClosed) {
      cd.decision = SNTEventStateBlockUnknown;
      return {.succeeded = false, .decisionMade = true, .resultState = {}};
    }
    return {.succeeded = false, .decisionMade = false, .resultState = {}};
  }

  // Per-exec evaluation temporaries live on a stack arena; the plan's own
  // (cached) constant arena is long-lived and read-only here.
  google::protobuf::Arena evalArena;

  return [self evaluateCompiledCELExpression:(*planResult)->expression.get()
                              cachedDecision:cd
                                  activation:*activation
                                   evalArena:&evalArena
                                  failClosed:failClosed];
}

- (BOOL)transitiveRuleAllowsDecision:(SNTCachedDecision*)cd {
  if (!self.configurator.enableTransitiveRules || cd.sha256.length == 0) {
    return NO;
  }
  SNTRule* rule = [self.ruleTable executionRuleForIdentifiers:CreateRuleIDs(cd)];
  return rule.state == SNTRuleStateAllowTransitive && rule.type == SNTRuleTypeBinary &&
         [rule.identifier isEqualToString:cd.sha256];
}

// This method applies the rules to the cached decision object.
//
// It returns YES if the decision was made, NO if the decision was not made.
- (BOOL)decision:(SNTCachedDecision*)cd
                     forRule:(SNTRule*)rule
         withTransitiveRules:(BOOL)enableTransitiveRules
                  failClosed:(BOOL)failClosed
    andCELActivationCallback:(ActivationCallbackBlock)activationCallback {
  SNTRuleState state = rule.state;
  SNTRuleType type = rule.type;

  // A deadline is only ever attributed to the rule that produced it, so anything
  // an earlier rule left on this decision goes now: only this call's own
  // evaluation may leave one, and only if this rule goes on to decide.
  ClearTimedRuleKill(cd);
  cd.pendingAnnotations = {};

  std::optional<santa::cel::PendingKill> pendingKill;
  santa::cel::PendingAnnotations pendingAnnotations;
  if ((state == SNTRuleStateCEL || state == SNTRuleStateCELv2) && activationCallback) {
    CELEvaluationResult celResult = [self evaluateCELExpressionForRule:rule
                                                        cachedDecision:cd
                                                            failClosed:failClosed
                                                    activationCallback:activationCallback];
    if (!celResult.succeeded) {
      return celResult.decisionMade;
    }
    state = celResult.resultState;
    pendingKill = std::move(celResult.pendingKill);
    pendingAnnotations = std::move(celResult.pendingAnnotations);
  }

  static const auto decisions =
      absl::flat_hash_map<std::pair<SNTRuleType, SNTRuleState>, SNTEventState>{
          {{SNTRuleTypeCDHash, SNTRuleStateAllow}, SNTEventStateAllowCDHash},
          {{SNTRuleTypeCDHash, SNTRuleStateAllowCompiler}, SNTEventStateAllowCompilerCDHash},
          {{SNTRuleTypeCDHash, SNTRuleStateBlock}, SNTEventStateBlockCDHash},
          {{SNTRuleTypeCDHash, SNTRuleStateSilentBlock}, SNTEventStateBlockCDHash},
          {{SNTRuleTypeCDHash, SNTRuleStateSilentBlockGUI}, SNTEventStateBlockCDHash},
          {{SNTRuleTypeCDHash, SNTRuleStateSilentBlockTTY}, SNTEventStateBlockCDHash},
          {{SNTRuleTypeBinary, SNTRuleStateAllow}, SNTEventStateAllowBinary},
          {{SNTRuleTypeBinary, SNTRuleStateAllowLocalBinary}, SNTEventStateAllowLocalBinary},
          {{SNTRuleTypeBinary, SNTRuleStateAllowTransitive}, SNTEventStateAllowTransitive},
          {{SNTRuleTypeBinary, SNTRuleStateAllowCompiler}, SNTEventStateAllowCompilerBinary},
          {{SNTRuleTypeBinary, SNTRuleStateSilentBlock}, SNTEventStateBlockBinary},
          {{SNTRuleTypeBinary, SNTRuleStateSilentBlockGUI}, SNTEventStateBlockBinary},
          {{SNTRuleTypeBinary, SNTRuleStateSilentBlockTTY}, SNTEventStateBlockBinary},
          {{SNTRuleTypeBinary, SNTRuleStateBlock}, SNTEventStateBlockBinary},
          {{SNTRuleTypeSigningID, SNTRuleStateAllow}, SNTEventStateAllowSigningID},
          {{SNTRuleTypeSigningID, SNTRuleStateAllowLocalSigningID},
           SNTEventStateAllowLocalSigningID},
          {{SNTRuleTypeSigningID, SNTRuleStateAllowCompiler}, SNTEventStateAllowCompilerSigningID},
          {{SNTRuleTypeSigningID, SNTRuleStateSilentBlock}, SNTEventStateBlockSigningID},
          {{SNTRuleTypeSigningID, SNTRuleStateSilentBlockGUI}, SNTEventStateBlockSigningID},
          {{SNTRuleTypeSigningID, SNTRuleStateSilentBlockTTY}, SNTEventStateBlockSigningID},
          {{SNTRuleTypeSigningID, SNTRuleStateBlock}, SNTEventStateBlockSigningID},
          {{SNTRuleTypeCertificate, SNTRuleStateAllow}, SNTEventStateAllowCertificate},
          {{SNTRuleTypeCertificate, SNTRuleStateSilentBlock}, SNTEventStateBlockCertificate},
          {{SNTRuleTypeCertificate, SNTRuleStateSilentBlockGUI}, SNTEventStateBlockCertificate},
          {{SNTRuleTypeCertificate, SNTRuleStateSilentBlockTTY}, SNTEventStateBlockCertificate},
          {{SNTRuleTypeCertificate, SNTRuleStateBlock}, SNTEventStateBlockCertificate},
          {{SNTRuleTypeTeamID, SNTRuleStateAllow}, SNTEventStateAllowTeamID},
          {{SNTRuleTypeTeamID, SNTRuleStateSilentBlock}, SNTEventStateBlockTeamID},
          {{SNTRuleTypeTeamID, SNTRuleStateSilentBlockGUI}, SNTEventStateBlockTeamID},
          {{SNTRuleTypeTeamID, SNTRuleStateSilentBlockTTY}, SNTEventStateBlockTeamID},
          {{SNTRuleTypeTeamID, SNTRuleStateBlock}, SNTEventStateBlockTeamID},
          // Seatbelt rules start out as a block of the rule's type. If the
          // ancestor/sandbox check succeeds in the execution controller, the
          // decision is flipped to the matching allow state via
          // BlockToAllowDecision. Starting at block means the fail-safe outcome
          // is to deny if the check is ever skipped.
          {{SNTRuleTypeCDHash, SNTRuleStateSeatbelt}, SNTEventStateBlockCDHash},
          {{SNTRuleTypeBinary, SNTRuleStateSeatbelt}, SNTEventStateBlockBinary},
          {{SNTRuleTypeSigningID, SNTRuleStateSeatbelt}, SNTEventStateBlockSigningID},
          {{SNTRuleTypeCertificate, SNTRuleStateSeatbelt}, SNTEventStateBlockCertificate},
          {{SNTRuleTypeTeamID, SNTRuleStateSeatbelt}, SNTEventStateBlockTeamID},
      };

  auto iterator = decisions.find(std::pair<SNTRuleType, SNTRuleState>{type, state});
  if (iterator != decisions.end()) {
    cd.decision = iterator->second;
  } else {
    // If we have an invalid state combination then either we have stale data in
    // the database or a programming error. We treat this as if the
    // corresponding rule was not found.
    LOGE(@"Invalid rule type/state combination %ld/%ld", type, state);
    return NO;
  }

  switch (state) {
    case SNTRuleStateSilentBlock:
    case SNTRuleStateSilentBlockGUI:
    case SNTRuleStateSilentBlockTTY: ApplySilentBlock(cd, state); break;
    case SNTRuleStateAllowCompiler:
      if (!enableTransitiveRules) {
        switch (type) {
          case SNTRuleTypeCDHash: cd.decision = SNTEventStateAllowCDHash; break;
          case SNTRuleTypeBinary: cd.decision = SNTEventStateAllowBinary; break;
          case SNTRuleTypeSigningID: cd.decision = SNTEventStateAllowSigningID; break;
          default:
            // Programming error. Something's marked as a compiler that shouldn't be.
            LOGE(@"Invalid compiler rule type %ld", type);
            [NSException
                 raise:@"Invalid compiler rule type"
                format:@"decision:forRule:withTransitiveRules: Unexpected compiler rule type: %ld",
                       type];
            break;
        }
      }
      break;
    case SNTRuleStateAllowTransitive:
      // If transitive rules are disabled, then we treat SNTRuleStateAllowTransitive rules
      // as if a matching rule was not found and set the state to unknown. Otherwise the
      // decision map will have already set the EventState to SNTEventStateAllowTransitive.
      if (!enableTransitiveRules) {
        cd.decision = SNTEventStateUnknown;
        return NO;
      }
      break;
    case SNTRuleStateSeatbelt:
      // Seatbelt decisions must not be cached: the per-exec expectation is
      // one-shot, so every execution must re-check via prepareSandboxExec.
      cd.cacheable = NO;
      cd.seatbeltRequired = YES;
      break;
    default:
      // If its not one of the special cases above, we don't need to do anything.
      break;
  }

  // We know we have a match so apply the custom messages
  cd.customMsg = rule.customMsg;
  cd.customURL = rule.customURL;
  cd.eventDetailButtonText = rule.eventDetailButtonText;
  cd.pendingAnnotations = std::move(pendingAnnotations);
  cd.staticRule = rule.staticRule;
  // Also the version the timed kill below is keyed and re-checked under, so a
  // matched but not deciding rule must never reach this line.
  cd.ruleId = rule.ruleId;

  // Recorded only here, where the rule is known to have decided: every exit above
  // leaves the decision as the entry clear left it. The identifier is taken as
  // the rule table stores it, since the fire-time re-check looks it up by that.
  if (pendingKill.has_value()) {
    cd.timedRuleKillDeadline = NSDateFromAbslTime(pendingKill->deadline);
    cd.timedRuleKillNotifyAt = NSDateFromAbslTime(pendingKill->notify_at);
    cd.timedRuleKillRuleType = rule.type;
    cd.timedRuleKillIdentifier = rule.identifier;
    if (!pendingKill->window_days.empty()) {
      cd.timedRuleKillWindowDays = NSArrayFromDays(pendingKill->window_days);
      cd.timedRuleKillWindowStart = santa::StringToNSString(pendingKill->window_start);
      cd.timedRuleKillWindowEnd = santa::StringToNSString(pendingKill->window_end);
      cd.timedRuleKillWindowZone = santa::StringToNSString(pendingKill->window_zone);
    }
  }

  return YES;
}

static void UpdateCachedDecisionSigningInfo(
    SNTCachedDecision* cd, MOLCodesignChecker* csInfo,
    NSDictionary* _Nullable (^entitlementsFilterCallback)(NSDictionary* _Nullable entitlements)) {
  cd.certSHA256 = csInfo.leafCertificate.SHA256;
  cd.certCommonName = csInfo.leafCertificate.commonName;
  cd.certChain = csInfo.certificates;

  NSDictionary* entitlements = csInfo.entitlements;
  cd.rawEntitlements = [entitlements sntDeepCopy];

  if (entitlementsFilterCallback) {
    cd.entitlements = entitlementsFilterCallback(entitlements);
    cd.entitlementsFiltered = (cd.entitlements.count != entitlements.count);
  } else {
    cd.entitlements = cd.rawEntitlements;
    cd.entitlementsFiltered = NO;
  }

  cd.secureSigningTime = csInfo.secureSigningTime;
  cd.signingTime = csInfo.signingTime;
}

// Applies the effects of a failed static code signature validation.
static void ApplyCodesignValidationFailure(SNTCachedDecision* cd, OSStatus status) {
  cd.decisionExtra =
      [NSString stringWithFormat:@"Signature ignored due to error: %ld", (long)status];
  cd.signingStatus = (cd.signingStatus == SNTSigningStatusUnsigned ? SNTSigningStatusUnsigned
                                                                   : SNTSigningStatusInvalid);
}

- (nonnull SNTCachedDecision*)
           decisionForFileInfo:(nonnull SNTFileInfo*)fileInfo
                  imageCPUType:(cpu_type_t)imageCPUType
                   configState:(nonnull SNTConfigState*)configState
                cachedDecision:(nonnull SNTCachedDecision*)cd
           platformBinaryState:(PlatformBinaryState)platformBinaryState
         signingStatusCallback:(SNTSigningStatus (^_Nonnull)())signingStatusCallback
            activationCallback:(nullable ActivationCallbackBlock)activationCallback
    entitlementsFilterCallback:
        (NSDictionary* _Nullable (^_Nullable)(NSDictionary* _Nullable entitlements))
            entitlementsFilterCallback {
  // If the binary is a critical system binary, don't check its signature.
  // The binary was validated at startup when the rule table was initialized.
  SNTCachedDecision* systemCd = [self.ruleTable.criticalSystemBinaries[cd.signingID] copy];
  if (systemCd) {
    systemCd.decisionClientMode = configState.clientMode;
    systemCd.decisionTemporaryMonitorMode = configState.inTemporaryMonitorMode;
    return systemCd;
  }

  if (!cd.sha256) {
    cd.sha256 = fileInfo.SHA256;
  }
  cd.signingStatus = signingStatusCallback();
  cd.platformBinary = (platformBinaryState == PlatformBinaryState::kRuntimeTrue);
  cd.decisionClientMode = configState.clientMode;
  cd.decisionTemporaryMonitorMode = configState.inTemporaryMonitorMode;
  cd.quarantineURL = fileInfo.quarantineDataURL;

  // Static validation is expensive, so it runs at most once per identity — but
  // only outcomes that cannot change while the identity is valid are recorded.
  OSStatus csStatus;
  if (cd.codesignValidationStatus) {
    csStatus = (OSStatus)cd.codesignValidationStatus.intValue;
    if (csStatus != errSecSuccess) {
      ApplyCodesignValidationFailure(cd, csStatus);
    }
  } else {
    // Grab the code signature, if there's an error don't try to capture
    // any of the signature details.
    // TODO(mlw): MOLCodesignChecker should be updated to still grab signing information
    // even if validity check fails. Once that is done, this code can be updated to grab
    // cert information so that it can still be reported to the sync server.
    NSError* csInfoError;
    MOLCodesignChecker* csInfo = [fileInfo codesignCheckerWithError:&csInfoError];
    csStatus = csInfoError ? (OSStatus)csInfoError.code : errSecSuccess;
    if (csInfoError) {
      // Record an unsigned verdict only when the kernel agrees the executable itself
      // carries no signature, so the recorded state describes this vnode. Other
      // failures are left unrecorded and re-derived on the next execution.
      if (csStatus == errSecCSUnsigned && cd.signingStatus == SNTSigningStatusUnsigned) {
        cd.codesignValidationStatus = @(errSecCSUnsigned);
      }
      ApplyCodesignValidationFailure(cd, csStatus);
    } else {
      cd.codesignValidationStatus = @(errSecSuccess);
      UpdateCachedDecisionSigningInfo(cd, csInfo, entitlementsFilterCallback);
    }
  }

  SNTRule* rule = [self.ruleTable executionRuleForIdentifiers:CreateRuleIDs(cd) useCache:YES];
  if (rule) {
    // If we have a rule match we don't need to process any further.
    if ([self decision:cd
                             forRule:rule
                 withTransitiveRules:self.configurator.enableTransitiveRules
                          failClosed:configState.failClosed
            andCELActivationCallback:activationCallback]) {
      return cd;
    }
  }

  if ([self.configurator enableBadSignatureProtection] && csStatus != errSecSuccess &&
      csStatus != errSecCSUnsigned) {
    cd.decisionExtra =
        [NSString stringWithFormat:@"Blocked due to signature error: %ld", (long)csStatus];
    cd.decision = SNTEventStateBlockCertificate;
    return cd;
  }

  if ([self evaluateCELFallbackExpressions:cd
                                failClosed:configState.failClosed
                        activationCallback:activationCallback]) {
    return cd;
  }

  if (platformBinaryState == PlatformBinaryState::kRuntimeTrue) {
    cd.decisionExtra = @"Platform Binary";
    cd.decision = SNTEventStateAllowPlatform;
    return cd;
  }

  NSString* msg = [self fileIsScopeBlocked:fileInfo imageCPUType:imageCPUType];
  if (msg) {
    cd.decisionExtra = msg;
    cd.decision = SNTEventStateBlockScope;
    return cd;
  }

  msg = [self fileIsScopeAllowed:fileInfo];
  if (msg) {
    cd.decisionExtra = msg;
    cd.decision = SNTEventStateAllowScope;
    return cd;
  }

  switch (configState.clientMode) {
    case SNTClientModeMonitor: cd.decision = SNTEventStateAllowUnknown; return cd;
    case SNTClientModeStandalone:
      // Standalone has no expression to name a method, so accept either. Where
      // no key is attached this is Touch ID, exactly as before; where one is,
      // the user gets the choice. That matters most on the desktop and
      // clamshell Macs that have no Touch ID at all.
      cd.holdAndAsk = YES;
      cd.authorizationMethod = SNTAuthorizationMethodPresence;
      [[fallthrough]];
    case SNTClientModeLockdown: cd.decision = SNTEventStateBlockUnknown; return cd;
    default: cd.decision = SNTEventStateBlockUnknown; return cd;
  }
}

- (nonnull SNTCachedDecision*)decisionForFileInfo:(nonnull SNTFileInfo*)fileInfo
                                    targetProcess:(nonnull const es_process_t*)targetProc
                                     imageCPUType:(cpu_type_t)imageCPUType
                                      configState:(nonnull SNTConfigState*)configState
                               activationCallback:
                                   (nullable ActivationCallbackBlock)activationCallback
                                   cachedDecision:(nullable SNTCachedDecision*)existingDecision {
  PlatformBinaryState pbs = targetProc->is_platform_binary ? PlatformBinaryState::kRuntimeTrue
                                                           : PlatformBinaryState::kRuntimeFalse;

  const char* entitlementsFilterTeamID = NULL;
  SNTCachedDecision* cd;

  if (existingDecision) {
    cd = [[SNTCachedDecision alloc] initWithCachedIdentity:existingDecision];
    // Derive entitlementsFilterTeamID from the cached decision. The cd.teamID
    // was originally set under the same guards used in the else branch
    // (CS_SIGNED, CS_VALID, signing_id exists, team_id exists), so a non-nil
    // teamID implies all those conditions were satisfied.
    if (cd.teamID.length) {
      entitlementsFilterTeamID = cd.teamID.UTF8String;
    } else if (targetProc->is_platform_binary) {
      entitlementsFilterTeamID = "platform";
    }
  } else {
    cd = [[SNTCachedDecision alloc] init];

    if (targetProc->codesigning_flags & CS_SIGNED && targetProc->codesigning_flags & CS_VALID) {
      if (targetProc->signing_id.length > 0) {
        cd.rawSigningID = santa::StringTokenToNSString(targetProc->signing_id);
        if (targetProc->team_id.length > 0) {
          entitlementsFilterTeamID = targetProc->team_id.data;
          cd.teamID = santa::StringTokenToNSString(targetProc->team_id);
          cd.signingID =
              [NSString stringWithFormat:@"%@:%@", cd.teamID,
                                         santa::StringTokenToNSString(targetProc->signing_id)];
        } else if (targetProc->is_platform_binary) {
          entitlementsFilterTeamID = "platform";
          cd.signingID =
              [NSString stringWithFormat:@"platform:%@",
                                         santa::StringTokenToNSString(targetProc->signing_id)];
        }
      }

      // Only consider the CDHash for processes where the kernel will
      // refuse invalid pages or kill the process if a page is loaded that
      // does not match its CodeDirectory slot hash.
      if (santa::CdhashStrictlyEnforced(targetProc->codesigning_flags)) {
        static NSString* const kCDHashFormatString = @"%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x"
                                                      "%02x%02x%02x%02x%02x%02x%02x%02x%02x%02x";

        const uint8_t* buf = targetProc->cdhash;
        cd.cdhash = [[NSString alloc]
            initWithFormat:kCDHashFormatString, buf[0], buf[1], buf[2], buf[3], buf[4], buf[5],
                           buf[6], buf[7], buf[8], buf[9], buf[10], buf[11], buf[12], buf[13],
                           buf[14], buf[15], buf[16], buf[17], buf[18], buf[19]];
      }
    }
  }

  return [self decisionForFileInfo:fileInfo
      imageCPUType:imageCPUType
      configState:configState
      cachedDecision:cd
      platformBinaryState:pbs
      signingStatusCallback:^SNTSigningStatus {
        uint32_t csFlags = targetProc->codesigning_flags;
        // CS_KILLED, and CS_KILL without CS_VALID on native arm64, identify
        // images the kernel rejected even if CS_SIGNED has already been cleared.
        if (santa::KernelWillKillForCodeSigning(csFlags, imageCPUType)) {
          return SNTSigningStatusInvalid;
        } else if ((csFlags & CS_SIGNED) == 0) {
          return SNTSigningStatusUnsigned;
        } else if ((csFlags & CS_VALID) == 0) {
          return SNTSigningStatusInvalid;
        } else if ((csFlags & CS_ADHOC) == CS_ADHOC) {
          return SNTSigningStatusAdhoc;
        } else if ((csFlags & CS_DEV_CODE) == CS_DEV_CODE) {
          return SNTSigningStatusDevelopment;
        } else {
          return SNTSigningStatusProduction;
        }
      }
      activationCallback:activationCallback
      entitlementsFilterCallback:^NSDictionary*(NSDictionary* entitlements) {
        return entitlementsFilter_->Filter(entitlementsFilterTeamID, entitlements);
      }];
}

///
///  Checks whether the file at @c path is in-scope for checking with Santa.
///
///  Files that are out of scope:
///    + Files in an allowed path.
///
///  @return @c nil if the file is in scope, otherwise a string describing why
///  it is out of scope.
///
- (NSString*)fileIsScopeAllowed:(SNTFileInfo*)fi {
  if (!fi) return nil;

  // Determine if file is within an allowed path. Guard on a non-nil regex:
  // rangeOfFirstMatchInString: returns a zeroed NSRange (location 0, not
  // NSNotFound) when messaged on a nil regex, which would otherwise read as a
  // spurious match.
  NSRegularExpression* re = [self.configurator allowedPathRegex];
  if (re) {
    NSString* path = fi.path;
    if ([re rangeOfFirstMatchInString:path options:0 range:NSMakeRange(0, path.length)].location !=
        NSNotFound) {
      return @"Allowed Path Regex";
    }
  }

  return nil;
}

- (NSString*)fileIsScopeBlocked:(SNTFileInfo*)fi imageCPUType:(cpu_type_t)imageCPUType {
  if (!fi) return nil;

  // Guard on a non-nil regex; see fileIsScopeAllowed: for why the nil case
  // must be handled explicitly with rangeOfFirstMatchInString:.
  NSRegularExpression* re = [self.configurator blockedPathRegex];
  if (re) {
    NSString* path = fi.path;
    if ([re rangeOfFirstMatchInString:path options:0 range:NSMakeRange(0, path.length)].location !=
        NSNotFound) {
      return @"Blocked Path Regex";
    }
  }

  // The kernel hard-enforces __PAGEZERO for every image it loads except i386,
  // which it exempts under #if __x86_64__ (bsd/kern/mach_loader.c). Gate on the
  // CPU type of the image that actually executed, so this applies exactly where
  // the kernel leaves off. isMissingPageZero reads the file's i386 slice, which
  // a universal binary can carry alongside the slice that ran.
  if (imageCPUType == CPU_TYPE_X86 && [self.configurator enablePageZeroProtection] &&
      fi.isMissingPageZero) {
    return @"Missing __PAGEZERO";
  }

  return nil;
}

@end
