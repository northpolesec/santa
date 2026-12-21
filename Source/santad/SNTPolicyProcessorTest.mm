/// Copyright 2024 Google Inc. All rights reserved.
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

#import <EndpointSecurity/EndpointSecurity.h>
#import <Foundation/Foundation.h>
#include <Kernel/kern/cs_blobs.h>
#import <OCMock/OCMock.h>
#import <XCTest/XCTest.h>

#include <vector>

#import "Source/common/SNTCELFallbackRule.h"
#import "Source/common/SNTCachedDecision.h"
#import "Source/common/SNTCommonEnums.h"
#import "Source/common/SNTConfigState.h"
#import "Source/common/SNTConfigurator.h"
#import "Source/common/SNTFileInfo.h"
#import "Source/common/SNTRule.h"
#import "Source/common/SNTRuleIdentifiers.h"
#import "Source/common/TestUtils.h"
#import "Source/common/cel/Activation.h"
#include "Source/common/cel/CELV1.h"
#include "Source/santad/CELv2Engine.h"
#import "Source/santad/DataLayer/SNTRuleTable.h"
#include "Source/santad/EntitlementsFilter.h"

#include "cel/v1.pb.h"

extern struct RuleIdentifiers CreateRuleIDs(SNTCachedDecision* cd);

@interface SNTPolicyProcessor (Testing)
@property SNTConfigurator* configurator;
- (BOOL)evaluateCELFallbackExpressions:(SNTCachedDecision*)cd
                            failClosed:(BOOL)failClosed
                    activationCallback:(ActivationCallbackBlock)activationCallback;
- (void)compileFallbackRules:(NSArray<SNTCELFallbackRule*>*)rules;
- (NSString*)fileIsScopeAllowed:(SNTFileInfo*)fi;
- (NSString*)fileIsScopeBlocked:(SNTFileInfo*)fi imageCPUType:(cpu_type_t)imageCPUType;
@end

static BOOL CompareMaybeNilStrings(NSString* s1, NSString* s2) {
  return (!s1 && !s2) || [s1 isEqualToString:s2];
}

static BOOL RuleIdentifiersAreEqual(struct RuleIdentifiers r1, struct RuleIdentifiers r2) {
  BOOL res = CompareMaybeNilStrings(r1.cdhash, r2.cdhash);
  XCTAssertTrue(res, "cdhash mismatch: got: %@, want: %@", r1.cdhash, r2.cdhash);

  res = CompareMaybeNilStrings(r1.binarySHA256, r2.binarySHA256) && res;
  XCTAssertTrue(res, "binarySHA256 mismatch: got: %@, want: %@", r1.binarySHA256, r2.binarySHA256);

  res = CompareMaybeNilStrings(r1.signingID, r2.signingID) && res;
  XCTAssertTrue(res, "signingID mismatch: got: %@, want: %@", r1.signingID, r2.signingID);

  res = CompareMaybeNilStrings(r1.certificateSHA256, r2.certificateSHA256) && res;
  XCTAssertTrue(res, "certificateSHA256 mismatch: got: %@, want: %@", r1.certificateSHA256,
                r2.certificateSHA256);

  res = CompareMaybeNilStrings(r1.teamID, r2.teamID) && res;
  XCTAssertTrue(res, "teamID mismatch: got: %@, want: %@", r1.teamID, r2.teamID);

  return res;
}

@interface SNTPolicyProcessorTest : XCTestCase
@property SNTPolicyProcessor* processor;
@end

@implementation SNTPolicyProcessorTest
- (void)setUp {
  self.processor = [[SNTPolicyProcessor alloc] init];
}

- (void)tearDown {
  [[SNTConfigurator configurator] setSyncServerCELFallbackRules:@[]];
}

- (void)testRule:(SNTRule*)rule
     transitiveRules:(BOOL)transitiveRules
               final:(BOOL)final
             matches:(BOOL)matches
              silent:(BOOL)silent
    expectedDecision:(SNTEventState)decision {
  SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
  if (matches) {
    switch (rule.type) {
      case SNTRuleTypeBinary: cd.sha256 = rule.identifier; break;
      case SNTRuleTypeCertificate: cd.certSHA256 = rule.identifier; break;
      case SNTRuleTypeCDHash: cd.cdhash = rule.identifier; break;
      default: break;
    }
  } else {
    switch (rule.type) {
      case SNTRuleTypeBinary:
        cd.sha256 = @"2334567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
        break;
      case SNTRuleTypeCertificate:
        cd.certSHA256 = @"2234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
        break;
      case SNTRuleTypeCDHash: cd.cdhash = @"b023fbe5361a5bbd793dc3889556e93f41ec9bb8"; break;
      default: break;
    }
  }
  BOOL decisionIsFinal = [self.processor decision:cd
                                          forRule:rule
                              withTransitiveRules:transitiveRules
                                       failClosed:NO
                         andCELActivationCallback:nil];
  XCTAssertEqual(cd.decision, decision);
  XCTAssertEqual(decisionIsFinal, final);
  XCTAssertEqual(cd.silentBlockGUI, silent);
  XCTAssertEqual(cd.silentBlockTTY, silent);
}

- (void)testDecisionForBlockByCDHashRuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"CDHASH",
    @"identifier" : @"a023fbe5361a5bbd793dc3889556e93f41ec9bb8",
    @"policy" : @"BLOCKLIST"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateBlockCDHash];
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateBlockCDHash];
}

- (void)testDecisionForSilentBlockByCDHashRuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"CDHASH",
    @"identifier" : @"a023fbe5361a5bbd793dc3889556e93f41ec9bb8",
    @"policy" : @"SILENT_BLOCKLIST"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:YES
      expectedDecision:SNTEventStateBlockCDHash];
  // Ensure that nothing changes when disabling transitive rules.
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:YES
      expectedDecision:SNTEventStateBlockCDHash];
}

// SILENT_GUI_BLOCKLIST and SILENT_TTY_BLOCKLIST suppress only one notification
// channel, so the two flags must be asserted independently rather than via the
// shared `silent:` helper (which expects them to match).
- (void)testDecisionForSilentGUIBlock {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"CDHASH",
    @"identifier" : @"a023fbe5361a5bbd793dc3889556e93f41ec9bb8",
    @"policy" : @"SILENT_GUI_BLOCKLIST"
  }
                                                error:nil];
  XCTAssertNotNil(rule, "invalid test rule dictionary");

  SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
  cd.cdhash = rule.identifier;
  [self.processor decision:cd
                       forRule:rule
           withTransitiveRules:YES
                    failClosed:NO
      andCELActivationCallback:nil];
  XCTAssertEqual(cd.decision, SNTEventStateBlockCDHash);
  XCTAssertTrue(cd.silentBlockGUI);
  XCTAssertFalse(cd.silentBlockTTY);
}

- (void)testDecisionForSilentTTYBlock {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"CDHASH",
    @"identifier" : @"a023fbe5361a5bbd793dc3889556e93f41ec9bb8",
    @"policy" : @"SILENT_TTY_BLOCKLIST"
  }
                                                error:nil];
  XCTAssertNotNil(rule, "invalid test rule dictionary");

  SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
  cd.cdhash = rule.identifier;
  [self.processor decision:cd
                       forRule:rule
           withTransitiveRules:YES
                    failClosed:NO
      andCELActivationCallback:nil];
  XCTAssertEqual(cd.decision, SNTEventStateBlockCDHash);
  XCTAssertFalse(cd.silentBlockGUI);
  XCTAssertTrue(cd.silentBlockTTY);
}

- (void)testDecisionForAllowbyCDHashRuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"CDHASH",
    @"identifier" : @"a023fbe5361a5bbd793dc3889556e93f41ec9bb8",
    @"policy" : @"ALLOWLIST"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowCDHash];
  // Ensure that nothing changes when disabling transitive rules.
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowCDHash];
}

- (void)testDecisionForBlockBySHA256RuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"BINARY",
    @"identifier" : @"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    @"policy" : @"BLOCKLIST"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");

  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateBlockBinary];
  // Ensure that nothing changes when disabling transitive rules.
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateBlockBinary];
}

- (void)testDecisionForSilenBlockBySHA256RuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"BINARY",
    @"identifier" : @"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    @"policy" : @"SILENT_BLOCKLIST"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");

  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:YES
      expectedDecision:SNTEventStateBlockBinary];
  // Ensure that nothing changes when disabling transitive rules.
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:YES
      expectedDecision:SNTEventStateBlockBinary];
}

- (void)testDecisionForAllowBySHA256RuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"BINARY",
    @"identifier" : @"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    @"policy" : @"ALLOWLIST"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowBinary];
  // Ensure that nothing changes when disabling transitive rules.
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowBinary];
}

- (void)testDecisionForSigningIDBlockRuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"SIGNINGID",
    @"identifier" : @"ABCDEFGHIJ:ABCDEFGHIJ",
    @"policy" : @"BLOCKLIST"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateBlockSigningID];
  // Ensure that nothing changes when disabling transitive rules.
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateBlockSigningID];
}

// Signing ID rules
- (void)testDecisionForSigningIDSilentBlockRuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"SIGNINGID",
    @"identifier" : @"TEAMID1234:ABCDEFGHIJ",
    @"policy" : @"SILENT_BLOCKLIST"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:YES
      expectedDecision:SNTEventStateBlockSigningID];
  // Ensure that nothing changes when disabling transitive rules.
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:YES
      expectedDecision:SNTEventStateBlockSigningID];
}

- (void)testDecisionForSigningIDAllowRuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"SIGNINGID",
    @"identifier" : @"TEAMID1234:ABCDEFGHIJ",
    @"policy" : @"ALLOWLIST"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowSigningID];
  // Ensure that nothing changes when disabling transitive rules.
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowSigningID];
}

//  Certificate rules
- (void)testDecisionForCertificateBlockRuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"CERTIFICATE",
    @"identifier" : @"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    @"policy" : @"BLOCKLIST"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateBlockCertificate];
  // Ensure that nothing changes when disabling transitive rules.
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateBlockCertificate];
}

- (void)testDecisionForCertificateSilentBlockRuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"CERTIFICATE",
    @"identifier" : @"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    @"policy" : @"SILENT_BLOCKLIST"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:YES
      expectedDecision:SNTEventStateBlockCertificate];
  // Ensure that nothing changes when disabling transitive rules.
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:YES
      expectedDecision:SNTEventStateBlockCertificate];
}

- (void)testDecisionForCertificateAllowRuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"CERTIFICATE",
    @"identifier" : @"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    @"policy" : @"ALLOWLIST"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowCertificate];
  // Ensure that nothing changes when disabling transitive rules.
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowCertificate];
}

// Team ID rules
- (void)testDecisionForTeamIDBlockRuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"TEAMID",
    @"identifier" : @"TEAMID1234",
    @"policy" : @"BLOCKLIST"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateBlockTeamID];
  // Ensure that nothing changes when disabling transitive rules.
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateBlockTeamID];
}

- (void)testDecisionForTeamIDSilentBlockRuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"TEAMID",
    @"identifier" : @"TEAMID1234",
    @"policy" : @"SILENT_BLOCKLIST"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:YES
      expectedDecision:SNTEventStateBlockTeamID];
  // Ensure that nothing changes when disabling transitive rules.
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:YES
      expectedDecision:SNTEventStateBlockTeamID];
}

- (void)testDecisionForTeamIDAllowRuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"TEAMID",
    @"identifier" : @"TEAMID1234",
    @"policy" : @"ALLOWLIST"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowTeamID];
  // Ensure that nothing changes when disabling transitive rules.
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowTeamID];
}

// Compiler rules
// CDHash
- (void)testDecisionForCDHashCompilerRuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"CDHASH",
    @"identifier" : @"a023fbe5361a5bbd793dc3889556e93f41ec9bb8",
    @"policy" : @"ALLOWLIST_COMPILER"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowCompilerCDHash];
  // Ensure disabling transitive rules results in a binary allow
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowCDHash];
}

// SHA256
- (void)testDecisionForSHA256CompilerRuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"BINARY",
    @"identifier" : @"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    @"policy" : @"ALLOWLIST_COMPILER"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowCompilerBinary];
  // Ensure disabling transitive rules results in a binary allow
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowBinary];
}

// SigningID
- (void)testDecisionForSigningIDCompilerRuleMatches {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"SIGNINGID",
    @"identifier" : @"TEAMID1234:ABCDEFGHIJ",
    @"policy" : @"ALLOWLIST_COMPILER"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");
  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowCompilerSigningID];
  // Ensure disabling transitive rules results in a Signing ID allow
  [self testRule:rule
       transitiveRules:NO
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowSigningID];
}

// Decision-level coverage for https://github.com/northpolesec/santa/issues/1123, driven through
// a real SNTRuleTable so the actual lookup SQL is exercised. Every other test in this file mocks
// the rule table or calls -decision:forRule:... directly, so none of them can catch a precedence
// regression.
//
// Scenario: a Go toolchain is unpacked by an existing compiler. The compiler controller writes a
// transitive Binary rule for the new `go`, which is also covered by a Signing ID
// ALLOWLIST_COMPILER rule. Adding that transitive rule must not change the decision -- if the
// Binary-typed transitive rule outranks the Signing ID rule, `go` silently stops being a compiler
// and everything it builds is blocked.
- (void)testDecisionTransitiveRuleDoesNotShadowSigningIDCompilerRule {
  static NSString* const kSHA256 =
      @"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
  static NSString* const kTeamID = @"TEAMID1234";
  static NSString* const kSigningID = @"TEAMID1234:com.example.go";

  // Same assertion with and without the transitive rule present. The pair is the property:
  // writing a transitive rule must be decision-neutral when a compiler rule already covers it.
  for (NSNumber* withTransitiveRule in @[ @NO, @YES ]) {
    FMDatabaseQueue* dbq = [[FMDatabaseQueue alloc] init];
    SNTRuleTable* ruleTable = [[SNTRuleTable alloc] initWithDatabaseQueue:dbq];

    // Partial mock so executionRuleForIdentifiers: runs for real. Only the lazy critical-binary
    // scan is stubbed out -- it spins up an ES client and codesigns system paths, neither of
    // which this test needs.
    id partialRuleTable = OCMPartialMock(ruleTable);
    OCMStub([partialRuleTable criticalSystemBinaries]).andReturn(@{});

    SNTRule* compilerRule = [[SNTRule alloc] initWithDictionary:@{
      @"rule_type" : @"SIGNINGID",
      @"identifier" : kSigningID,
      @"policy" : @"ALLOWLIST_COMPILER",
    }
                                                          error:nil];
    XCTAssertNotNil(compilerRule, @"invalid test rule dictionary");
    NSArray<NSError*>* errs;
    XCTAssertTrue([ruleTable addExecutionRules:@[ compilerRule ]
                                   ruleCleanup:SNTRuleCleanupNone
                                        errors:&errs]);
    XCTAssertNil(errs);
    // Only the database query is under test; keep static rules out of it.
    [ruleTable updateStaticRules:nil];
    if (withTransitiveRule.boolValue) {
      XCTAssertTrue([ruleTable addTransitiveRuleForSHA256:kSHA256 error:nil]);
    }

    id mockConfigurator = OCMClassMock([SNTConfigurator class]);
    OCMStub([mockConfigurator clientMode]).andReturn(SNTClientModeLockdown);
    OCMStub([mockConfigurator enableTransitiveRules]).andReturn(YES);

    SNTPolicyProcessor* processor =
        [[SNTPolicyProcessor alloc] initWithRuleTable:partialRuleTable
                                   entitlementsFilter:santa::EntitlementsFilter::Create(@[], @[])];
    processor.configurator = mockConfigurator;

    id mockFileInfo = OCMClassMock([SNTFileInfo class]);
    OCMStub([mockFileInfo isMachO]).andReturn(YES);
    OCMStub([mockFileInfo SHA256]).andReturn(kSHA256);
    // Signature validation is passed in as already-completed, so the identifiers the lookup sees
    // are exactly the ones set below rather than whatever a real codesign check would produce.
    OCMReject([mockFileInfo codesignCheckerWithError:[OCMArg setTo:nil]]);

    SNTCachedDecision* cached = [[SNTCachedDecision alloc] init];
    cached.sha256 = kSHA256;
    cached.signingID = kSigningID;
    cached.teamID = kTeamID;
    cached.codesignValidationStatus = @(errSecSuccess);

    es_file_t file = MakeESFile("/tmp/go");
    es_process_t proc = MakeESProcess(&file);
    proc.is_platform_binary = false;
    // CS_SIGNED|CS_VALID without ADHOC or DEV_CODE yields SNTSigningStatusProduction, which is
    // what allows Signing ID rules to be considered at all.
    proc.codesigning_flags = CS_SIGNED | CS_VALID;

    SNTConfigState* configState = [[SNTConfigState alloc] initWithConfig:mockConfigurator];

    SNTCachedDecision* cd = [processor decisionForFileInfo:mockFileInfo
                                             targetProcess:&proc
                                              imageCPUType:CPU_TYPE_ARM64
                                               configState:configState
                                        activationCallback:nil
                                            cachedDecision:cached];

    NSString* ctx = withTransitiveRule.boolValue ? @"with transitive rule" : @"baseline";
    XCTAssertEqual(cd.decision, SNTEventStateAllowCompilerSigningID,
                   @"%@: the SigningID compiler rule must win", ctx);
    XCTAssertNotEqual(cd.decision, SNTEventStateAllowTransitive,
                      @"%@: a transitive rule must not shadow the compiler rule", ctx);

    [partialRuleTable stopMocking];
    [mockConfigurator stopMocking];
    [mockFileInfo stopMocking];
  }
}

// Transitive allowlist rules
- (void)testDecisionForTransitiveAllowlistRuleMatches {
  SNTRule* rule = [[SNTRule alloc]
      initWithIdentifier:@"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                   state:SNTRuleStateAllowTransitive
                    type:SNTRuleTypeBinary];

  [self testRule:rule
       transitiveRules:YES
                 final:YES
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateAllowTransitive];
  // Ensure that a transitive allowlist rule results in an
  // SNTEventStateUnknown if transitive rules are disabled.
  [self testRule:rule
       transitiveRules:NO
                 final:NO
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateUnknown];
}

- (void)testEnsureANonMatchingRuleResultsInUnknown {
  // Set to an invalid state
  SNTRule* rule = [[SNTRule alloc]
      initWithIdentifier:@"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                   state:static_cast<SNTRuleState>(88888)
                    type:SNTRuleTypeBinary];

  [self testRule:rule
       transitiveRules:YES
                 final:NO
               matches:NO
                silent:NO
      expectedDecision:SNTEventStateUnknown];

  [self testRule:rule
       transitiveRules:NO
                 final:NO
               matches:YES
                silent:NO
      expectedDecision:SNTEventStateUnknown];
}

- (void)testEnsureCustomURLAndMessageAreSet {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"BINARY",
    @"identifier" : @"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    @"policy" : @"ALLOWLIST",
    @"custom_msg" : @"Custom Message",
    @"custom_url" : @"https://example.com"
  }
                                                error:nil];

  XCTAssertNotNil(rule, "invalid test rule dictionary");

  SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
  cd.sha256 = rule.identifier;

  [self.processor decision:cd
                       forRule:rule
           withTransitiveRules:YES
                    failClosed:NO
      andCELActivationCallback:nil];

  XCTAssertEqualObjects(cd.customMsg, @"Custom Message");
  XCTAssertEqualObjects(cd.customURL, @"https://example.com");
}

- (void)testCreateRuleIDs {
  SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];

  cd.cdhash = @"mycdhash";
  cd.sha256 = @"myhash";
  cd.signingID = @"mysid";
  cd.certSHA256 = @"mycerthash";
  cd.teamID = @"mytid";

  cd.signingStatus = SNTSigningStatusProduction;
  XCTAssertTrue(RuleIdentifiersAreEqual(CreateRuleIDs(cd), ((struct RuleIdentifiers){
                                                               .cdhash = @"mycdhash",
                                                               .binarySHA256 = @"myhash",
                                                               .signingID = @"mysid",
                                                               .certificateSHA256 = @"mycerthash",
                                                               .teamID = @"mytid",
                                                           })));

  cd.signingStatus = SNTSigningStatusDevelopment;
  XCTAssertTrue(RuleIdentifiersAreEqual(CreateRuleIDs(cd), ((struct RuleIdentifiers){
                                                               .cdhash = @"mycdhash",
                                                               .binarySHA256 = @"myhash",
                                                               .signingID = nil,
                                                               .certificateSHA256 = @"mycerthash",
                                                               .teamID = nil,
                                                           })));

  cd.signingStatus = SNTSigningStatusAdhoc;
  XCTAssertTrue(RuleIdentifiersAreEqual(CreateRuleIDs(cd), ((struct RuleIdentifiers){
                                                               .cdhash = @"mycdhash",
                                                               .binarySHA256 = @"myhash",
                                                               .signingID = nil,
                                                               .certificateSHA256 = nil,
                                                               .teamID = nil,
                                                           })));

  cd.signingStatus = SNTSigningStatusInvalid;
  XCTAssertTrue(RuleIdentifiersAreEqual(CreateRuleIDs(cd), ((struct RuleIdentifiers){
                                                               .cdhash = nil,
                                                               .binarySHA256 = @"myhash",
                                                               .signingID = nil,
                                                               .certificateSHA256 = nil,
                                                               .teamID = nil,
                                                           })));

  cd.signingStatus = SNTSigningStatusUnsigned;
  XCTAssertTrue(RuleIdentifiersAreEqual(CreateRuleIDs(cd), ((struct RuleIdentifiers){
                                                               .cdhash = nil,
                                                               .binarySHA256 = @"myhash",
                                                               .signingID = nil,
                                                               .certificateSHA256 = nil,
                                                               .teamID = nil,
                                                           })));
}

- (void)testDecisionBuildsSigningIDAndTeamIDFromProcess {
  // The cached decision's teamID/signingID are built from the target process's
  // team_id/signing_id string tokens, with signingID formatted as
  // "teamID:signingID". Characterizes that format across the token conversion.
  id mockRuleTable = OCMClassMock([SNTRuleTable class]);
  SNTPolicyProcessor* processor =
      [[SNTPolicyProcessor alloc] initWithRuleTable:mockRuleTable
                                 entitlementsFilter:santa::EntitlementsFilter::Create(@[], @[])];

  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithPath:@"/bin/ls"];
  XCTAssertNotNil(fi);

  es_file_t file = MakeESFile("/bin/ls");
  es_process_t proc = MakeESProcess(&file);
  proc.codesigning_flags = CS_SIGNED | CS_VALID;
  proc.signing_id = MakeESStringToken("com.apple.ls");
  proc.team_id = MakeESStringToken("EQHXZ8M8AV");

  SNTConfigState* configState =
      [[SNTConfigState alloc] initWithConfig:[SNTConfigurator configurator]];

  SNTCachedDecision* cd = [processor decisionForFileInfo:fi
                                           targetProcess:&proc
                                            imageCPUType:CPU_TYPE_ARM64
                                             configState:configState
                                      activationCallback:nil
                                          cachedDecision:nil];

  XCTAssertEqualObjects(cd.teamID, @"EQHXZ8M8AV");
  XCTAssertEqualObjects(cd.signingID, @"EQHXZ8M8AV:com.apple.ls");
  XCTAssertEqualObjects(cd.rawSigningID, @"com.apple.ls");
  // /bin/ls validates cleanly, so the fresh path must record the success. This
  // is the sole production write of the property the whole feature consumes.
  XCTAssertEqualObjects(cd.codesignValidationStatus, @(errSecSuccess));
}

- (void)testDecisionReusesCompletedCodesignValidation {
  // Each case is a validation that already completed and produced no
  // certificate, so certSHA256 cannot distinguish it from "never validated".
  NSArray<NSDictionary*>* cases = @[
    @{
      // Ad-hoc, linker-signed: valid signature, no certificate.
      @"status" : @(errSecSuccess),
      @"codesigning_flags" : @(CS_SIGNED | CS_VALID | CS_ADHOC | CS_LINKER_SIGNED),
      @"expected_signing_status" : @(SNTSigningStatusAdhoc),
      @"expected_extra" : [NSNull null],
    },
    @{
      @"status" : @(errSecCSUnsigned),
      @"codesigning_flags" : @0,
      @"expected_signing_status" : @(SNTSigningStatusUnsigned),
      @"expected_extra" : [NSString
          stringWithFormat:@"Signature ignored due to error: %ld", (long)errSecCSUnsigned],
    },
  ];

  for (NSDictionary* testCase in cases) {
    id mockRuleTable = OCMClassMock([SNTRuleTable class]);
    SNTPolicyProcessor* processor =
        [[SNTPolicyProcessor alloc] initWithRuleTable:mockRuleTable
                                   entitlementsFilter:santa::EntitlementsFilter::Create(@[], @[])];
    id mockConfigurator = OCMClassMock([SNTConfigurator class]);
    OCMStub([mockConfigurator clientMode]).andReturn(SNTClientModeMonitor);
    processor.configurator = mockConfigurator;

    id mockFileInfo = OCMClassMock([SNTFileInfo class]);
    // The assertion that matters: static validation must not run again.
    OCMReject([mockFileInfo codesignCheckerWithError:[OCMArg setTo:nil]]);
    OCMStub([mockFileInfo isMachO]).andReturn(YES);

    SNTCachedDecision* cached = [[SNTCachedDecision alloc] init];
    cached.sha256 = @"a326a1fb48074202e9ad41e4cd1e389eeea372c8c6f7d7e80da81176d5d9430e";
    cached.codesignValidationStatus = testCase[@"status"];

    es_file_t file = MakeESFile("/tmp/rg");
    es_process_t proc = MakeESProcess(&file);
    proc.is_platform_binary = false;
    proc.codesigning_flags = [testCase[@"codesigning_flags"] unsignedIntValue];
    SNTConfigState* configState = [[SNTConfigState alloc] initWithConfig:mockConfigurator];

    SNTCachedDecision* cd = [processor decisionForFileInfo:mockFileInfo
                                             targetProcess:&proc
                                              imageCPUType:CPU_TYPE_ARM64
                                               configState:configState
                                        activationCallback:nil
                                            cachedDecision:cached];

    XCTAssertEqualObjects(cd.codesignValidationStatus, testCase[@"status"]);
    XCTAssertEqual(cd.signingStatus,
                   (SNTSigningStatus)[testCase[@"expected_signing_status"] integerValue]);
    XCTAssertEqual(cd.decision, SNTEventStateAllowUnknown);

    id expectedExtra = testCase[@"expected_extra"];
    if (expectedExtra == [NSNull null]) {
      XCTAssertNil(cd.decisionExtra);
    } else {
      XCTAssertEqualObjects(cd.decisionExtra, expectedExtra);
    }

    OCMVerifyAll(mockFileInfo);
    [mockFileInfo stopMocking];
    [mockConfigurator stopMocking];
    [mockRuleTable stopMocking];
  }
}

- (void)testDecisionForUnparseableExecutable {
  // An executable Santa cannot parse as Mach-O is evaluated against rules and
  // the client-mode default like any other executable.
  NSArray<NSDictionary*>* cases = @[
    @{
      @"mode" : @(SNTClientModeLockdown),
      @"expected_decision" : @(SNTEventStateBlockUnknown),
    },
    @{
      @"mode" : @(SNTClientModeMonitor),
      @"expected_decision" : @(SNTEventStateAllowUnknown),
    },
  ];

  for (NSDictionary* testCase in cases) {
    id mockRuleTable = OCMClassMock([SNTRuleTable class]);
    SNTPolicyProcessor* processor =
        [[SNTPolicyProcessor alloc] initWithRuleTable:mockRuleTable
                                   entitlementsFilter:santa::EntitlementsFilter::Create(@[], @[])];
    id mockConfigurator = OCMClassMock([SNTConfigurator class]);
    OCMStub([mockConfigurator clientMode])
        .andReturn((SNTClientMode)[testCase[@"mode"] integerValue]);
    processor.configurator = mockConfigurator;

    id mockFileInfo = OCMClassMock([SNTFileInfo class]);
    // The scope check no longer consults isMachO, so the decision path never
    // parses the file's headers. This pins that.
    OCMReject([mockFileInfo isMachO]);

    SNTCachedDecision* cached = [[SNTCachedDecision alloc] init];
    cached.sha256 = @"a326a1fb48074202e9ad41e4cd1e389eeea372c8c6f7d7e80da81176d5d9430e";
    cached.codesignValidationStatus = @(errSecSuccess);

    es_file_t file = MakeESFile("/tmp/unparseable");
    es_process_t proc = MakeESProcess(&file);
    proc.is_platform_binary = false;
    proc.codesigning_flags = CS_SIGNED | CS_VALID | CS_ADHOC | CS_LINKER_SIGNED;
    SNTConfigState* configState = [[SNTConfigState alloc] initWithConfig:mockConfigurator];

    SNTCachedDecision* cd = [processor decisionForFileInfo:mockFileInfo
                                             targetProcess:&proc
                                              imageCPUType:CPU_TYPE_ARM64
                                               configState:configState
                                        activationCallback:nil
                                            cachedDecision:cached];

    XCTAssertEqual(cd.decision, (SNTEventState)[testCase[@"expected_decision"] integerValue]);
    XCTAssertNil(cd.decisionExtra);

    OCMVerifyAll(mockFileInfo);
    [mockFileInfo stopMocking];
    [mockConfigurator stopMocking];
    [mockRuleTable stopMocking];
  }
}

// Standalone has no expression to name an authorization method, so it must ask
// for presence: Touch ID or a security key, whichever the Mac has.
- (void)testStandaloneHoldsForPresence {
  id mockRuleTable = OCMClassMock([SNTRuleTable class]);
  SNTPolicyProcessor* processor =
      [[SNTPolicyProcessor alloc] initWithRuleTable:mockRuleTable
                                 entitlementsFilter:santa::EntitlementsFilter::Create(@[], @[])];
  id mockConfigurator = OCMClassMock([SNTConfigurator class]);
  OCMStub([mockConfigurator clientMode]).andReturn(SNTClientModeStandalone);
  processor.configurator = mockConfigurator;

  id mockFileInfo = OCMClassMock([SNTFileInfo class]);

  SNTCachedDecision* cached = [[SNTCachedDecision alloc] init];
  cached.sha256 = @"a326a1fb48074202e9ad41e4cd1e389eeea372c8c6f7d7e80da81176d5d9430e";
  cached.codesignValidationStatus = @(errSecSuccess);

  es_file_t file = MakeESFile("/tmp/unknown");
  es_process_t proc = MakeESProcess(&file);
  proc.is_platform_binary = false;
  proc.codesigning_flags = CS_SIGNED | CS_VALID;
  SNTConfigState* configState = [[SNTConfigState alloc] initWithConfig:mockConfigurator];

  SNTCachedDecision* cd = [processor decisionForFileInfo:mockFileInfo
                                           targetProcess:&proc
                                            imageCPUType:CPU_TYPE_ARM64
                                             configState:configState
                                      activationCallback:nil
                                          cachedDecision:cached];

  XCTAssertTrue(cd.holdAndAsk);
  XCTAssertEqual(cd.authorizationMethod, SNTAuthorizationMethodPresence);

  [mockFileInfo stopMocking];
  [mockConfigurator stopMocking];
  [mockRuleTable stopMocking];
}

- (void)testDecisionBlocksFreshCodesignValidationFailure {
  // A signature failure is not recorded, so it must be re-derived on every
  // execution. Also the only coverage of the fresh failure path.
  id mockRuleTable = OCMClassMock([SNTRuleTable class]);
  SNTPolicyProcessor* processor =
      [[SNTPolicyProcessor alloc] initWithRuleTable:mockRuleTable
                                 entitlementsFilter:santa::EntitlementsFilter::Create(@[], @[])];
  id mockConfigurator = OCMClassMock([SNTConfigurator class]);
  OCMStub([mockConfigurator clientMode]).andReturn(SNTClientModeMonitor);
  OCMStub([mockConfigurator enableBadSignatureProtection]).andReturn(YES);
  processor.configurator = mockConfigurator;

  NSError* csError = [NSError errorWithDomain:NSOSStatusErrorDomain
                                         code:errSecCSSignatureFailed
                                     userInfo:nil];
  id mockFileInfo = OCMClassMock([SNTFileInfo class]);
  OCMExpect([mockFileInfo codesignCheckerWithError:[OCMArg setTo:csError]]).andReturn(nil);
  OCMStub([mockFileInfo isMachO]).andReturn(YES);
  OCMStub([mockFileInfo SHA256])
      .andReturn(@"a326a1fb48074202e9ad41e4cd1e389eeea372c8c6f7d7e80da81176d5d9430e");

  es_file_t file = MakeESFile("/tmp/invalid-signature");
  es_process_t proc = MakeESProcess(&file);
  proc.is_platform_binary = false;
  proc.codesigning_flags = CS_SIGNED;
  SNTConfigState* configState = [[SNTConfigState alloc] initWithConfig:mockConfigurator];

  SNTCachedDecision* cd = [processor decisionForFileInfo:mockFileInfo
                                           targetProcess:&proc
                                            imageCPUType:CPU_TYPE_ARM64
                                             configState:configState
                                      activationCallback:nil
                                          cachedDecision:nil];

  XCTAssertEqual(cd.decision, SNTEventStateBlockCertificate);
  XCTAssertEqual(cd.signingStatus, SNTSigningStatusInvalid);
  XCTAssertEqualObjects(cd.decisionExtra,
                        ([NSString stringWithFormat:@"Blocked due to signature error: %ld",
                                                    (long)errSecCSSignatureFailed]));
  // The failure must NOT be recorded: the next execution has to re-derive it.
  XCTAssertNil(cd.codesignValidationStatus);
  OCMVerifyAll(mockFileInfo);
  [mockFileInfo stopMocking];
  [mockConfigurator stopMocking];
  [mockRuleTable stopMocking];
}

- (void)testDecisionDoesNotBlockReusedUnsignedValidation {
  // errSecCSUnsigned is carved out of bad signature protection: an unsigned
  // binary is not a signature failure. Without that carve-out the setting
  // would block every unsigned binary on the endpoint.
  id mockRuleTable = OCMClassMock([SNTRuleTable class]);
  SNTPolicyProcessor* processor =
      [[SNTPolicyProcessor alloc] initWithRuleTable:mockRuleTable
                                 entitlementsFilter:santa::EntitlementsFilter::Create(@[], @[])];
  id mockConfigurator = OCMClassMock([SNTConfigurator class]);
  OCMStub([mockConfigurator clientMode]).andReturn(SNTClientModeMonitor);
  OCMStub([mockConfigurator enableBadSignatureProtection]).andReturn(YES);
  processor.configurator = mockConfigurator;

  id mockFileInfo = OCMClassMock([SNTFileInfo class]);
  OCMReject([mockFileInfo codesignCheckerWithError:[OCMArg setTo:nil]]);
  OCMStub([mockFileInfo isMachO]).andReturn(YES);

  SNTCachedDecision* cached = [[SNTCachedDecision alloc] init];
  cached.sha256 = @"a326a1fb48074202e9ad41e4cd1e389eeea372c8c6f7d7e80da81176d5d9430e";
  cached.codesignValidationStatus = @(errSecCSUnsigned);

  es_file_t file = MakeESFile("/tmp/unsigned-tool");
  es_process_t proc = MakeESProcess(&file);
  proc.is_platform_binary = false;
  proc.codesigning_flags = 0;
  SNTConfigState* configState = [[SNTConfigState alloc] initWithConfig:mockConfigurator];

  SNTCachedDecision* cd = [processor decisionForFileInfo:mockFileInfo
                                           targetProcess:&proc
                                            imageCPUType:CPU_TYPE_ARM64
                                             configState:configState
                                      activationCallback:nil
                                          cachedDecision:cached];

  XCTAssertEqual(cd.decision, SNTEventStateAllowUnknown);
  XCTAssertEqual(cd.signingStatus, SNTSigningStatusUnsigned);
  // The failure replay must still happen even though the block does not. These
  // two are easy to conflate when editing that region, so both are pinned.
  XCTAssertEqualObjects(
      cd.decisionExtra,
      ([NSString stringWithFormat:@"Signature ignored due to error: %ld", (long)errSecCSUnsigned]));
  OCMVerifyAll(mockFileInfo);
  [mockFileInfo stopMocking];
  [mockConfigurator stopMocking];
  [mockRuleTable stopMocking];
}

- (void)testDecisionRecordsTemporaryMonitorMode {
  // The effective mode is Monitor either way, so the session flag is the only
  // thing that lets telemetry tell a break-glass window from a Monitor fleet.
  id mockRuleTable = OCMClassMock([SNTRuleTable class]);
  SNTPolicyProcessor* processor =
      [[SNTPolicyProcessor alloc] initWithRuleTable:mockRuleTable
                                 entitlementsFilter:santa::EntitlementsFilter::Create(@[], @[])];
  id mockConfigurator = OCMClassMock([SNTConfigurator class]);
  OCMStub([mockConfigurator clientMode]).andReturn(SNTClientModeMonitor);
  OCMStub([mockConfigurator inTemporaryMonitorMode]).andReturn(YES);
  processor.configurator = mockConfigurator;

  id mockFileInfo = OCMClassMock([SNTFileInfo class]);
  OCMStub([mockFileInfo isMachO]).andReturn(YES);

  SNTCachedDecision* cached = [[SNTCachedDecision alloc] init];
  cached.sha256 = @"a326a1fb48074202e9ad41e4cd1e389eeea372c8c6f7d7e80da81176d5d9430e";
  cached.codesignValidationStatus = @(errSecCSUnsigned);

  es_file_t file = MakeESFile("/tmp/unsigned-tool");
  es_process_t proc = MakeESProcess(&file);
  proc.is_platform_binary = false;
  proc.codesigning_flags = 0;
  SNTConfigState* configState = [[SNTConfigState alloc] initWithConfig:mockConfigurator];

  SNTCachedDecision* cd = [processor decisionForFileInfo:mockFileInfo
                                           targetProcess:&proc
                                            imageCPUType:CPU_TYPE_ARM64
                                             configState:configState
                                      activationCallback:nil
                                          cachedDecision:cached];

  XCTAssertEqual(cd.decision, SNTEventStateAllowUnknown);
  XCTAssertEqual(cd.decisionClientMode, SNTClientModeMonitor);
  XCTAssertTrue(cd.decisionTemporaryMonitorMode);
  [mockFileInfo stopMocking];
  [mockConfigurator stopMocking];
  [mockRuleTable stopMocking];
}

- (void)testDecisionRecordsFreshUnsignedValidation {
  // errSecCSUnsigned is reusable, so a fresh unsigned verdict must be recorded
  // for the next execution to skip.
  id mockRuleTable = OCMClassMock([SNTRuleTable class]);
  SNTPolicyProcessor* processor =
      [[SNTPolicyProcessor alloc] initWithRuleTable:mockRuleTable
                                 entitlementsFilter:santa::EntitlementsFilter::Create(@[], @[])];
  id mockConfigurator = OCMClassMock([SNTConfigurator class]);
  OCMStub([mockConfigurator clientMode]).andReturn(SNTClientModeMonitor);
  processor.configurator = mockConfigurator;

  NSError* csError = [NSError errorWithDomain:NSOSStatusErrorDomain
                                         code:errSecCSUnsigned
                                     userInfo:nil];
  id mockFileInfo = OCMClassMock([SNTFileInfo class]);
  OCMExpect([mockFileInfo codesignCheckerWithError:[OCMArg setTo:csError]]).andReturn(nil);
  OCMStub([mockFileInfo isMachO]).andReturn(YES);
  OCMStub([mockFileInfo SHA256])
      .andReturn(@"a326a1fb48074202e9ad41e4cd1e389eeea372c8c6f7d7e80da81176d5d9430e");

  es_file_t file = MakeESFile("/tmp/unsigned-tool");
  es_process_t proc = MakeESProcess(&file);
  proc.is_platform_binary = false;
  proc.codesigning_flags = 0;
  SNTConfigState* configState = [[SNTConfigState alloc] initWithConfig:mockConfigurator];

  SNTCachedDecision* cd = [processor decisionForFileInfo:mockFileInfo
                                           targetProcess:&proc
                                            imageCPUType:CPU_TYPE_ARM64
                                             configState:configState
                                      activationCallback:nil
                                          cachedDecision:nil];

  XCTAssertEqualObjects(cd.codesignValidationStatus, @(errSecCSUnsigned));
  XCTAssertEqual(cd.decision, SNTEventStateAllowUnknown);
  XCTAssertEqual(cd.signingStatus, SNTSigningStatusUnsigned);
  OCMVerifyAll(mockFileInfo);
  [mockFileInfo stopMocking];
  [mockConfigurator stopMocking];
  [mockRuleTable stopMocking];
}

- (void)testDecisionDoesNotRecordUnsignedVerdictWhenKernelSaysSigned {
  // errSecCSUnsigned is only reusable when the kernel agrees the executable
  // itself carries no signature. When the running image is signed the two
  // sources disagree, so the verdict must not be recorded and the next
  // execution has to re-derive it.
  id mockRuleTable = OCMClassMock([SNTRuleTable class]);
  SNTPolicyProcessor* processor =
      [[SNTPolicyProcessor alloc] initWithRuleTable:mockRuleTable
                                 entitlementsFilter:santa::EntitlementsFilter::Create(@[], @[])];
  id mockConfigurator = OCMClassMock([SNTConfigurator class]);
  OCMStub([mockConfigurator clientMode]).andReturn(SNTClientModeMonitor);
  processor.configurator = mockConfigurator;

  NSError* csError = [NSError errorWithDomain:NSOSStatusErrorDomain
                                         code:errSecCSUnsigned
                                     userInfo:nil];
  id mockFileInfo = OCMClassMock([SNTFileInfo class]);
  OCMExpect([mockFileInfo codesignCheckerWithError:[OCMArg setTo:csError]]).andReturn(nil);
  OCMStub([mockFileInfo isMachO]).andReturn(YES);
  OCMStub([mockFileInfo SHA256])
      .andReturn(@"a326a1fb48074202e9ad41e4cd1e389eeea372c8c6f7d7e80da81176d5d9430e");

  es_file_t file = MakeESFile("/tmp/signed-tool");
  es_process_t proc = MakeESProcess(&file);
  proc.is_platform_binary = false;
  // The kernel loaded a valid signature for this executable, contradicting the
  // static unsigned verdict.
  proc.codesigning_flags = CS_SIGNED | CS_VALID;
  SNTConfigState* configState = [[SNTConfigState alloc] initWithConfig:mockConfigurator];

  SNTCachedDecision* cd = [processor decisionForFileInfo:mockFileInfo
                                           targetProcess:&proc
                                            imageCPUType:CPU_TYPE_ARM64
                                             configState:configState
                                      activationCallback:nil
                                          cachedDecision:nil];

  XCTAssertNil(cd.codesignValidationStatus);
  // The failure effects still apply; only the recording is withheld.
  XCTAssertEqual(cd.signingStatus, SNTSigningStatusInvalid);
  XCTAssertEqualObjects(
      cd.decisionExtra,
      ([NSString stringWithFormat:@"Signature ignored due to error: %ld", (long)errSecCSUnsigned]));
  OCMVerifyAll(mockFileInfo);
  [mockFileInfo stopMocking];
  [mockConfigurator stopMocking];
  [mockRuleTable stopMocking];
}

- (void)testDecisionRevalidatesWhenCachedStatusAbsent {
  // The recorded status gates the skip, not the mere presence of a cached
  // decision: a failure that was deliberately not recorded must be re-derived on
  // the next execution.
  id mockRuleTable = OCMClassMock([SNTRuleTable class]);
  SNTPolicyProcessor* processor =
      [[SNTPolicyProcessor alloc] initWithRuleTable:mockRuleTable
                                 entitlementsFilter:santa::EntitlementsFilter::Create(@[], @[])];
  id mockConfigurator = OCMClassMock([SNTConfigurator class]);
  OCMStub([mockConfigurator clientMode]).andReturn(SNTClientModeMonitor);
  processor.configurator = mockConfigurator;

  NSError* csError = [NSError errorWithDomain:NSOSStatusErrorDomain
                                         code:errSecCSSignatureFailed
                                     userInfo:nil];
  __block int validations = 0;
  id mockFileInfo = OCMClassMock([SNTFileInfo class]);
  OCMStub([mockFileInfo codesignCheckerWithError:[OCMArg setTo:csError]])
      .andDo(^(NSInvocation* inv) {
        validations++;
      })
      .andReturn(nil);
  OCMStub([mockFileInfo isMachO]).andReturn(YES);
  OCMStub([mockFileInfo SHA256])
      .andReturn(@"a326a1fb48074202e9ad41e4cd1e389eeea372c8c6f7d7e80da81176d5d9430e");

  es_file_t file = MakeESFile("/tmp/invalid-signature");
  es_process_t proc = MakeESProcess(&file);
  proc.is_platform_binary = false;
  proc.codesigning_flags = CS_SIGNED;
  SNTConfigState* configState = [[SNTConfigState alloc] initWithConfig:mockConfigurator];

  SNTCachedDecision* first = [processor decisionForFileInfo:mockFileInfo
                                              targetProcess:&proc
                                               imageCPUType:CPU_TYPE_ARM64
                                                configState:configState
                                         activationCallback:nil
                                             cachedDecision:nil];

  XCTAssertNil(first.codesignValidationStatus);
  XCTAssertEqual(validations, 1);

  SNTCachedDecision* second = [processor decisionForFileInfo:mockFileInfo
                                               targetProcess:&proc
                                                imageCPUType:CPU_TYPE_ARM64
                                                 configState:configState
                                          activationCallback:nil
                                              cachedDecision:first];

  XCTAssertEqual(validations, 2, @"an unrecorded failure must be re-derived");
  XCTAssertNil(second.codesignValidationStatus);
  [mockFileInfo stopMocking];
  [mockConfigurator stopMocking];
  [mockRuleTable stopMocking];
}

- (SNTSigningStatus)signingStatusForCodesigningFlags:(uint32_t)csFlags
                                        imageCPUType:(cpu_type_t)imageCPUType {
  id mockRuleTable = OCMClassMock([SNTRuleTable class]);
  SNTPolicyProcessor* processor =
      [[SNTPolicyProcessor alloc] initWithRuleTable:mockRuleTable
                                 entitlementsFilter:santa::EntitlementsFilter::Create(@[], @[])];

  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithPath:@"/bin/ls"];
  XCTAssertNotNil(fi);

  es_file_t file = MakeESFile("/bin/ls");
  es_process_t proc = MakeESProcess(&file);
  proc.codesigning_flags = csFlags;

  SNTConfigState* configState =
      [[SNTConfigState alloc] initWithConfig:[SNTConfigurator configurator]];

  return [processor decisionForFileInfo:fi
                          targetProcess:&proc
                           imageCPUType:imageCPUType
                            configState:configState
                     activationCallback:nil
                         cachedDecision:nil]
      .signingStatus;
}

// CS_KILLED is invalid on every architecture. A CS_KILL-only image is invalid
// for native arm64, where signing is required, but remains unsigned on x86_64.
- (void)testSigningStatusFromCodesigningFlags {
  XCTAssertEqual([self signingStatusForCodesigningFlags:0 imageCPUType:CPU_TYPE_ARM64],
                 SNTSigningStatusUnsigned);
  XCTAssertEqual([self signingStatusForCodesigningFlags:CS_KILLED imageCPUType:CPU_TYPE_ANY],
                 SNTSigningStatusInvalid);
  XCTAssertEqual([self signingStatusForCodesigningFlags:CS_KILL imageCPUType:CPU_TYPE_ARM64],
                 SNTSigningStatusInvalid);
  XCTAssertEqual([self signingStatusForCodesigningFlags:CS_KILL imageCPUType:CPU_TYPE_X86_64],
                 SNTSigningStatusUnsigned);
  XCTAssertEqual([self signingStatusForCodesigningFlags:CS_SIGNED imageCPUType:CPU_TYPE_ANY],
                 SNTSigningStatusInvalid);
  XCTAssertEqual([self signingStatusForCodesigningFlags:CS_SIGNED | CS_VALID | CS_ADHOC
                                           imageCPUType:CPU_TYPE_ANY],
                 SNTSigningStatusAdhoc);
  XCTAssertEqual([self signingStatusForCodesigningFlags:CS_SIGNED | CS_VALID | CS_DEV_CODE
                                           imageCPUType:CPU_TYPE_ANY],
                 SNTSigningStatusDevelopment);
  XCTAssertEqual([self signingStatusForCodesigningFlags:CS_SIGNED | CS_VALID
                                           imageCPUType:CPU_TYPE_ANY],
                 SNTSigningStatusProduction);
}

- (void)testCELDecisions {
  ActivationCallbackBlock activation =
      ^std::unique_ptr<::google::api::expr::runtime::BaseActivation>(bool) {
    auto ef = std::make_unique<santa::cel::CELV1::ExecutableFileT>();
    ef->mutable_signing_time()->set_seconds(1717987200);
    ef->mutable_secure_signing_time()->set_seconds(1717987200);
    return std::make_unique<santa::cel::Activation<santa::cel::CELV1>>(
        std::move(ef),
        ^std::vector<std::string>() {
          return std::vector<std::string>{"arg1", "arg2"};
        },
        ^std::map<std::string, std::string>() {
          return std::map<std::string, std::string>{{"ENV_VARIABLE1", "value1"},
                                                    {"OTHER_ENV_VAR", "value2"}};
        },
        ^std::map<std::string, std::vector<std::string>>() {
          return {};
        },
        ^uid_t() {
          return 0;
        },
        ^std::string() {
          return "/";
        },
        ^std::string() {
          return "/usr/bin/test";
        });
  };

  SNTRule* (^createCELRule)(NSString*) = ^SNTRule*(NSString* celExpr) {
    return [[SNTRule alloc]
           initWithIdentifier:@"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                        state:SNTRuleStateCEL
                         type:SNTRuleTypeBinary
                    customMsg:nil
                    customURL:nil
        eventDetailButtonText:nil
                    timestamp:0
                      comment:nil
                      celExpr:celExpr
               seatbeltPolicy:nil
                       ruleId:0
                        error:NULL];
  };
  {
    SNTRule* r = createCELRule(@"target.signing_time > timestamp(1717987100)");
    SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
    cd.sha256 = r.identifier;
    [self.processor decision:cd
                         forRule:r
             withTransitiveRules:YES
                      failClosed:NO
        andCELActivationCallback:activation];
    XCTAssertEqual(cd.decision, SNTEventStateAllowBinary);
    XCTAssertFalse(cd.silentBlockGUI);
    XCTAssertFalse(cd.silentBlockTTY);
    XCTAssertTrue(cd.cacheable);
  }
  {
    SNTRule* r = createCELRule(@"target.signing_time < timestamp(1717987100)");
    SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
    cd.sha256 = r.identifier;
    [self.processor decision:cd
                         forRule:r
             withTransitiveRules:YES
                      failClosed:NO
        andCELActivationCallback:activation];
    XCTAssertEqual(cd.decision, SNTEventStateBlockBinary);
    XCTAssertFalse(cd.silentBlockGUI);
    XCTAssertFalse(cd.silentBlockTTY);
    XCTAssertTrue(cd.cacheable);
  }
  {
    SNTRule* r = createCELRule(@"'arg1' in args");
    SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
    cd.sha256 = r.identifier;
    [self.processor decision:cd
                         forRule:r
             withTransitiveRules:YES
                      failClosed:NO
        andCELActivationCallback:activation];
    XCTAssertEqual(cd.decision, SNTEventStateAllowBinary);
    XCTAssertFalse(cd.silentBlockGUI);
    XCTAssertFalse(cd.silentBlockTTY);
    XCTAssertFalse(cd.cacheable);
  }
  {
    SNTRule* r = createCELRule(@"has(envs.ENV_VARIABLE1)");
    SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
    cd.sha256 = r.identifier;
    [self.processor decision:cd
                         forRule:r
             withTransitiveRules:YES
                      failClosed:NO
        andCELActivationCallback:activation];
    XCTAssertEqual(cd.decision, SNTEventStateAllowBinary);
    XCTAssertFalse(cd.silentBlockGUI);
    XCTAssertFalse(cd.silentBlockTTY);
    XCTAssertFalse(cd.cacheable);
  }
  {
    SNTRule* r = createCELRule(@"'--inspect' in args ? ALLOWLIST : SILENT_BLOCKLIST");
    SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
    cd.sha256 = r.identifier;
    [self.processor decision:cd
                         forRule:r
             withTransitiveRules:YES
                      failClosed:NO
        andCELActivationCallback:activation];
    XCTAssertEqual(cd.decision, SNTEventStateBlockBinary);
    XCTAssertTrue(cd.silentBlockGUI);
    XCTAssertTrue(cd.silentBlockTTY);
    XCTAssertFalse(cd.cacheable);
  }
  {
    SNTRule* r = createCELRule(@"euid != 0");
    SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
    cd.sha256 = r.identifier;
    [self.processor decision:cd
                         forRule:r
             withTransitiveRules:YES
                      failClosed:NO
        andCELActivationCallback:activation];
    XCTAssertEqual(cd.decision, SNTEventStateBlockBinary);
    XCTAssertFalse(cd.silentBlockGUI);
    XCTAssertFalse(cd.silentBlockTTY);
    XCTAssertFalse(cd.cacheable);
  }
  {
    SNTRule* r = createCELRule(@"cwd != '/Users/foo'");
    SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
    cd.sha256 = r.identifier;
    [self.processor decision:cd
                         forRule:r
             withTransitiveRules:YES
                      failClosed:NO
        andCELActivationCallback:activation];
    XCTAssertEqual(cd.decision, SNTEventStateAllowBinary);
    XCTAssertFalse(cd.silentBlockGUI);
    XCTAssertFalse(cd.silentBlockTTY);
    XCTAssertFalse(cd.cacheable);
  }
  {
    // Evaluation errors are not cacheable.
    SNTRule* r = createCELRule(@"int(args[0]) == 1");
    SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
    cd.sha256 = r.identifier;
    XCTAssertFalse([self.processor decision:cd
                                    forRule:r
                        withTransitiveRules:YES
                                 failClosed:NO
                   andCELActivationCallback:activation]);
    XCTAssertFalse(cd.cacheable);
  }
  {
    SNTRule* r = createCELRule(@"0");
    for (BOOL failClosed : {NO, YES}) {
      SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
      cd.sha256 = r.identifier;
      XCTAssertEqual([self.processor decision:cd
                                          forRule:r
                              withTransitiveRules:YES
                                       failClosed:failClosed
                         andCELActivationCallback:activation],
                     failClosed);
      XCTAssertEqual(cd.decision, failClosed ? SNTEventStateBlockUnknown : SNTEventStateUnknown);
    }
  }
  {
    // Direct seatbelt rule (no CEL), with a non-empty seatbeltPolicy.
    SNTRule* r = [[SNTRule alloc]
           initWithIdentifier:@"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                        state:SNTRuleStateSeatbelt
                         type:SNTRuleTypeBinary
                    customMsg:nil
                    customURL:nil
        eventDetailButtonText:nil
                    timestamp:0
                      comment:nil
                      celExpr:nil
               seatbeltPolicy:@"(version 1)(deny default)"
                       ruleId:0
                        error:NULL];
    XCTAssertNotNil(r);
    XCTAssertEqualObjects(r.seatbeltPolicy, @"(version 1)(deny default)");
    SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
    cd.sha256 = r.identifier;
    [self.processor decision:cd
                         forRule:r
             withTransitiveRules:YES
                      failClosed:NO
        andCELActivationCallback:activation];
    XCTAssertEqual(cd.decision, SNTEventStateBlockBinary);
    XCTAssertTrue(cd.seatbeltRequired);
    XCTAssertFalse(cd.cacheable);
  }
}

// A CEL rule that cannot be evaluated follows the failClosed the caller
// snapshotted with the decision's client mode, not the live configurator's.
- (void)testCELFailureFollowsSnapshottedFailClosed {
  ActivationCallbackBlock activation =
      ^std::unique_ptr<::google::api::expr::runtime::BaseActivation>(bool) {
    return nullptr;
  };
  SNTRule* rule = [[SNTRule alloc]
         initWithIdentifier:@"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                      state:SNTRuleStateCEL
                       type:SNTRuleTypeBinary
                  customMsg:nil
                  customURL:nil
      eventDetailButtonText:nil
                  timestamp:0
                    comment:nil
                    celExpr:@"this is not ( cel"
             seatbeltPolicy:nil
                     ruleId:0
                      error:NULL];
  XCTAssertNotNil(rule);

  for (BOOL failClosed : {NO, YES}) {
    id mockConfigurator = OCMClassMock([SNTConfigurator class]);
    OCMStub([mockConfigurator failClosed]).andReturn(!failClosed);
    self.processor.configurator = mockConfigurator;
    SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
    cd.sha256 = rule.identifier;
    BOOL decided = [self.processor decision:cd
                                    forRule:rule
                        withTransitiveRules:YES
                                 failClosed:failClosed
                   andCELActivationCallback:activation];
    XCTAssertEqual(decided, failClosed);
    XCTAssertEqual(cd.decision, failClosed ? SNTEventStateBlockUnknown : SNTEventStateUnknown);
    [mockConfigurator stopMocking];
  }
}

// A rule whose expression compiles follows failClosed when the callback returns
// no activation, as a rule whose expression doesn't compile does.
- (void)testCELRuleWithoutAnActivationFollowsFailClosed {
  ActivationCallbackBlock activation =
      ^std::unique_ptr<::google::api::expr::runtime::BaseActivation>(bool) {
    return nullptr;
  };
  SNTRule* rule = [[SNTRule alloc]
         initWithIdentifier:@"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                      state:SNTRuleStateCEL
                       type:SNTRuleTypeBinary
                  customMsg:nil
                  customURL:nil
      eventDetailButtonText:nil
                  timestamp:0
                    comment:nil
                    celExpr:@"ALLOWLIST"
             seatbeltPolicy:nil
                     ruleId:0
                      error:NULL];
  XCTAssertNotNil(rule);

  for (BOOL failClosed : {NO, YES}) {
    SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
    cd.sha256 = rule.identifier;
    BOOL decided = [self.processor decision:cd
                                    forRule:rule
                        withTransitiveRules:YES
                                 failClosed:failClosed
                   andCELActivationCallback:activation];
    XCTAssertEqual(decided, failClosed);
    XCTAssertEqual(cd.decision, failClosed ? SNTEventStateBlockUnknown : SNTEventStateUnknown);
  }
}

// In a build without CEL v2, a CEL v2 rule is handled as "evaluator
// unavailable" without asking for an activation, and fallback expressions never
// run.
- (void)testCELv2RuleWithoutCELv2 {
  if (santa::CELv2Engine::Create()) return;

  __block int calls = 0;
  ActivationCallbackBlock activation =
      ^std::unique_ptr<::google::api::expr::runtime::BaseActivation>(bool) {
    calls++;
    return nullptr;
  };
  SNTRule* rule = [[SNTRule alloc]
         initWithIdentifier:@"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                      state:SNTRuleStateCELv2
                       type:SNTRuleTypeBinary
                  customMsg:nil
                  customURL:nil
      eventDetailButtonText:nil
                  timestamp:0
                    comment:nil
                    celExpr:@"ALLOWLIST"
             seatbeltPolicy:nil
                     ruleId:0
                      error:NULL];
  XCTAssertNotNil(rule);

  for (BOOL failClosed : {NO, YES}) {
    SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
    cd.sha256 = rule.identifier;
    BOOL decided = [self.processor decision:cd
                                    forRule:rule
                        withTransitiveRules:YES
                                 failClosed:failClosed
                   andCELActivationCallback:activation];
    XCTAssertEqual(decided, failClosed);
    XCTAssertEqual(cd.decision, failClosed ? SNTEventStateBlockUnknown : SNTEventStateUnknown);
  }

  [self.processor compileFallbackRules:@[ [[SNTCELFallbackRule alloc] initWithCELExpr:@"ALLOWLIST"
                                                                            customMsg:nil
                                                                            customURL:nil
                                                                eventDetailButtonText:nil] ]];
  XCTAssertFalse([self.processor evaluateCELFallbackExpressions:[[SNTCachedDecision alloc] init]
                                                     failClosed:NO
                                             activationCallback:activation]);
  XCTAssertEqual(calls, 0);
}

// A DB CEL rule allows a matching binary, and repeated evaluation of the same
// identity yields the same decision (exercises the compiled-plan cache reuse
// path introduced in SNTPolicyProcessor).
- (void)testDBCELRuleCachedAcrossEvaluations {
  ActivationCallbackBlock activation =
      ^std::unique_ptr<::google::api::expr::runtime::BaseActivation>(bool) {
    auto ef = std::make_unique<santa::cel::CELV1::ExecutableFileT>();
    ef->mutable_signing_time()->set_seconds(1717987200);
    ef->mutable_secure_signing_time()->set_seconds(1717987200);
    return std::make_unique<santa::cel::Activation<santa::cel::CELV1>>(
        std::move(ef),
        ^std::vector<std::string>() {
          return std::vector<std::string>{"arg1", "arg2"};
        },
        ^std::map<std::string, std::string>() {
          return std::map<std::string, std::string>{{"ENV_VARIABLE1", "value1"},
                                                    {"OTHER_ENV_VAR", "value2"}};
        },
        ^std::map<std::string, std::vector<std::string>>() {
          return {};
        },
        ^uid_t() {
          return 0;
        },
        ^std::string() {
          return "/";
        },
        ^std::string() {
          return "/usr/bin/test";
        });
  };

  SNTRule* (^createCELRule)(NSString*) = ^SNTRule*(NSString* celExpr) {
    return [[SNTRule alloc]
           initWithIdentifier:@"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
                        state:SNTRuleStateCEL
                         type:SNTRuleTypeBinary
                    customMsg:nil
                    customURL:nil
        eventDetailButtonText:nil
                    timestamp:0
                      comment:nil
                      celExpr:celExpr
               seatbeltPolicy:nil
                       ruleId:0
                        error:NULL];
  };

  SNTRule* r = createCELRule(@"target.signing_time > timestamp(1717987100)");

  // First evaluation: compile-on-miss populates the plan cache.
  SNTCachedDecision* cd1 = [[SNTCachedDecision alloc] init];
  cd1.sha256 = r.identifier;
  [self.processor decision:cd1
                       forRule:r
           withTransitiveRules:YES
                    failClosed:NO
      andCELActivationCallback:activation];
  XCTAssertEqual(cd1.decision, SNTEventStateAllowBinary);

  // Second evaluation of the same rule/identity: cache hit path.
  SNTCachedDecision* cd2 = [[SNTCachedDecision alloc] init];
  cd2.sha256 = r.identifier;
  [self.processor decision:cd2
                       forRule:r
           withTransitiveRules:YES
                    failClosed:NO
      andCELActivationCallback:activation];
  XCTAssertEqual(cd2.decision, SNTEventStateAllowBinary);

  XCTAssertEqual(cd1.decision, cd2.decision);
}

- (void)testRuleIdPropagation {
  SNTRule* rule = [[SNTRule alloc] initWithIdentifier:@"a023fbe5361a5bbd793dc3889556e93f41ec9bb8"
                                                state:SNTRuleStateBlock
                                                 type:SNTRuleTypeCDHash
                                            customMsg:nil
                                            customURL:nil
                                eventDetailButtonText:nil
                                              celExpr:nil
                                       seatbeltPolicy:nil
                                               ruleId:42];

  SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
  cd.cdhash = rule.identifier;
  [self.processor decision:cd
                       forRule:rule
           withTransitiveRules:YES
                    failClosed:NO
      andCELActivationCallback:nil];
  XCTAssertEqual(cd.decision, SNTEventStateBlockCDHash);
  XCTAssertEqual(cd.ruleId, 42LL);
}

- (void)testRuleIdZeroWhenNotSet {
  SNTRule* rule = [[SNTRule alloc] initWithDictionary:@{
    @"rule_type" : @"BINARY",
    @"identifier" : @"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    @"policy" : @"ALLOWLIST"
  }
                                                error:nil];
  XCTAssertNotNil(rule);

  SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
  cd.sha256 = rule.identifier;
  [self.processor decision:cd
                       forRule:rule
           withTransitiveRules:YES
                    failClosed:NO
      andCELActivationCallback:nil];
  XCTAssertEqual(cd.decision, SNTEventStateAllowBinary);
  XCTAssertEqual(cd.ruleId, 0LL);
}

- (SNTCachedDecision*)decisionForPlatformBinary:(BOOL)isPlatformBinary {
  // Class-mock the rule table so it returns nil for every lookup, leaving
  // the platform-binary case as the only decision path that can fire.
  id mockRuleTable = OCMClassMock([SNTRuleTable class]);
  SNTPolicyProcessor* processor =
      [[SNTPolicyProcessor alloc] initWithRuleTable:mockRuleTable
                                 entitlementsFilter:santa::EntitlementsFilter::Create(@[], @[])];

  // /bin/ls is an Apple-signed platform binary present on every macOS host.
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithPath:@"/bin/ls"];
  XCTAssertNotNil(fi);

  es_file_t file = MakeESFile("/bin/ls");
  es_process_t proc = MakeESProcess(&file);
  proc.is_platform_binary = isPlatformBinary;
  proc.codesigning_flags = CS_SIGNED | CS_VALID;

  SNTConfigState* configState =
      [[SNTConfigState alloc] initWithConfig:[SNTConfigurator configurator]];

  return [processor decisionForFileInfo:fi
                          targetProcess:&proc
                           imageCPUType:CPU_TYPE_ARM64
                            configState:configState
                     activationCallback:nil
                         cachedDecision:nil];
}

- (void)testDecisionAllowsPlatformBinary {
  SNTCachedDecision* cd = [self decisionForPlatformBinary:YES];
  XCTAssertEqual(cd.decision, SNTEventStateAllowPlatform);
  XCTAssertEqualObjects(cd.decisionExtra, @"Platform Binary");
}

- (void)testDecisionDoesNotApplyPlatformBinaryToNonPlatformBinaries {
  SNTCachedDecision* cd = [self decisionForPlatformBinary:NO];
  XCTAssertNotEqual(cd.decision, SNTEventStateAllowPlatform);
  XCTAssertNotEqualObjects(cd.decisionExtra, @"Platform Binary");
}

#pragma mark fileIsScopeAllowed:/fileIsScopeBlocked:

// /bin/ls is an Apple-signed Mach-O executable (with a __PAGEZERO segment)
// present on every macOS host, so it exercises the Mach-O and page-zero paths
// without needing a fixture.
- (SNTFileInfo*)lsFileInfo {
  SNTFileInfo* fi = [[SNTFileInfo alloc] initWithPath:@"/bin/ls"];
  XCTAssertNotNil(fi);
  return fi;
}

- (void)testFileIsScopeAllowedWithNoRegexReturnsNilForMachO {
  id mockConfigurator = OCMClassMock([SNTConfigurator class]);
  OCMStub([mockConfigurator allowedPathRegex]).andReturn(nil);
  self.processor.configurator = mockConfigurator;

  // No allowed-path regex: a Mach-O must not be reported as allowed-by-path.
  // (Guards against a nil regex being treated as a match.)
  XCTAssertNil([self.processor fileIsScopeAllowed:[self lsFileInfo]]);

  [mockConfigurator stopMocking];
}

- (void)testFileIsScopeAllowedWithMatchingRegexReturnsReason {
  id mockConfigurator = OCMClassMock([SNTConfigurator class]);
  OCMStub([mockConfigurator allowedPathRegex])
      .andReturn([NSRegularExpression regularExpressionWithPattern:@"^/bin/" options:0 error:NULL]);
  self.processor.configurator = mockConfigurator;

  XCTAssertEqualObjects([self.processor fileIsScopeAllowed:[self lsFileInfo]],
                        @"Allowed Path Regex");

  [mockConfigurator stopMocking];
}

- (void)testFileIsScopeBlockedWithNoRegexReturnsNil {
  id mockConfigurator = OCMClassMock([SNTConfigurator class]);
  OCMStub([mockConfigurator blockedPathRegex]).andReturn(nil);
  OCMStub([mockConfigurator enablePageZeroProtection]).andReturn(NO);
  self.processor.configurator = mockConfigurator;

  // No blocked-path regex: a normal Mach-O must not be reported as
  // blocked-by-path. (Guards against a nil regex being treated as a match.)
  XCTAssertNil([self.processor fileIsScopeBlocked:[self lsFileInfo] imageCPUType:CPU_TYPE_X86_64]);

  [mockConfigurator stopMocking];
}

- (void)testFileIsScopeBlockedWithMatchingRegexReturnsReason {
  id mockConfigurator = OCMClassMock([SNTConfigurator class]);
  OCMStub([mockConfigurator blockedPathRegex])
      .andReturn([NSRegularExpression regularExpressionWithPattern:@"^/bin/" options:0 error:NULL]);
  self.processor.configurator = mockConfigurator;

  XCTAssertEqualObjects([self.processor fileIsScopeBlocked:[self lsFileInfo]
                                              imageCPUType:CPU_TYPE_X86_64],
                        @"Blocked Path Regex");

  [mockConfigurator stopMocking];
}

- (void)testFileIsScopeBlockedMissingPageZero {
  id mockConfigurator = OCMClassMock([SNTConfigurator class]);
  OCMStub([mockConfigurator enablePageZeroProtection]).andReturn(YES);
  self.processor.configurator = mockConfigurator;

  id mockFileInfo = OCMClassMock([SNTFileInfo class]);
  OCMStub([mockFileInfo isMissingPageZero]).andReturn(YES);

  // The kernel exempts only i386 from its own __PAGEZERO enforcement, so this
  // applies to an i386 image and to nothing else. isMissingPageZero reports on
  // the file's i386 slice, which a universal binary can carry alongside the
  // slice that actually ran, so the executing image's CPU type is what decides.
  XCTAssertEqualObjects([self.processor fileIsScopeBlocked:mockFileInfo imageCPUType:CPU_TYPE_X86],
                        @"Missing __PAGEZERO");
  XCTAssertNil([self.processor fileIsScopeBlocked:mockFileInfo imageCPUType:CPU_TYPE_X86_64]);
  XCTAssertNil([self.processor fileIsScopeBlocked:mockFileInfo imageCPUType:CPU_TYPE_ARM64]);

  [mockFileInfo stopMocking];
  [mockConfigurator stopMocking];
}

// Only a binary transitive rule for the decision's own content, governing its
// identifiers while transitive rules are enabled, allows a held execution.
- (void)testTransitiveRuleAllowsDecision {
  NSString* sha = @"a326a1fb48074202e9ad41e4cd1e389eeea372c8c6f7d7e80da81176d5d9430e";
  NSString* otherSHA = @"b326a1fb48074202e9ad41e4cd1e389eeea372c8c6f7d7e80da81176d5d9430e";
  id mockRuleTable = OCMClassMock([SNTRuleTable class]);
  SNTPolicyProcessor* processor =
      [[SNTPolicyProcessor alloc] initWithRuleTable:mockRuleTable
                                 entitlementsFilter:santa::EntitlementsFilter::Create(@[], @[])];
  id mockConfigurator = OCMClassMock([SNTConfigurator class]);
  __block BOOL transitiveEnabled = YES;
  OCMStub([mockConfigurator enableTransitiveRules]).andDo(^(NSInvocation* inv) {
    [inv setReturnValue:&transitiveEnabled];
  });
  processor.configurator = mockConfigurator;

  __block SNTRule* governing;
  OCMStub([mockRuleTable executionRuleForIdentifiers:(struct RuleIdentifiers){}])
      .ignoringNonObjectArgs()
      .andDo(^(NSInvocation* inv) {
        __unsafe_unretained SNTRule* r = governing;
        [inv setReturnValue:&r];
      });

  SNTCachedDecision* cd = [[SNTCachedDecision alloc] init];
  cd.sha256 = sha;

  governing = [[SNTRule alloc] initWithIdentifier:sha
                                            state:SNTRuleStateAllowTransitive
                                             type:SNTRuleTypeBinary];
  XCTAssertTrue([processor transitiveRuleAllowsDecision:cd]);

  transitiveEnabled = NO;
  XCTAssertFalse([processor transitiveRuleAllowsDecision:cd]);
  transitiveEnabled = YES;

  governing = nil;
  XCTAssertFalse([processor transitiveRuleAllowsDecision:cd]);

  governing = [[SNTRule alloc] initWithIdentifier:otherSHA
                                            state:SNTRuleStateAllowTransitive
                                             type:SNTRuleTypeBinary];
  XCTAssertFalse([processor transitiveRuleAllowsDecision:cd]);

  // A rule of higher precedence, here a CDHash rule, governs instead.
  governing = [[SNTRule alloc] initWithIdentifier:@"0123456789abcdef0123456789abcdef01234567"
                                            state:SNTRuleStateBlock
                                             type:SNTRuleTypeCDHash];
  XCTAssertFalse([processor transitiveRuleAllowsDecision:cd]);

  [mockConfigurator stopMocking];
  [mockRuleTable stopMocking];
}

@end
