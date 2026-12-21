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

#import "Source/santasyncservice/SNTSyncConfigBundle.h"

#import <Foundation/Foundation.h>
#import <XCTest/XCTest.h>

#import "Source/common/SNTCELFallbackRule.h"
#import "Source/common/SNTCommonEnums.h"
#import "Source/common/SNTConfigBundle.h"
#import "Source/common/SNTModeTransition.h"
#import "Source/common/SNTProcessAnnotator.h"
#import "Source/common/SNTTemporaryAdminPolicy.h"
#import "Source/common/ne/SNTSyncNetworkExtensionSettings.h"
#import "Source/santasyncservice/SNTSyncState.h"

@interface SNTConfigBundle (ConfigBundleCreator)
@property NSNumber* clientMode;
@property NSNumber* executableIntegrityPolicy;
@property NSNumber* disableExecutableIntegrityRecheck;
@property NSNumber* syncType;
@property NSString* allowlistRegex;
@property NSString* blocklistRegex;
@property NSString* removableMediaAction;
@property NSArray<NSString*>* removableMediaRemountFlags;
@property NSString* encryptedRemovableMediaAction;
@property NSArray<NSString*>* encryptedRemovableMediaRemountFlags;
@property NSNumber* blockNetworkMount;
@property NSString* bannedNetworkMountBlockMessage;
@property NSArray<NSString*>* allowedNetworkMountHosts;
@property NSString* bannedBlockMessage;
@property NSString* unknownBlockMessage;
@property NSString* bannedUSBBlockMessage;
@property NSString* remountUSBBlockMessage;
@property NSNumber* enableBundles;
@property NSNumber* enableTransitiveRules;
@property NSNumber* enableAllEventUpload;
@property NSNumber* disableUnknownEventUpload;
@property NSString* overrideFileAccessAction;
@property SNTExportConfiguration* exportConfiguration;
@property NSDate* fullSyncLastSuccess;
@property NSDate* ruleSyncLastSuccess;
@property SNTModeTransition* modeTransition;
@property SNTTemporaryAdminPolicy* temporaryAdminPolicy;
@property NSString* eventDetailURL;
@property NSString* eventDetailText;
@property NSString* fileAccessEventDetailURL;
@property NSString* fileAccessEventDetailText;
@property SNTSyncNetworkExtensionSettings* networkExtensionSettings;
@property NSNumber* reconcileNetworkExtension;
@property NSArray<NSString*>* pushTokenChain;
@property NSArray<NSString*>* telemetryFilterExpressions;
@property NSArray<SNTCELFallbackRule*>* celFallbackRules;
@property NSArray<SNTProcessAnnotator*>* processAnnotators;
@property NSNumber* fullSyncInterval;
@property NSNumber* pushNotificationsFullSyncInterval;
@property NSNumber* clearSyncStateBeforeApply;
@end

@interface SNTSyncConfigBundleTest : XCTestCase
@end

@implementation SNTSyncConfigBundleTest

- (void)testPreflightConfigBundle {
  SNTSyncState* syncState = [[SNTSyncState alloc] init];
  syncState.pushIssuerJWT = @"issuerToken";
  syncState.pushJWT = @"userToken";

  SNTConfigBundle* bundle = PreflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.pushTokenChain, (@[ @"issuerToken", @"userToken" ]));

  XCTAssertNil(bundle.clientMode);
  XCTAssertNil(bundle.executableIntegrityPolicy);
  XCTAssertNil(bundle.disableExecutableIntegrityRecheck);
  XCTAssertNil(bundle.syncType);
  XCTAssertNil(bundle.allowlistRegex);
  XCTAssertNil(bundle.blocklistRegex);
  XCTAssertNil(bundle.removableMediaAction);
  XCTAssertNil(bundle.removableMediaRemountFlags);
  XCTAssertNil(bundle.encryptedRemovableMediaAction);
  XCTAssertNil(bundle.encryptedRemovableMediaRemountFlags);
  XCTAssertNil(bundle.blockNetworkMount);
  XCTAssertNil(bundle.bannedNetworkMountBlockMessage);
  XCTAssertNil(bundle.allowedNetworkMountHosts);
  XCTAssertNil(bundle.bannedBlockMessage);
  XCTAssertNil(bundle.unknownBlockMessage);
  XCTAssertNil(bundle.bannedUSBBlockMessage);
  XCTAssertNil(bundle.remountUSBBlockMessage);
  XCTAssertNil(bundle.enableBundles);
  XCTAssertNil(bundle.enableTransitiveRules);
  XCTAssertNil(bundle.enableAllEventUpload);
  XCTAssertNil(bundle.disableUnknownEventUpload);
  XCTAssertNil(bundle.overrideFileAccessAction);
  XCTAssertNil(bundle.exportConfiguration);
  XCTAssertNil(bundle.fullSyncLastSuccess);
  XCTAssertNil(bundle.ruleSyncLastSuccess);
  XCTAssertNil(bundle.modeTransition);
  XCTAssertNil(bundle.temporaryAdminPolicy);
  XCTAssertNil(bundle.eventDetailURL);
  XCTAssertNil(bundle.eventDetailText);
  XCTAssertNil(bundle.networkExtensionSettings);
  XCTAssertNil(bundle.telemetryFilterExpressions);
  XCTAssertNil(bundle.celFallbackRules);
}

- (void)testProcessAnnotatorsPassFromPreflightToDaemon {
  SNTSyncState* syncState = [[SNTSyncState alloc] init];
  syncState.processAnnotators = @[ [[SNTProcessAnnotator alloc]
      initWithName:@"session:{id}"
        identities:@[ [SNTProcessAnnotator
                       identityWithKind:santa::ProcessAnnotatorIdentityKind::kSigningID
                                  value:@"TEAM:agent"] ]
       propagation:santa::ProcessAnnotatorPropagation::kForkAndExec
            pidEnv:@"AGENT_PID"
        decorators:@{@"id" : @"SESSION_ID"}] ];
  SNTConfigBundle* bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.processAnnotators.firstObject.name, @"session:{id}");
  XCTAssertEqualObjects(bundle.processAnnotators.firstObject.decorators,
                        (@{@"id" : @"SESSION_ID"}));
  syncState.processAnnotators = @[];
  XCTAssertEqualObjects(PostflightConfigBundle(syncState).processAnnotators, @[]);
}

- (void)testPostflightConfigBundle {
  SNTConfigBundle* bundle;
  SNTSyncState* syncState = [[SNTSyncState alloc] init];

  syncState.clientMode = SNTClientModeUnknown;
  bundle = PostflightConfigBundle(syncState);
  XCTAssertNil(bundle.clientMode);

  syncState.clientMode = SNTClientModeMonitor;
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.clientMode, @(SNTClientModeMonitor));

  // Unknown is passed through: it tells the daemon to clear the synced value.
  syncState.executableIntegrityPolicy = @(SNTExecutableIntegrityPolicyUnknown);
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.executableIntegrityPolicy, @(SNTExecutableIntegrityPolicyUnknown));

  syncState.executableIntegrityPolicy = @(SNTExecutableIntegrityPolicyReport);
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.executableIntegrityPolicy, @(SNTExecutableIntegrityPolicyReport));

  // Unset is passed through: it tells the daemon to clear the synced value.
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.disableExecutableIntegrityRecheck, @(SNTSyncedBoolUnset));

  syncState.disableExecutableIntegrityRecheck = SNTSyncedBoolFalse;
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.disableExecutableIntegrityRecheck, @(SNTSyncedBoolFalse));

  syncState.syncType = SNTSyncTypeNormal;
  bundle = PostflightConfigBundle(syncState);
  XCTAssertNil(bundle.syncType);

  syncState.syncType = SNTSyncTypeClean;
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.syncType, @(SNTSyncTypeNormal));

  syncState.syncType = SNTSyncTypeCleanAll;
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.syncType, @(SNTSyncTypeNormal));

  syncState.modeTransition = [[SNTModeTransition alloc] initRevocation];
  bundle = PostflightConfigBundle(syncState);
  XCTAssertNotNil(bundle.modeTransition);
  XCTAssertEqual(bundle.modeTransition.type, SNTModeTransitionTypeRevoke);

  syncState.temporaryAdminPolicy = [[SNTTemporaryAdminPolicy alloc] initRevocation];
  bundle = PostflightConfigBundle(syncState);
  XCTAssertNotNil(bundle.temporaryAdminPolicy);
  XCTAssertEqual(bundle.temporaryAdminPolicy.type, SNTTemporaryAdminPolicyTypeRevoke);

  syncState.eventDetailURL = @"my://url";
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.eventDetailURL, syncState.eventDetailURL);

  syncState.eventDetailText = @"Click Button";
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.eventDetailText, syncState.eventDetailText);

  syncState.fileAccessEventDetailURL = @"my://faa-url";
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.fileAccessEventDetailURL, syncState.fileAccessEventDetailURL);

  syncState.fileAccessEventDetailText = @"View FAA Details";
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.fileAccessEventDetailText, syncState.fileAccessEventDetailText);

  syncState.encryptedRemovableMediaAction = @"Remount";
  syncState.encryptedRemovableMediaRemountFlags = @[ @"rdonly" ];
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.encryptedRemovableMediaAction, @"Remount");
  XCTAssertEqualObjects(bundle.encryptedRemovableMediaRemountFlags, (@[ @"rdonly" ]));

  syncState.blockNetworkMount = @(YES);
  syncState.bannedNetworkMountBlockMessage = @"banban";
  syncState.allowedNetworkMountHosts = @[ @"0.0.0.0", @"localhost" ];
  bundle = PostflightConfigBundle(syncState);
  XCTAssertTrue([bundle.blockNetworkMount boolValue]);
  XCTAssertEqualObjects(bundle.bannedNetworkMountBlockMessage,
                        syncState.bannedNetworkMountBlockMessage);
  XCTAssertEqualObjects(bundle.allowedNetworkMountHosts, syncState.allowedNetworkMountHosts);

  syncState.bannedBlockMessage = @"Ask IT before installing apps";
  syncState.unknownBlockMessage = @"Request approval for new apps";
  syncState.bannedUSBBlockMessage = @"USB storage is blocked";
  syncState.remountUSBBlockMessage = @"";
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.bannedBlockMessage, @"Ask IT before installing apps");
  XCTAssertEqualObjects(bundle.unknownBlockMessage, @"Request approval for new apps");
  XCTAssertEqualObjects(bundle.bannedUSBBlockMessage, @"USB storage is blocked");
  XCTAssertEqualObjects(bundle.remountUSBBlockMessage, @"");

  syncState.networkExtensionSettings =
      [[SNTSyncNetworkExtensionSettings alloc] initWithEnable:YES
                                            flowDefaultAction:SNTNetworkFlowDefaultActionDeny];
  bundle = PostflightConfigBundle(syncState);
  XCTAssertNotNil(bundle.networkExtensionSettings);
  XCTAssertTrue(bundle.networkExtensionSettings.enable);
  XCTAssertEqual(bundle.networkExtensionSettings.flowDefaultAction,
                 SNTNetworkFlowDefaultActionDeny);

  // Postflight always sets the reconcile marker (the daemon's sync-boundary signal for
  // reconciling santanetd).
  XCTAssertEqualObjects(bundle.reconcileNetworkExtension, @(YES));

  syncState.telemetryFilterExpressions = @[ @"expr1", @"expr2" ];
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.telemetryFilterExpressions, syncState.telemetryFilterExpressions);

  syncState.fullSyncInterval = @(1200);
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.fullSyncInterval, @(1200));

  syncState.pushNotificationsFullSyncInterval = @(7200);
  bundle = PostflightConfigBundle(syncState);
  XCTAssertEqualObjects(bundle.pushNotificationsFullSyncInterval, @(7200));

  // When the server doesn't set the intervals, they should be nil
  syncState.fullSyncInterval = nil;
  syncState.pushNotificationsFullSyncInterval = nil;
  bundle = PostflightConfigBundle(syncState);
  XCTAssertNil(bundle.fullSyncInterval);
  XCTAssertNil(bundle.pushNotificationsFullSyncInterval);
}

- (void)testRuleSyncConfigBundle {
  NSDate* curTime = [NSDate now];
  SNTConfigBundle* bundle = RuleSyncConfigBundle();
  XCTAssertGreaterThanOrEqual([bundle.ruleSyncLastSuccess timeIntervalSince1970],
                              [curTime timeIntervalSince1970]);

  XCTAssertNil(bundle.clientMode);
  XCTAssertNil(bundle.syncType);
  XCTAssertNil(bundle.allowlistRegex);
  XCTAssertNil(bundle.blocklistRegex);
  XCTAssertNil(bundle.removableMediaAction);
  XCTAssertNil(bundle.removableMediaRemountFlags);
  XCTAssertNil(bundle.encryptedRemovableMediaAction);
  XCTAssertNil(bundle.encryptedRemovableMediaRemountFlags);
  XCTAssertNil(bundle.blockNetworkMount);
  XCTAssertNil(bundle.bannedNetworkMountBlockMessage);
  XCTAssertNil(bundle.allowedNetworkMountHosts);
  XCTAssertNil(bundle.enableBundles);
  XCTAssertNil(bundle.enableTransitiveRules);
  XCTAssertNil(bundle.enableAllEventUpload);
  XCTAssertNil(bundle.disableUnknownEventUpload);
  XCTAssertNil(bundle.overrideFileAccessAction);
  XCTAssertNil(bundle.exportConfiguration);
  XCTAssertNil(bundle.fullSyncLastSuccess);
  XCTAssertNil(bundle.modeTransition);
  XCTAssertNil(bundle.eventDetailURL);
  XCTAssertNil(bundle.eventDetailText);
  XCTAssertNil(bundle.fileAccessEventDetailURL);
  XCTAssertNil(bundle.fileAccessEventDetailText);
  XCTAssertNil(bundle.networkExtensionSettings);
  XCTAssertNil(bundle.pushTokenChain);
  XCTAssertNil(bundle.telemetryFilterExpressions);
  XCTAssertNil(bundle.celFallbackRules);
}

- (void)testSyncTypeConfigBundle {
  SNTConfigBundle* bundle;

  bundle = SyncTypeConfigBundle(SNTSyncTypeNormal);
  XCTAssertEqualObjects(bundle.syncType, @(SNTSyncTypeNormal));

  bundle = SyncTypeConfigBundle(SNTSyncTypeCleanAll);
  XCTAssertEqualObjects(bundle.syncType, @(SNTSyncTypeCleanAll));

  bundle = SyncTypeConfigBundle(SNTSyncTypeClean);
  XCTAssertEqualObjects(bundle.syncType, @(SNTSyncTypeClean));

  XCTAssertNil(bundle.clientMode);
  XCTAssertNil(bundle.allowlistRegex);
  XCTAssertNil(bundle.blocklistRegex);
  XCTAssertNil(bundle.removableMediaAction);
  XCTAssertNil(bundle.removableMediaRemountFlags);
  XCTAssertNil(bundle.encryptedRemovableMediaAction);
  XCTAssertNil(bundle.encryptedRemovableMediaRemountFlags);
  XCTAssertNil(bundle.blockNetworkMount);
  XCTAssertNil(bundle.bannedNetworkMountBlockMessage);
  XCTAssertNil(bundle.allowedNetworkMountHosts);
  XCTAssertNil(bundle.enableBundles);
  XCTAssertNil(bundle.enableTransitiveRules);
  XCTAssertNil(bundle.enableAllEventUpload);
  XCTAssertNil(bundle.disableUnknownEventUpload);
  XCTAssertNil(bundle.overrideFileAccessAction);
  XCTAssertNil(bundle.exportConfiguration);
  XCTAssertNil(bundle.fullSyncLastSuccess);
  XCTAssertNil(bundle.ruleSyncLastSuccess);
  XCTAssertNil(bundle.modeTransition);
  XCTAssertNil(bundle.eventDetailURL);
  XCTAssertNil(bundle.eventDetailText);
  XCTAssertNil(bundle.fileAccessEventDetailURL);
  XCTAssertNil(bundle.fileAccessEventDetailText);
  XCTAssertNil(bundle.networkExtensionSettings);
  XCTAssertNil(bundle.pushTokenChain);
  XCTAssertNil(bundle.telemetryFilterExpressions);
  XCTAssertNil(bundle.celFallbackRules);
}

- (void)testPostflightConfigBundleSetsClearSyncStateBeforeApplyByInflightSyncType {
  struct {
    SNTSyncType inflight;
    BOOL expectFlagFires;
  } cases[] = {
      {SNTSyncTypeNormal, NO},
      {SNTSyncTypeClean, YES},
      {SNTSyncTypeCleanAll, YES},
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    SNTSyncState* state = [[SNTSyncState alloc] init];
    state.syncType = cases[i].inflight;
    SNTConfigBundle* bundle = PostflightConfigBundle(state);

    __block BOOL fired = NO;
    __block BOOL value = NO;
    [bundle clearSyncStateBeforeApply:^(BOOL v) {
      fired = YES;
      value = v;
    }];

    if (cases[i].expectFlagFires) {
      XCTAssertTrue(fired,
                    @"PostflightConfigBundle must set clearSyncStateBeforeApply for syncType=%lu",
                    (unsigned long)cases[i].inflight);
      XCTAssertEqual(value, YES);
    } else {
      XCTAssertFalse(
          fired, @"PostflightConfigBundle must NOT set clearSyncStateBeforeApply for Normal sync");
    }
  }
}

- (void)testPostflightConfigBundleForwardsPushTokenChainWhenBothJWTsPresent {
  SNTSyncState* state = [[SNTSyncState alloc] init];
  state.pushIssuerJWT = @"issuerToken";
  state.pushJWT = @"userToken";

  SNTConfigBundle* bundle = PostflightConfigBundle(state);
  XCTAssertEqualObjects(bundle.pushTokenChain, (@[ @"issuerToken", @"userToken" ]));
}

- (void)testPostflightConfigBundleOmitsPushTokenChainWhenEitherJWTMissing {
  // Both missing
  {
    SNTSyncState* state = [[SNTSyncState alloc] init];
    SNTConfigBundle* bundle = PostflightConfigBundle(state);
    XCTAssertNil(bundle.pushTokenChain);
  }
  // Only issuer present
  {
    SNTSyncState* state = [[SNTSyncState alloc] init];
    state.pushIssuerJWT = @"issuerToken";
    SNTConfigBundle* bundle = PostflightConfigBundle(state);
    XCTAssertNil(bundle.pushTokenChain);
  }
  // Only user present
  {
    SNTSyncState* state = [[SNTSyncState alloc] init];
    state.pushJWT = @"userToken";
    SNTConfigBundle* bundle = PostflightConfigBundle(state);
    XCTAssertNil(bundle.pushTokenChain);
  }
}

- (void)testNonPostflightFactoriesNeverSetClearSyncStateBeforeApply {
  SNTSyncState* state = [[SNTSyncState alloc] init];

  SNTConfigBundle* bundles[] = {
      PreflightConfigBundle(state),
      RuleSyncConfigBundle(),
      SyncTypeConfigBundle(SNTSyncTypeClean),
  };
  NSString* names[] = {@"PreflightConfigBundle", @"RuleSyncConfigBundle", @"SyncTypeConfigBundle"};

  for (size_t i = 0; i < sizeof(bundles) / sizeof(bundles[0]); ++i) {
    __block BOOL fired = NO;
    [bundles[i] clearSyncStateBeforeApply:^(BOOL v) {
      fired = YES;
    }];
    XCTAssertFalse(fired, @"%@ must not set clearSyncStateBeforeApply", names[i]);
  }
}

@end
