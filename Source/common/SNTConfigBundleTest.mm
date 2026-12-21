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

#import "Source/common/SNTConfigBundle.h"

#import <Foundation/Foundation.h>
#import <XCTest/XCTest.h>

#import "Source/common/SNTCommonEnums.h"
#import "Source/common/SNTExportConfiguration.h"
#import "Source/common/SNTModeTransition.h"
#import "Source/common/SNTProcessAnnotator.h"
#import "Source/common/ne/SNTSyncNetworkExtensionSettings.h"

@interface SNTConfigBundle (Testing)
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
@property NSString* eventDetailURL;
@property NSString* eventDetailText;
@property NSString* fileAccessEventDetailURL;
@property NSString* fileAccessEventDetailText;
@property NSNumber* enableNotificationSilences;
@property SNTSyncNetworkExtensionSettings* networkExtensionSettings;
@property NSNumber* reconcileNetworkExtension;
@property NSArray<NSString*>* pushTokenChain;
@property NSArray<SNTCELFallbackRule*>* celFallbackRules;
@property NSArray<SNTProcessAnnotator*>* processAnnotators;
@property NSNumber* fullSyncInterval;
@property NSNumber* pushNotificationsFullSyncInterval;
@property NSNumber* clearSyncStateBeforeApply;
@end

@interface SNTConfigBundleTest : XCTestCase
@end

@implementation SNTConfigBundleTest

- (void)testGettersWithValues {
  __block XCTestExpectation* exp = [self expectationWithDescription:@"Result Blocks"];
  exp.expectedFulfillmentCount = 32;
  NSDate* nowDate = [NSDate now];

  SNTConfigBundle* bundle = [[SNTConfigBundle alloc] init];
  bundle.clientMode = @(SNTClientModeLockdown);
  bundle.executableIntegrityPolicy = @(SNTExecutableIntegrityPolicyReport);
  bundle.disableExecutableIntegrityRecheck = @(SNTSyncedBoolFalse);
  bundle.syncType = @(SNTSyncTypeNormal);
  bundle.allowlistRegex = @"allow";
  bundle.blocklistRegex = @"block";
  bundle.removableMediaAction = @"Block";
  bundle.removableMediaRemountFlags = @[ @"foo" ];
  bundle.encryptedRemovableMediaAction = @"Remount";
  bundle.encryptedRemovableMediaRemountFlags = @[ @"rdonly" ];
  bundle.blockNetworkMount = @(YES);
  bundle.bannedNetworkMountBlockMessage = @"Network mount blocked";
  bundle.allowedNetworkMountHosts = @[ @"example.com", @"localhost" ];
  bundle.enableBundles = @(YES);
  bundle.enableTransitiveRules = @(YES);
  bundle.enableAllEventUpload = @(NO);
  bundle.disableUnknownEventUpload = @(YES);
  bundle.overrideFileAccessAction = @"disable";
  bundle.fullSyncLastSuccess = nowDate;
  bundle.ruleSyncLastSuccess = nowDate;
  bundle.exportConfiguration = [[SNTExportConfiguration alloc]
      initWithURL:[NSURL URLWithString:@"https://example.com/upload"]
       formValues:@{@"key1" : @"value1", @"key2" : @"value2"}];
  bundle.modeTransition = [[SNTModeTransition alloc] initOnDemandMinutes:4 defaultDuration:2];
  bundle.eventDetailURL = @"https://example.com/details";
  bundle.eventDetailText = @"View Details";
  bundle.fileAccessEventDetailURL = @"https://example.com/faa-details";
  bundle.fileAccessEventDetailText = @"View FAA Details";
  bundle.enableNotificationSilences = @(YES);
  bundle.networkExtensionSettings =
      [[SNTSyncNetworkExtensionSettings alloc] initWithEnable:YES
                                            flowDefaultAction:SNTNetworkFlowDefaultActionDeny];
  bundle.reconcileNetworkExtension = @(YES);
  bundle.pushTokenChain = @[ @"issuerJWT", @"userJWT" ];
  bundle.fullSyncInterval = @(600);
  bundle.pushNotificationsFullSyncInterval = @(21600);

  [bundle clientMode:^(SNTClientMode val) {
    XCTAssertEqual(val, SNTClientModeLockdown);
    [exp fulfill];
  }];

  [bundle executableIntegrityPolicy:^(SNTExecutableIntegrityPolicy val) {
    XCTAssertEqual(val, SNTExecutableIntegrityPolicyReport);
    [exp fulfill];
  }];

  [bundle disableExecutableIntegrityRecheck:^(SNTSyncedBool val) {
    XCTAssertEqual(val, SNTSyncedBoolFalse);
    [exp fulfill];
  }];

  [bundle syncType:^(SNTSyncType val) {
    XCTAssertEqual(val, SNTSyncTypeNormal);
    [exp fulfill];
  }];

  [bundle allowlistRegex:^(NSString* val) {
    XCTAssertEqualObjects(val, @"allow");
    [exp fulfill];
  }];

  [bundle blocklistRegex:^(NSString* val) {
    XCTAssertEqualObjects(val, @"block");
    [exp fulfill];
  }];

  [bundle removableMediaAction:^(NSString* val) {
    XCTAssertEqualObjects(val, @"Block");
    [exp fulfill];
  }];

  [bundle removableMediaRemountFlags:^(NSArray<NSString*>* val) {
    XCTAssertEqualObjects(val, @[ @"foo" ]);
    [exp fulfill];
  }];

  [bundle encryptedRemovableMediaAction:^(NSString* val) {
    XCTAssertEqualObjects(val, @"Remount");
    [exp fulfill];
  }];

  [bundle encryptedRemovableMediaRemountFlags:^(NSArray<NSString*>* val) {
    XCTAssertEqualObjects(val, @[ @"rdonly" ]);
    [exp fulfill];
  }];

  [bundle blockNetworkMount:^(BOOL val) {
    XCTAssertNotEqual(val, NO);
    [exp fulfill];
  }];

  [bundle bannedNetworkMountBlockMessage:^(NSString* val) {
    XCTAssertEqualObjects(val, @"Network mount blocked");
    [exp fulfill];
  }];

  [bundle allowedNetworkMountHosts:^(NSArray<NSString*>* val) {
    XCTAssertEqualObjects(val, (@[ @"example.com", @"localhost" ]));
    [exp fulfill];
  }];

  [bundle enableBundles:^(BOOL val) {
    XCTAssertNotEqual(val, NO);
    [exp fulfill];
  }];

  [bundle enableTransitiveRules:^(BOOL val) {
    XCTAssertNotEqual(val, NO);
    [exp fulfill];
  }];

  [bundle enableAllEventUpload:^(BOOL val) {
    XCTAssertEqual(val, NO);
    [exp fulfill];
  }];

  [bundle disableUnknownEventUpload:^(BOOL val) {
    XCTAssertNotEqual(val, NO);
    [exp fulfill];
  }];

  [bundle overrideFileAccessAction:^(NSString* val) {
    XCTAssertEqualObjects(val, @"disable");
    [exp fulfill];
  }];

  [bundle exportConfiguration:^(SNTExportConfiguration* val) {
    XCTAssertEqualObjects(val.url, [NSURL URLWithString:@"https://example.com/upload"]);
    XCTAssertEqualObjects(val.formValues[@"key1"], @"value1");
    XCTAssertEqualObjects(val.formValues[@"key2"], @"value2");
    [exp fulfill];
  }];

  [bundle fullSyncLastSuccess:^(NSDate* val) {
    XCTAssertEqualObjects(val, nowDate);
    [exp fulfill];
  }];

  [bundle ruleSyncLastSuccess:^(NSDate* val) {
    XCTAssertEqualObjects(val, nowDate);
    [exp fulfill];
  }];

  [bundle modeTransition:^(SNTModeTransition* val) {
    XCTAssertEqual(val.type, SNTModeTransitionTypeOnDemand);
    XCTAssertEqualObjects(val.maxMinutes, @(4));
    XCTAssertEqualObjects(val.defaultDurationMinutes, @(2));
    [exp fulfill];
  }];

  [bundle eventDetailURL:^(NSString* val) {
    XCTAssertEqualObjects(val, @"https://example.com/details");
    [exp fulfill];
  }];

  [bundle eventDetailText:^(NSString* val) {
    XCTAssertEqualObjects(val, @"View Details");
    [exp fulfill];
  }];

  [bundle fileAccessEventDetailURL:^(NSString* val) {
    XCTAssertEqualObjects(val, @"https://example.com/faa-details");
    [exp fulfill];
  }];

  [bundle fileAccessEventDetailText:^(NSString* val) {
    XCTAssertEqualObjects(val, @"View FAA Details");
    [exp fulfill];
  }];

  [bundle enableNotificationSilences:^(BOOL val) {
    XCTAssertTrue(val);
    [exp fulfill];
  }];

  [bundle networkExtensionSettings:^(SNTSyncNetworkExtensionSettings* val) {
    XCTAssertNotNil(val);
    XCTAssertTrue(val.enable);
    [exp fulfill];
  }];

  [bundle reconcileNetworkExtension:^(BOOL val) {
    XCTAssertTrue(val);
    [exp fulfill];
  }];

  [bundle pushTokenChain:^(NSArray<NSString*>* val) {
    XCTAssertEqualObjects(val, (@[ @"issuerJWT", @"userJWT" ]));
    [exp fulfill];
  }];

  [bundle fullSyncInterval:^(NSUInteger val) {
    XCTAssertEqual(val, 600);
    [exp fulfill];
  }];

  [bundle pushNotificationsFullSyncInterval:^(NSUInteger val) {
    XCTAssertEqual(val, 21600);
    [exp fulfill];
  }];

  // Low timeout because code above is synchronous
  [self waitForExpectationsWithTimeout:0.1 handler:NULL];
}

- (void)testGettersWithoutValues {
  SNTConfigBundle* bundle = [[SNTConfigBundle alloc] init];

  [bundle clientMode:^(SNTClientMode val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle executableIntegrityPolicy:^(SNTExecutableIntegrityPolicy val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle disableExecutableIntegrityRecheck:^(SNTSyncedBool val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle syncType:^(SNTSyncType val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle allowlistRegex:^(NSString* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle blocklistRegex:^(NSString* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle removableMediaAction:^(NSString* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle removableMediaRemountFlags:^(NSArray<NSString*>* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle encryptedRemovableMediaAction:^(NSString* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle encryptedRemovableMediaRemountFlags:^(NSArray<NSString*>* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle blockNetworkMount:^(BOOL val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle bannedNetworkMountBlockMessage:^(NSString* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle allowedNetworkMountHosts:^(NSArray<NSString*>* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle bannedBlockMessage:^(NSString* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle unknownBlockMessage:^(NSString* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle bannedUSBBlockMessage:^(NSString* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle remountUSBBlockMessage:^(NSString* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle enableBundles:^(BOOL val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle enableTransitiveRules:^(BOOL val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle enableAllEventUpload:^(BOOL val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle disableUnknownEventUpload:^(BOOL val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle overrideFileAccessAction:^(NSString* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle exportConfiguration:^(SNTExportConfiguration* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle fullSyncLastSuccess:^(NSDate* val) {
    XCTAssertEqualObjects(val, [NSDate now]);
  }];

  [bundle ruleSyncLastSuccess:^(NSDate* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle modeTransition:^(SNTModeTransition* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle eventDetailURL:^(NSString* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle eventDetailText:^(NSString* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle fileAccessEventDetailURL:^(NSString* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle fileAccessEventDetailText:^(NSString* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle enableNotificationSilences:^(BOOL val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle networkExtensionSettings:^(SNTSyncNetworkExtensionSettings* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle reconcileNetworkExtension:^(BOOL val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle pushTokenChain:^(NSArray<NSString*>* val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle fullSyncInterval:^(NSUInteger val) {
    XCTFail(@"This shouldn't be called");
  }];

  [bundle pushNotificationsFullSyncInterval:^(NSUInteger val) {
    XCTFail(@"This shouldn't be called");
  }];
}

- (void)testProcessAnnotatorsSurviveBundleTransfer {
  SNTConfigBundle* bundle = [[SNTConfigBundle alloc] init];
  bundle.processAnnotators = @[ [[SNTProcessAnnotator alloc]
      initWithName:@"session:{id}"
        identities:@[ [SNTProcessAnnotator
                       identityWithKind:santa::ProcessAnnotatorIdentityKind::kSigningID
                                  value:@"TEAM:agent"] ]
       propagation:santa::ProcessAnnotatorPropagation::kForkAndExec
            pidEnv:@"AGENT_PID"
        decorators:@{@"id" : @"SESSION_ID"}] ];
  for (NSArray* configured in @[ bundle.processAnnotators, @[] ]) {
    bundle.processAnnotators = configured;
    NSError* error;
    NSData* data = [NSKeyedArchiver archivedDataWithRootObject:bundle
                                         requiringSecureCoding:YES
                                                         error:&error];
    XCTAssertNil(error);
    SNTConfigBundle* decoded = [NSKeyedUnarchiver unarchivedObjectOfClass:[SNTConfigBundle class]
                                                                 fromData:data
                                                                    error:&error];
    XCTAssertNil(error);
    __block BOOL called = NO;
    [decoded processAnnotators:^(NSArray<SNTProcessAnnotator*>* values) {
      called = YES;
      XCTAssertEqual(values.count, configured.count);
      if (configured.count) {
        SNTProcessAnnotator* value = values.firstObject;
        XCTAssertEqualObjects(value.name, @"session:{id}");
        XCTAssertEqualObjects(value.identities,
                              (@[ [SNTProcessAnnotator
                                  identityWithKind:santa::ProcessAnnotatorIdentityKind::kSigningID
                                             value:@"TEAM:agent"] ]));
        XCTAssertEqual(value.propagation, santa::ProcessAnnotatorPropagation::kForkAndExec);
        XCTAssertEqualObjects(value.pidEnv, @"AGENT_PID");
        XCTAssertEqualObjects(value.decorators, (@{@"id" : @"SESSION_ID"}));
      }
    }];
    XCTAssertTrue(called, @"The daemon receives both configured and empty annotator lists");
  }
}

- (void)testClearSyncStateBeforeApplyRoundTrips {
  // When set to YES, the round-trip preserves the value and the accessor block fires with YES.
  SNTConfigBundle* set = [[SNTConfigBundle alloc] init];
  set.clearSyncStateBeforeApply = @(YES);

  NSError* error = nil;
  NSData* setData = [NSKeyedArchiver archivedDataWithRootObject:set
                                          requiringSecureCoding:YES
                                                          error:&error];
  XCTAssertNil(error);
  SNTConfigBundle* setDecoded = [NSKeyedUnarchiver unarchivedObjectOfClass:[SNTConfigBundle class]
                                                                  fromData:setData
                                                                     error:&error];
  XCTAssertNil(error);

  __block BOOL setFired = NO;
  __block BOOL setValue = NO;
  [setDecoded clearSyncStateBeforeApply:^(BOOL v) {
    setFired = YES;
    setValue = v;
  }];
  XCTAssertTrue(setFired);
  XCTAssertEqual(setValue, YES);

  // When left unset, the round-trip preserves the unset state and the accessor block does not fire.
  SNTConfigBundle* unset = [[SNTConfigBundle alloc] init];
  NSData* unsetData = [NSKeyedArchiver archivedDataWithRootObject:unset
                                            requiringSecureCoding:YES
                                                            error:&error];
  XCTAssertNil(error);
  SNTConfigBundle* unsetDecoded = [NSKeyedUnarchiver unarchivedObjectOfClass:[SNTConfigBundle class]
                                                                    fromData:unsetData
                                                                       error:&error];
  XCTAssertNil(error);

  __block BOOL unsetFired = NO;
  [unsetDecoded clearSyncStateBeforeApply:^(BOOL v) {
    unsetFired = YES;
  }];
  XCTAssertFalse(unsetFired);
}

- (void)testReconcileNetworkExtensionRoundTrips {
  SNTConfigBundle* set = [[SNTConfigBundle alloc] init];
  set.reconcileNetworkExtension = @(YES);

  NSError* error = nil;
  NSData* setData = [NSKeyedArchiver archivedDataWithRootObject:set
                                          requiringSecureCoding:YES
                                                          error:&error];
  XCTAssertNil(error);
  SNTConfigBundle* setDecoded = [NSKeyedUnarchiver unarchivedObjectOfClass:[SNTConfigBundle class]
                                                                  fromData:setData
                                                                     error:&error];
  XCTAssertNil(error);

  __block BOOL setFired = NO;
  __block BOOL setValue = NO;
  [setDecoded reconcileNetworkExtension:^(BOOL v) {
    setFired = YES;
    setValue = v;
  }];
  XCTAssertTrue(setFired);
  XCTAssertTrue(setValue);

  // Unset: accessor block must not fire after a round-trip.
  SNTConfigBundle* unset = [[SNTConfigBundle alloc] init];
  NSData* unsetData = [NSKeyedArchiver archivedDataWithRootObject:unset
                                            requiringSecureCoding:YES
                                                            error:&error];
  XCTAssertNil(error);
  SNTConfigBundle* unsetDecoded = [NSKeyedUnarchiver unarchivedObjectOfClass:[SNTConfigBundle class]
                                                                    fromData:unsetData
                                                                       error:&error];
  XCTAssertNil(error);

  __block BOOL unsetFired = NO;
  [unsetDecoded reconcileNetworkExtension:^(BOOL v) {
    unsetFired = YES;
  }];
  XCTAssertFalse(unsetFired);
}

- (void)testExecutableIntegrityPolicyRoundTrips {
  SNTConfigBundle* set = [[SNTConfigBundle alloc] init];
  set.executableIntegrityPolicy = @(SNTExecutableIntegrityPolicyReport);

  NSError* error = nil;
  NSData* setData = [NSKeyedArchiver archivedDataWithRootObject:set
                                          requiringSecureCoding:YES
                                                          error:&error];
  XCTAssertNil(error);
  SNTConfigBundle* setDecoded = [NSKeyedUnarchiver unarchivedObjectOfClass:[SNTConfigBundle class]
                                                                  fromData:setData
                                                                     error:&error];
  XCTAssertNil(error);

  __block BOOL setFired = NO;
  __block SNTExecutableIntegrityPolicy setValue = SNTExecutableIntegrityPolicyUnknown;
  [setDecoded executableIntegrityPolicy:^(SNTExecutableIntegrityPolicy v) {
    setFired = YES;
    setValue = v;
  }];
  XCTAssertTrue(setFired);
  XCTAssertEqual(setValue, SNTExecutableIntegrityPolicyReport);

  // Unset: a bundle the server sent no policy in must not fire the block after
  // a round-trip, or the daemon would clobber the profile value.
  SNTConfigBundle* unset = [[SNTConfigBundle alloc] init];
  NSData* unsetData = [NSKeyedArchiver archivedDataWithRootObject:unset
                                            requiringSecureCoding:YES
                                                            error:&error];
  XCTAssertNil(error);
  SNTConfigBundle* unsetDecoded = [NSKeyedUnarchiver unarchivedObjectOfClass:[SNTConfigBundle class]
                                                                    fromData:unsetData
                                                                       error:&error];
  XCTAssertNil(error);

  __block BOOL unsetFired = NO;
  [unsetDecoded executableIntegrityPolicy:^(SNTExecutableIntegrityPolicy v) {
    unsetFired = YES;
  }];
  XCTAssertFalse(unsetFired);
}

- (void)testBlockMessagesRoundTrip {
  for (NSString* msg in @[ @"Ask IT before installing apps", @"" ]) {
    SNTConfigBundle* set = [[SNTConfigBundle alloc] init];
    // An empty message is carried rather than dropped: it tells the daemon to
    // remove the synced value.
    set.bannedBlockMessage = msg;
    set.unknownBlockMessage = msg;

    NSError* error = nil;
    NSData* data = [NSKeyedArchiver archivedDataWithRootObject:set
                                         requiringSecureCoding:YES
                                                         error:&error];
    XCTAssertNil(error);
    SNTConfigBundle* decoded = [NSKeyedUnarchiver unarchivedObjectOfClass:[SNTConfigBundle class]
                                                                 fromData:data
                                                                    error:&error];
    XCTAssertNil(error);

    __block NSString* banned = nil;
    __block NSString* unknown = nil;
    [decoded bannedBlockMessage:^(NSString* val) {
      banned = val;
    }];
    [decoded unknownBlockMessage:^(NSString* val) {
      unknown = val;
    }];
    XCTAssertEqualObjects(banned, msg);
    XCTAssertEqualObjects(unknown, msg);
  }
}

- (void)testUSBBlockMessagesRoundTrip {
  SNTConfigBundle* set = [[SNTConfigBundle alloc] init];
  set.bannedUSBBlockMessage = @"USB storage is blocked";
  // An empty message is carried rather than dropped: it tells the daemon to
  // remove the synced value.
  set.remountUSBBlockMessage = @"";

  NSError* error = nil;
  NSData* data = [NSKeyedArchiver archivedDataWithRootObject:set
                                       requiringSecureCoding:YES
                                                       error:&error];
  XCTAssertNil(error);
  SNTConfigBundle* decoded = [NSKeyedUnarchiver unarchivedObjectOfClass:[SNTConfigBundle class]
                                                               fromData:data
                                                                  error:&error];
  XCTAssertNil(error);

  __block NSString* banned = nil;
  __block NSString* remount = nil;
  [decoded bannedUSBBlockMessage:^(NSString* val) {
    banned = val;
  }];
  [decoded remountUSBBlockMessage:^(NSString* val) {
    remount = val;
  }];
  XCTAssertEqualObjects(banned, @"USB storage is blocked");
  XCTAssertEqualObjects(remount, @"");
}

@end
