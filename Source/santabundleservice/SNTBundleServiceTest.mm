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

#import <OCMock/OCMock.h>
#import <XCTest/XCTest.h>

#import "Source/common/MOLXPCConnection.h"
#import "Source/common/SNTStoredExecutionEvent.h"
#import "Source/santabundleservice/SNTBundleService.h"

@interface SNTBundleService (Testing)
- (NSDictionary*)findRelatedBinaries:(SNTStoredExecutionEvent*)event
                            progress:(NSProgress*)progress
                      clientListener:(MOLXPCConnection*)clientListener;
@end

@interface SNTBundleServiceTest : XCTestCase
@end

@implementation SNTBundleServiceTest

// Hashes a bundle whose scan finds one binary, running `duringScan` on the scan's progress.
- (void)hashWithScan:(void (^)(NSProgress*))duringScan reply:(SNTBundleHashBlock)reply {
  SNTStoredExecutionEvent* binary = [[SNTStoredExecutionEvent alloc] init];
  binary.fileSHA256 = @"0123456789abcdef";

  id service = OCMPartialMock([[SNTBundleService alloc] init]);
  OCMStub([service findRelatedBinaries:OCMOCK_ANY progress:OCMOCK_ANY clientListener:nil])
      .andDo(^(NSInvocation* invocation) {
        __unsafe_unretained NSProgress* progress;
        [invocation getArgument:&progress atIndex:3];
        duringScan(progress);
      })
      .andReturn(@{binary.fileSHA256 : binary});

  SNTStoredExecutionEvent* event = [[SNTStoredExecutionEvent alloc] init];
  event.fileBundlePath = @"/System/Applications/Calculator.app";

  XCTestExpectation* replied = [self expectationWithDescription:@"replied"];
  // The service only tracks, and so can only cancel, progress when the caller has one.
  NSProgress* callerProgress = [NSProgress progressWithTotalUnitCount:100];
  [callerProgress becomeCurrentWithPendingUnitCount:100];
  [service hashBundleBinariesForEvent:event
                             listener:nil
                                reply:^(NSString* hash, NSArray* events, NSNumber* ms) {
                                  reply(hash, events, ms);
                                  [replied fulfill];
                                }];
  [callerProgress resignCurrent];
  [self waitForExpectationsWithTimeout:10.0 handler:nil];
  [service stopMocking];
}

- (void)testFinishedScanRepliesWithTheBundleHash {
  [self
      hashWithScan:^(NSProgress* progress) {
        XCTAssertNotNil(progress);
      }
      reply:^(NSString* hash, NSArray* events, NSNumber* ms) {
        XCTAssertEqual(hash.length, 64u);
        XCTAssertEqual(events.count, 1u);
      }];
}

- (void)testCancelledScanRepliesNil {
  [self
      hashWithScan:^(NSProgress* progress) {
        [progress cancel];
      }
      reply:^(NSString* hash, NSArray* events, NSNumber* ms) {
        XCTAssertNil(hash);
        XCTAssertNil(events);
      }];
}

@end
