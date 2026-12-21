/// Copyright 2016 Google Inc. All rights reserved.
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

#import <Foundation/Foundation.h>
#import <XCTest/XCTest.h>

#import "Source/common/SNTXPCControlInterface.h"
#import "Source/santasyncservice/SNTSyncState.h"

@interface SNTSyncTest : XCTestCase
@property SNTSyncState* syncState;
@property id<SNTDaemonControlXPC> daemonConnRop;
@property id siMock;
@property id configMock;

/**
  Stub out dataTaskWithRequest:completionHandler:

  @param respData The HTTP body to return.
  @param resp The NSHTTPURLResponse to return. If nil, a basic 200 response will be sent.
  @param err The error object to return to the handler.
  @param validateBlock Use to validate the request is the one intended to be stubbed.
      You can also use this block to verify details of the request using XCTAssert*
      macros but you must return YES to indicate the request is the one intended to
      be stubbed. Returning NO means this stub is not applied.
*/
- (void)stubRequestBody:(NSData*)respData
               response:(NSURLResponse*)resp
                  error:(NSError*)err
          validateBlock:(BOOL (^)(NSURLRequest* req))validateBlock;

/**
  Parses the JSON dictionary from the HTTP body of a request.

  @param request The request to parse the dictionary from.
  @returns The JSON dictionary or nil if parsing failed.
*/
- (NSDictionary*)dictFromRequest:(NSURLRequest*)request;

/**
  Generate a JSON data body from a dictionary

  @param dict, The dictionary of values
  @return A JSON-encoded representation of the dictionary as NSData
*/
- (NSData*)dataFromDict:(NSDictionary*)dict;

/**
  Return data from a file in the Resources folder of the test bundle.

  @param file, The name of the file.
  @returns The contents of the named file, or nil.
*/
- (NSData*)dataFromFixture:(NSString*)file;

- (void)setupDefaultDaemonConnResponses;
@end
