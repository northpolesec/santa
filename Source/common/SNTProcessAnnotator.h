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

#include "Source/common/ProcessAnnotatorConfig.h"

@interface SNTProcessAnnotator : NSObject <NSSecureCoding>
@property(readonly, copy) NSString* name;
// Each identity dictionary has one entry: a santa::ProcessAnnotatorIdentityKind and its value.
@property(readonly, copy) NSArray<NSDictionary<NSNumber*, NSString*>*>* identities;
@property(readonly) santa::ProcessAnnotatorPropagation propagation;
@property(readonly, copy) NSString* pidEnv;
@property(readonly, copy) NSDictionary<NSString*, NSString*>* decorators;

- (instancetype)initWithName:(NSString*)name
                  identities:(NSArray<NSDictionary<NSNumber*, NSString*>*>*)identities
                 propagation:(santa::ProcessAnnotatorPropagation)propagation
                      pidEnv:(NSString*)pidEnv
                  decorators:(NSDictionary<NSString*, NSString*>*)decorators;

+ (NSDictionary<NSNumber*, NSString*>*)identityWithKind:(santa::ProcessAnnotatorIdentityKind)kind
                                                  value:(NSString*)value;

+ (NSData*)serializeArray:(NSArray<SNTProcessAnnotator*>*)annotators;
+ (NSArray<SNTProcessAnnotator*>*)deserializeArray:(NSData*)data;
@end
