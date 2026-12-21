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

#import "Source/common/SNTProcessAnnotator.h"

#import "Source/common/CoderMacros.h"
#import "Source/common/SNTLogging.h"

@implementation SNTProcessAnnotator

- (instancetype)initWithName:(NSString*)name
                  identities:(NSArray<NSDictionary<NSNumber*, NSString*>*>*)identities
                 propagation:(santa::ProcessAnnotatorPropagation)propagation
                      pidEnv:(NSString*)pidEnv
                  decorators:(NSDictionary<NSString*, NSString*>*)decorators {
  if (!name || !identities || !pidEnv || !decorators) return nil;
  self = [super init];
  if (self) {
    _name = [name copy];
    NSMutableArray* copiedIdentities = [NSMutableArray arrayWithCapacity:identities.count];
    for (NSDictionary* identity in identities) {
      [copiedIdentities addObject:[identity copy]];
    }
    _identities = [copiedIdentities copy];
    _propagation = propagation;
    _pidEnv = [pidEnv copy];
    _decorators = [decorators copy];
  }
  return self;
}

+ (BOOL)supportsSecureCoding {
  return YES;
}

- (void)encodeWithCoder:(NSCoder*)coder {
  ENCODE(coder, name);
  ENCODE(coder, identities);
  [coder encodeInteger:static_cast<NSInteger>(self.propagation) forKey:@"propagation"];
  ENCODE(coder, pidEnv);
  ENCODE(coder, decorators);
}

- (instancetype)initWithCoder:(NSCoder*)decoder {
  NSSet* classes =
      [NSSet setWithObjects:[NSArray class], [NSDictionary class], [NSString class], nil];
  NSSet* identityClasses = [NSSet setWithObjects:[NSArray class], [NSDictionary class],
                                                 [NSNumber class], [NSString class], nil];
  id identities = [decoder decodeObjectOfClasses:identityClasses forKey:@"identities"];
  id decorators = [decoder decodeObjectOfClasses:classes forKey:@"decorators"];
  if (![identities isKindOfClass:[NSArray class]] ||
      ![decorators isKindOfClass:[NSDictionary class]])
    return nil;
  for (id identity in identities) {
    if (![identity isKindOfClass:[NSDictionary class]] || [identity count] != 1) return nil;
    for (id key in identity) {
      if (![key isKindOfClass:[NSNumber class]] || ![identity[key] isKindOfClass:[NSString class]])
        return nil;
    }
  }
  for (id key in decorators) {
    if (![key isKindOfClass:[NSString class]] || ![decorators[key] isKindOfClass:[NSString class]])
      return nil;
  }
  return [self initWithName:[decoder decodeObjectOfClass:[NSString class] forKey:@"name"]
                 identities:identities
                propagation:static_cast<santa::ProcessAnnotatorPropagation>(
                                [decoder decodeIntegerForKey:@"propagation"])
                     pidEnv:[decoder decodeObjectOfClass:[NSString class] forKey:@"pidEnv"]
                 decorators:decorators];
}

+ (NSDictionary<NSNumber*, NSString*>*)identityWithKind:(santa::ProcessAnnotatorIdentityKind)kind
                                                  value:(NSString*)value {
  return @{@(static_cast<int32_t>(kind)) : value};
}

+ (NSData*)serializeArray:(NSArray<SNTProcessAnnotator*>*)annotators {
  if (!annotators) return nil;
  NSError* error;
  NSData* data = [NSKeyedArchiver archivedDataWithRootObject:annotators
                                       requiringSecureCoding:YES
                                                       error:&error];
  if (error) LOGE(@"Process annotator serialization failed");
  return data;
}

+ (NSArray<SNTProcessAnnotator*>*)deserializeArray:(NSData*)data {
  if (!data) return nil;
  NSError* error;
  NSSet* classes = [NSSet setWithObjects:[NSArray class], [SNTProcessAnnotator class], nil];
  id decoded = [NSKeyedUnarchiver unarchivedObjectOfClasses:classes fromData:data error:&error];
  if (error || ![decoded isKindOfClass:[NSArray class]]) return nil;
  for (id annotator in decoded) {
    if (![annotator isKindOfClass:[SNTProcessAnnotator class]]) return nil;
  }
  return decoded;
}
@end
