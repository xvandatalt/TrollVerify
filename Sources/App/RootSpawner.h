#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface RootSpawner : NSObject

/// Spawns a bundled helper binary with UID 0 / GID 0 via Darwin persona override (TrollStore).
/// Returns stdout data on success, or nil on error.
+ (nullable NSData *)spawnRootHelperAtPath:(NSString *)binaryPath
                                 arguments:(NSArray<NSString *> *)arguments
                                  exitCode:(int *)exitCode
                                     error:(NSError * _Nullable * _Nullable)error;

@end

NS_ASSUME_NONNULL_END
