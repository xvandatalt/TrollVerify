#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

@interface SystemBridge : NSObject

/// Dynamically queries libMobileGestalt.dylib via dlopen/dlsym (MGCopyAnswer).
+ (nullable NSString *)gestaltStringForKey:(NSString *)key;

/// Returns the hardware machine model via sysctlbyname("hw.machine"), e.g. "iPhone14,2".
+ (NSString *)hardwareModel;

/// Checks if a process with the given name (e.g. "apsd") is currently running using sysctl KERN_PROC_ALL.
/// Returns the PID if found, or -1 if not found / inaccessible.
+ (pid_t)pidForProcessNamed:(NSString *)processName;

/// Checks if the BSD user-immutable (UF_IMMUTABLE / uchg) flag is set on a file path.
/// Returns @YES, @NO, or nil if stat() fails.
+ (nullable NSNumber *)isImmutableFlagSetAtPath:(NSString *)path;

@end

NS_ASSUME_NONNULL_END
