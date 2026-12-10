#import "SystemBridge.h"
#import <dlfcn.h>
#import <sys/sysctl.h>
#import <sys/stat.h>

typedef CFTypeRef (*MGCopyAnswerFunc)(CFStringRef property);

@implementation SystemBridge

+ (nullable NSString *)gestaltStringForKey:(NSString *)key {
    static MGCopyAnswerFunc mgCopyAnswer = NULL;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        void *handle = dlopen("/usr/lib/libMobileGestalt.dylib", RTLD_LAZY);
        if (handle != NULL) {
            mgCopyAnswer = (MGCopyAnswerFunc)dlsym(handle, "MGCopyAnswer");
        }
    });

    if (mgCopyAnswer == NULL) {
        return nil;
    }

    CFTypeRef result = mgCopyAnswer((__bridge CFStringRef)key);
    if (result == NULL) {
        return nil;
    }

    NSString *value = nil;
    if (CFGetTypeID(result) == CFStringGetTypeID()) {
        value = [(__bridge NSString *)result copy];
    } else if (CFGetTypeID(result) == CFNumberGetTypeID()) {
        value = [(__bridge NSNumber *)result stringValue];
    }
    CFRelease(result);
    return value;
}

+ (NSString *)hardwareModel {
    size_t size = 0;
    if (sysctlbyname("hw.machine", NULL, &size, NULL, 0) != 0 || size == 0) {
        return @"Unknown";
    }
    char *machine = malloc(size);
    if (machine == NULL) {
        return @"Unknown";
    }
    NSString *result = @"Unknown";
    if (sysctlbyname("hw.machine", machine, &size, NULL, 0) == 0) {
        result = [NSString stringWithUTF8String:machine] ?: @"Unknown";
    }
    free(machine);
    return result;
}

+ (pid_t)pidForProcessNamed:(NSString *)processName {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
    size_t size = 0;

    if (sysctl(mib, 4, NULL, &size, NULL, 0) != 0 || size == 0) {
        return -1;
    }

    struct kinfo_proc *procs = malloc(size);
    if (procs == NULL) {
        return -1;
    }

    pid_t foundPid = -1;
    if (sysctl(mib, 4, procs, &size, NULL, 0) == 0) {
        size_t count = size / sizeof(struct kinfo_proc);
        const char *target = [processName UTF8String];
        for (size_t i = 0; i < count; i++) {
            if (strncmp(procs[i].kp_proc.p_comm, target, MAXCOMLEN) == 0) {
                foundPid = procs[i].kp_proc.p_pid;
                break;
            }
        }
    }

    free(procs);
    return foundPid;
}

+ (nullable NSNumber *)isImmutableFlagSetAtPath:(NSString *)path {
    struct stat st;
    if (stat([path fileSystemRepresentation], &st) != 0) {
        return nil;
    }
    BOOL isImmutable = (st.st_flags & UF_IMMUTABLE) != 0;
    return @(isImmutable);
}

@end
