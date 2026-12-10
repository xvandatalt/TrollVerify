#import "RootSpawner.h"
#import <dlfcn.h>
#import <spawn.h>
#import <sys/wait.h>
#import <unistd.h>

extern char **environ;

#define POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE 1

typedef int (*set_persona_np_t)(posix_spawnattr_t *, uid_t, uint32_t);
typedef int (*set_persona_uid_np_t)(posix_spawnattr_t *, uid_t);
typedef int (*set_persona_gid_np_t)(posix_spawnattr_t *, gid_t);

@implementation RootSpawner

+ (nullable NSData *)spawnRootHelperAtPath:(NSString *)binaryPath
                                 arguments:(NSArray<NSString *> *)arguments
                                  exitCode:(int *)exitCode
                                     error:(NSError * _Nullable * _Nullable)error {
    if (![[NSFileManager defaultManager] isExecutableFileAtPath:binaryPath]) {
        if (error) {
            *error = [NSError errorWithDomain:@"com.trollverify.spawner"
                                         code:1
                                     userInfo:@{NSLocalizedDescriptionKey: @"Helper binary not found or not executable."}];
        }
        return nil;
    }

    int outPipe[2];
    if (pipe(outPipe) != 0) {
        if (error) {
            *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil];
        }
        return nil;
    }

    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addclose(&actions, outPipe[0]);
    posix_spawn_file_actions_adddup2(&actions, outPipe[1], STDOUT_FILENO);
    posix_spawn_file_actions_addclose(&actions, outPipe[1]);

    posix_spawnattr_t attr;
    posix_spawnattr_init(&attr);

    // Dynamically resolve private Darwin persona APIs so the code links cleanly on both iOS and Simulator SDKs.
    set_persona_np_t setPersona = (set_persona_np_t)dlsym(RTLD_DEFAULT, "posix_spawnattr_set_persona_np");
    set_persona_uid_np_t setPersonaUID = (set_persona_uid_np_t)dlsym(RTLD_DEFAULT, "posix_spawnattr_set_persona_uid_np");
    set_persona_gid_np_t setPersonaGID = (set_persona_gid_np_t)dlsym(RTLD_DEFAULT, "posix_spawnattr_set_persona_gid_np");

    if (setPersona && setPersonaUID && setPersonaGID) {
        setPersona(&attr, 99, POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE);
        setPersonaUID(&attr, 0);
        setPersonaGID(&attr, 0);
    }

    NSUInteger argCount = arguments.count;
    char **argv = calloc(argCount + 2, sizeof(char *));
    argv[0] = strdup([binaryPath fileSystemRepresentation]);
    for (NSUInteger i = 0; i < argCount; i++) {
        argv[i + 1] = strdup([arguments[i] UTF8String]);
    }
    argv[argCount + 1] = NULL;

    pid_t pid = 0;
    int spawnResult = posix_spawn(&pid, [binaryPath fileSystemRepresentation], &actions, &attr, argv, environ);

    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    for (NSUInteger i = 0; i <= argCount; i++) {
        free(argv[i]);
    }
    free(argv);
    close(outPipe[1]);

    if (spawnResult != 0) {
        close(outPipe[0]);
        if (error) {
            *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:spawnResult userInfo:nil];
        }
        return nil;
    }

    NSMutableData *outputData = [NSMutableData data];
    uint8_t buffer[4096];
    ssize_t bytesRead = 0;
    while ((bytesRead = read(outPipe[0], buffer, sizeof(buffer))) > 0) {
        [outputData appendBytes:buffer length:(NSUInteger)bytesRead];
    }
    close(outPipe[0]);

    int status = 0;
    waitpid(pid, &status, 0);
    if (exitCode != NULL) {
        *exitCode = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
    }

    return outputData;
}

@end
