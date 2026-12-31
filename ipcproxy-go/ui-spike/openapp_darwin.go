//go:build darwin && cgo

package main

/*
// Match LSMinimumSystemVersion (13.0) in tools/package_macos_app.py and tools/build_desktop_release.sh.
#cgo CFLAGS: -x objective-c -fobjc-arc -mmacosx-version-min=13.0
#cgo LDFLAGS: -framework Cocoa -framework Security
#import <Cocoa/Cocoa.h>
#import <Security/Security.h>
#include <stdlib.h>

static NSURL *a4sxAppURL(NSString *ident) { return [NSWorkspace.sharedWorkspace URLForApplicationWithBundleIdentifier:ident]; }

// a4sxAppPath: where macOS would open the program from, or NULL. The caller frees it.
static char *a4sxAppPath(const char *ident) {
	@autoreleasepool {
		NSURL *u = a4sxAppURL(@(ident));
		return u.path ? strdup(u.path.fileSystemRepresentation) : NULL;
	}
}

// a4sxAppPIDs: the processes macOS lists for the program, at most max.
static int a4sxAppPIDs(const char *ident, int *pids, int max) {
	@autoreleasepool {
		int n = 0;
		for (NSRunningApplication *a in [NSRunningApplication runningApplicationsWithBundleIdentifier:@(ident)])
			if (!a.terminated && n < max) pids[n++] = a.processIdentifier;
		return n;
	}
}

// a4sxSignedBy: 0 when the program at path is whole and signed as the requirement says, else macOS' error number.
static int a4sxSignedBy(const char *path, const char *requirement) {
	@autoreleasepool {
		SecStaticCodeRef code = NULL;
		SecRequirementRef req = NULL;
		OSStatus st = SecStaticCodeCreateWithPath((__bridge CFURLRef)[NSURL fileURLWithPath:@(path)], kSecCSDefaultFlags, &code);
		if (!st) st = SecRequirementCreateWithString((__bridge CFStringRef)@(requirement), kSecCSDefaultFlags, &req);
		if (!st) st = SecStaticCodeCheckValidity(code, kSecCSCheckAllArchitectures | kSecCSStrictValidate, req);
		if (code) CFRelease(code);
		if (req) CFRelease(req);
		return st;
	}
}

// a4sxOpenApp opens the program at path without bringing it to the front. 0: it runs; -1: macOS gave
// no answer in time; -2: it ended at once; else macOS' error number. Not on the main thread: it waits.
static int a4sxOpenApp(const char *path, int seconds) {
	@autoreleasepool {
		NSWorkspaceOpenConfiguration *c = [NSWorkspaceOpenConfiguration configuration];
		c.activates = NO;
		c.addsToRecentItems = NO;
		c.promptsUserIfNeeded = NO;
		dispatch_semaphore_t done = dispatch_semaphore_create(0);
		__block int res = -1;
		[NSWorkspace.sharedWorkspace openApplicationAtURL:[NSURL fileURLWithPath:@(path)] configuration:c
			completionHandler:^(NSRunningApplication *app, NSError *err) {
				res = err ? (err.code ? (int)err.code : 1) : (app && !app.terminated ? 0 : -2);
				dispatch_semaphore_signal(done);
			}];
		if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, seconds * NSEC_PER_SEC))) return -1;
		return res;
	}
}
*/
import "C"

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/install"
)

// "Open again after a restart" on a Mac: is a desktop program running, and open it. No script controls another program,
// so macOS asks the person nothing.

// macApp is a desktop program a4sx may open: its bundle identifier and the Apple team that signs it.
type macApp struct{ Ident, Team string }

var ( // codes: the page says what they mean (againSaid in assets/app.js)
	errAppNotFound  = errors.New("not_here")
	errAppNotItself = errors.New("not_signed")
	errAppNoAnswer  = errors.New("no_answer")
	errAppEnded     = errors.New("ended")

	bundleIdentRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{2,154}$`)
	appleTeamRE   = regexp.MustCompile(`^[A-Z0-9]{10}$`)

	checkSignature = signedBy // tests replace it
	openAppAt      = func(path string) int {
		install.BlockRealInTests("a desktop program")
		c := C.CString(path)
		defer C.free(unsafe.Pointer(c))
		return int(C.a4sxOpenApp(c, 30))
	}
)

// requirement is what the program's signature must fulfil, in Apple's language for it; "" for a badly shaped entry.
func (a macApp) requirement() string {
	if !bundleIdentRE.MatchString(a.Ident) || !appleTeamRE.MatchString(a.Team) {
		return ""
	}
	return fmt.Sprintf(`anchor apple generic and identifier "%s" and certificate leaf[subject.OU] = "%s"`, a.Ident, a.Team)
}

// path is where macOS would open the program from.
func (a macApp) path() (string, error) {
	c := C.CString(a.Ident)
	defer C.free(unsafe.Pointer(c))
	p := C.a4sxAppPath(c)
	if p == nil {
		return "", errAppNotFound
	}
	defer C.free(unsafe.Pointer(p))
	return C.GoString(p), nil
}

// running reports whether this person has the program open. Another user's copy on the same Mac doesn't count.
func (a macApp) running() bool {
	c := C.CString(a.Ident)
	defer C.free(unsafe.Pointer(c))
	var pids [64]C.int
	for _, pid := range pids[:C.a4sxAppPIDs(c, &pids[0], 64)] {
		if ownProcess(int(pid)) {
			return true
		}
	}
	return false
}

func ownProcess(pid int) bool {
	if pid <= 0 {
		return false
	}
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	return err == nil && int(k.Proc.P_pid) == pid && int(k.Eproc.Ucred.Uid) == os.Getuid()
}

// open opens the program behind the other windows and waits until macOS says that it runs. What isn't signed by its maker
// is never opened: the identifier alone can be claimed by any program. Not from the main thread.
func (a macApp) open() error {
	req := a.requirement()
	if req == "" {
		return errAppNotItself
	}
	path, err := a.path()
	if err != nil {
		return err
	}
	if err := checkSignature(path, req); err != nil {
		return fmt.Errorf("%w:%w", errAppNotItself, err)
	}
	switch n := openAppAt(path); n {
	case 0:
		return nil
	case -1:
		return errAppNoAnswer
	case -2:
		return errAppEnded
	default:
		return fmt.Errorf("refused:%d", n)
	}
}

func signedBy(path, requirement string) error {
	p, r := C.CString(path), C.CString(requirement)
	defer C.free(unsafe.Pointer(p))
	defer C.free(unsafe.Pointer(r))
	if st := int(C.a4sxSignedBy(p, r)); st != 0 {
		return fmt.Errorf("signature:%d", st)
	}
	return nil
}
