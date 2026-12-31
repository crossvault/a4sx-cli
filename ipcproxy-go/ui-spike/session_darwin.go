//go:build darwin && cgo

package main

/*
#cgo LDFLAGS: -framework CoreGraphics -framework CoreFoundation -framework Security
#include <CoreGraphics/CoreGraphics.h>
#include <Security/AuthSession.h>
#include <stdlib.h>
#include <string.h>
#include <utmpx.h>

// a4sxSession: the number of this process's sign-in session, or -1 when there is none with a desktop.
static long long a4sxSession(void) {
	SecuritySessionId id = 0;
	SessionAttributeBits bits = 0;
	if (SessionGetInfo(callerSecuritySession, &id, &bits) != errSessionSuccess || !(bits & sessionHasGraphicAccess)) return -1;
	return (long long)id;
}

// a4sxInFront: 1 this session is the one at the screen, 0 another one is, -1 not known.
static int a4sxInFront(void) {
	CFDictionaryRef d = CGSessionCopyCurrentDictionary();
	if (!d) return -1;
	CFTypeRef v = CFDictionaryGetValue(d, kCGSessionOnConsoleKey);
	int r = v && CFGetTypeID(v) == CFBooleanGetTypeID() ? (CFBooleanGetValue((CFBooleanRef)v) ? 1 : 0) : -1;
	CFRelease(d);
	return r;
}

// a4sxSignedInAt: when this person last signed in at the screen (seconds since 1970), or 0.
static long long a4sxSignedInAt(const char *user) {
	long long at = 0;
	struct utmpx *u;
	setutxent();
	while ((u = getutxent()))
		if (u->ut_type == USER_PROCESS && !strncmp(u->ut_line, "console", sizeof u->ut_line) &&
			!strncmp(u->ut_user, user, sizeof u->ut_user) && (long long)u->ut_tv.tv_sec > at)
			at = u->ut_tv.tv_sec;
	endutxent();
	return at;
}
*/
import "C"

import (
	"os/user"
	"strconv"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// "Open again after a restart" on a Mac: which sign-in session this is, since when, and whether it is at the screen.
// Everything here only reads, and needs no permission of macOS.

// sessionKey names this sign-in session: the same when a4sx or a program restarts in it, a new one after a restart of the
// Mac or a new sign-in. "": not known, or no desktop; then nothing may be opened.
func sessionKey() string {
	boot, err := unix.Sysctl("kern.bootsessionuuid")
	return joinSessionKey(boot, err, int64(C.a4sxSession()))
}

func joinSessionKey(boot string, err error, session int64) string {
	if err != nil || boot == "" || session <= 0 {
		return ""
	}
	return boot + "/" + strconv.FormatInt(session, 10)
}

// sessionAway reports that another user is at the screen, or that nobody can say: then a4sx opens nothing yet. A locked
// screen isn't recognised: Apple documents no way to, and what opens behind it disturbs nobody.
func sessionAway() bool { return C.a4sxInFront() != 1 }

// signedInAt is when this person signed in at the screen; ok is false when macOS doesn't say.
func signedInAt() (at time.Time, ok bool) {
	u, err := user.Current()
	if err != nil {
		return time.Time{}, false
	}
	name := C.CString(u.Username)
	defer C.free(unsafe.Pointer(name))
	if s := int64(C.a4sxSignedInAt(name)); s > 0 {
		return time.Unix(s, 0), true
	}
	return time.Time{}, false
}
