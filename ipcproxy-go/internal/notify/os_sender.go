package notify

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"time"
)

// ErrUnsupportedOS is returned when desktop OS notifications are not supported on the target OS.
var ErrUnsupportedOS = errors.New("unsupported OS")

const (
	envNotifyTitle = "A4SX_NOTIFY_TITLE"
	envNotifyBody  = "A4SX_NOTIFY_BODY"

	defaultExecTimeout = 5 * time.Second

	// macNotifyAppleScript is a static AppleScript run by /usr/bin/osascript;
	// title and body are passed as argv items, never interpolated into script text.
	macNotifyAppleScript = "on run argv\n\tdisplay notification (item 2 of argv) with title (item 1 of argv)\nend run"

	// winToastScript is a static PowerShell script that displays a local WinRT toast.
	// Title and body are read from A4SX_NOTIFY_TITLE / A4SX_NOTIFY_BODY and inserted via CreateTextNode
	// (zero shell or XML interpolation).
	winToastScript = `$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text/><text/></binding></visual></toast>')
$nodes = $xml.GetElementsByTagName('text')
$null = $nodes.Item(0).AppendChild($xml.CreateTextNode($env:A4SX_NOTIFY_TITLE))
$null = $nodes.Item(1).AppendChild($xml.CreateTextNode($env:A4SX_NOTIFY_BODY))
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('a4sx').Show($toast)`
)

// CommandSpec describes a local OS notification command invocation with explicit argv and env
// (never executed through a shell).
type CommandSpec struct {
	Name string
	Args []string
	Env  map[string]string
}

// CommandRunner executes a CommandSpec.
type CommandRunner func(ctx context.Context, spec CommandSpec) error

// OSSender delivers local desktop notifications using the host OS notification utility.
type OSSender struct {
	goos   string
	runner CommandRunner
}

// NewOSSender returns an OSSender targeting runtime.GOOS using exec.CommandContext.
func NewOSSender() *OSSender {
	return NewOSSenderForOS(runtime.GOOS, execCommandRunner)
}

// NewOSSenderForOS constructs an OSSender for a specific goos and runner (for cross-OS testing).
func NewOSSenderForOS(goos string, runner CommandRunner) *OSSender {
	if runner == nil {
		runner = execCommandRunner
	}
	return &OSSender{goos: goos, runner: runner}
}

// BuildCommandForOS builds the safe, shell-free CommandSpec for the given OS and Notification.
func BuildCommandForOS(goos string, n Notification) (CommandSpec, error) {
	switch goos {
	case "linux":
		return CommandSpec{
			Name: "notify-send",
			Args: []string{"--app-name=" + TitleApp, "--", n.Title, n.Body},
		}, nil
	case "darwin":
		return CommandSpec{
			Name: "/usr/bin/osascript",
			Args: []string{"-e", macNotifyAppleScript, "--", n.Title, n.Body},
		}, nil
	case "windows":
		return CommandSpec{
			Name: "powershell.exe",
			Args: []string{"-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", winToastScript},
			Env: map[string]string{
				envNotifyTitle: n.Title,
				envNotifyBody:  n.Body,
			},
		}, nil
	default:
		return CommandSpec{}, ErrUnsupportedOS
	}
}

// Send dispatches n to the local OS notification utility.
func (s *OSSender) Send(ctx context.Context, n Notification) error {
	spec, err := BuildCommandForOS(s.goos, n)
	if err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return s.runner(ctx, spec)
}

func execCommandRunner(ctx context.Context, spec CommandSpec) error {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultExecTimeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, spec.Name, spec.Args...)
	if len(spec.Env) > 0 {
		env := os.Environ()
		for k, v := range spec.Env {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
	}
	return cmd.Run()
}
