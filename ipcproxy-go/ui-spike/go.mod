module github.com/crossvault/a4sx-cli/ipcproxy-go/ui-spike

go 1.27.5

require (
	github.com/crossvault/a4sx-cli/ipcproxy-go v0.0.0
	github.com/ebitengine/purego v0.11.1
	github.com/wailsapp/wails/v3 v3.1.0
	golang.org/x/sys v0.50.0
)

replace github.com/crossvault/a4sx-cli/ipcproxy-go => ..

replace github.com/wailsapp/wails/v3 => ./third_party/wails-v3

require (
	github.com/coder/websocket v1.8.14 // indirect
	github.com/go-ole/go-ole v1.3.0 // indirect
	github.com/godbus/dbus/v5 v5.2.2 // indirect
	golang.org/x/term v0.46.0 // indirect
)
