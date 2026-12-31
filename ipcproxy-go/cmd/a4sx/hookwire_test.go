package main

import (
	"reflect"
	"testing"

	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/agyplugin"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/attachcmd"
	"github.com/crossvault/a4sx-cli/ipcproxy-go/internal/ccplugin"
)

// #3342 B1: the a4sx binary's plugin hook and watch start a proxy through `cell attach`'s start path
// (attachcmd.StartForHook, whose end-to-end hook test is in attachcmd), never a second implementation.
func TestPluginHookStartsThroughStartForHook(t *testing.T) {
	if ccplugin.StartProxyFunc == nil ||
		reflect.ValueOf(ccplugin.StartProxyFunc).Pointer() != reflect.ValueOf(attachcmd.StartForHook).Pointer() {
		t.Fatal("ccplugin.StartProxyFunc isn't attachcmd.StartForHook")
	}
}

func TestAgyPluginHooksWired(t *testing.T) {
	if agyplugin.StartProxyFunc == nil ||
		reflect.ValueOf(agyplugin.StartProxyFunc).Pointer() != reflect.ValueOf(attachcmd.StartForHookAgy).Pointer() {
		t.Fatal("agyplugin.StartProxyFunc isn't attachcmd.StartForHookAgy")
	}
	if agyplugin.AttachFunc == nil ||
		reflect.ValueOf(agyplugin.AttachFunc).Pointer() != reflect.ValueOf(attachcmd.RunAgyAttach).Pointer() {
		t.Fatal("agyplugin.AttachFunc isn't attachcmd.RunAgyAttach")
	}
}
