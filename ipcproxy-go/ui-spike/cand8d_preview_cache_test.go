package main

import (
	"os"
	"strings"
	"testing"
)

func TestCand8dPreviewCacheContracts(t *testing.T) {
	raw, err := os.ReadFile("assets/sidebar.js")
	if err != nil {
		t.Fatalf("read assets/sidebar.js: %v", err)
	}
	src := string(raw)

	// 1. selectChat reloads preview on every open after renderChatDetail (keeps old text until reply),
	//    while renderChatDetail retains its existing !cachedPreview guard so it never loops.
	selIdx := strings.Index(src, "function selectChat(chat) {")
	if selIdx < 0 {
		t.Fatal("selectChat not found")
	}
	selEnd := strings.Index(src[selIdx:], "\n  function visibleChatRows()")
	if selEnd < 0 {
		t.Fatal("end of selectChat not found")
	}
	selBody := src[selIdx : selIdx+selEnd]
	rIdx := strings.Index(selBody, "renderChatDetail(chat);")
	fIdx := strings.Index(selBody, "fetchChatPreview(chat);")
	if rIdx < 0 || fIdx < 0 || fIdx <= rIdx {
		t.Fatalf("selectChat must call renderChatDetail(chat) before fetchChatPreview(chat); got rIdx=%d fIdx=%d", rIdx, fIdx)
	}
	if !strings.Contains(src, "if (!cachedPreview && !state.previewInFlight.has(chat.id)) {") {
		t.Fatal("renderChatDetail must keep existing !cachedPreview branch")
	}

	// 2. fetchChatPreview records request updated_at; refreshSidebar reloads active chat once on change
	//    unless search query has text or older messages were loaded.
	fpIdx := strings.Index(src, "function fetchChatPreview(chat) {")
	if fpIdx < 0 {
		t.Fatal("fetchChatPreview not found")
	}
	fpCallIdx := strings.Index(src[fpIdx:], `callUI("SidebarGetChatPreview", chat.id)`)
	if fpCallIdx < 0 {
		t.Fatal("SidebarGetChatPreview call not found")
	}
	fpHead := src[fpIdx : fpIdx+fpCallIdx]
	if !strings.Contains(fpHead, `state.previewLoadedUpdatedAt.set(chat.id, String(chat.updated_at || ""));`) {
		t.Fatal("fetchChatPreview must record request updated_at before calling SidebarGetChatPreview")
	}
	rsIdx := strings.Index(src, "async function refreshSidebar() {")
	if rsIdx < 0 {
		t.Fatal("refreshSidebar not found")
	}
	rsEnd := strings.Index(src[rsIdx:], "\n  function init()")
	if rsEnd < 0 {
		t.Fatal("end of refreshSidebar not found")
	}
	rsBody := src[rsIdx : rsIdx+rsEnd]
	for _, want := range []string{
		"const activeChat = findChatInTree(tree, state.activeChatId);",
		"state.previewLoadedUpdatedAt.get(activeChat.id)",
		"state.previewSearchQuery",
		"cached.loaded_older",
		"curUpdated !== reqUpdated && !hasSearch && !hasLoadedOlder",
		"fetchChatPreview(activeChat);",
	} {
		if !strings.Contains(rsBody, want) {
			t.Fatalf("refreshSidebar missing %q", want)
		}
	}

	// 3. Load older ones drops stale answers in BOTH .then and .catch if cache entry changed.
	loIdx := strings.Index(src, `callUI("SidebarGetChatPreviewPage", chat.id, prevOffset)`)
	if loIdx < 0 {
		t.Fatal("SidebarGetChatPreviewPage call not found")
	}
	loEnd := strings.Index(src[loIdx:], `key: "load-older:" + chat.id,`)
	if loEnd < 0 {
		t.Fatal("end of load-older handler not found")
	}
	loBody := src[loIdx : loIdx+loEnd]
	guard := "if (state.previewCache.get(chat.id) !== cachedPreview) return;"
	if got := strings.Count(loBody, guard); got != 2 {
		t.Fatalf("Load older ones must guard both .then and .catch with %q; got count=%d", guard, got)
	}
	if !strings.Contains(loBody, "cur.loaded_older = true;") {
		t.Fatal("Load older ones must mark cur.loaded_older = true")
	}

	// 4. Failed reload stores error:true with turns:[] via setPreviewCacheEntry,
	//    and both .then and .catch drop stale/abandoned answers via per-chat in-flight guard BEFORE saving.
	fpEnd := strings.Index(src[fpIdx:], "// ---- Modal helpers")
	if fpEnd < 0 {
		t.Fatal("end of fetchChatPreview not found")
	}
	fpBody := src[fpIdx : fpIdx+fpEnd]
	const inFlightGuard = "if (state.previewInFlight.get(chat.id) !== reqToken) return;"
	if got := strings.Count(fpBody, inFlightGuard); got != 2 {
		t.Fatalf("fetchChatPreview must guard both .then and .catch with %q; got %d", inFlightGuard, got)
	}
	firstGuard := strings.Index(fpBody, inFlightGuard)
	firstSave := strings.Index(fpBody, "setPreviewCacheEntry(chat.id,")
	if firstGuard < 0 || firstSave < 0 || firstGuard > firstSave {
		t.Fatalf("fetchChatPreview .then guard must precede save (guard=%d save=%d)", firstGuard, firstSave)
	}
	catchIdx := strings.Index(fpBody, ".catch(() => {")
	if catchIdx < 0 {
		t.Fatal("fetchChatPreview .catch not found")
	}
	catchBody := fpBody[catchIdx:]
	if cGuard, cSave := strings.Index(catchBody, inFlightGuard), strings.Index(catchBody, "setPreviewCacheEntry(chat.id,"); cGuard < 0 || cSave < 0 || cGuard > cSave {
		t.Fatalf("fetchChatPreview .catch guard must precede save (guard=%d save=%d)", cGuard, cSave)
	}
	if got := strings.Count(fpBody, "setPreviewCacheEntry(chat.id, {"); got != 2 {
		t.Fatalf("fetchChatPreview must use setPreviewCacheEntry on both failure branches; got %d", got)
	}
	if got := strings.Count(fpBody, "error: true,"); got != 2 {
		t.Fatalf("fetchChatPreview must set error:true on both failure branches; got %d", got)
	}

	// 5. previewCache LRU cap of 10, never evicting the active chat.
	if !strings.Contains(src, "const PREVIEW_CACHE_MAX = 10;") {
		t.Fatal("missing PREVIEW_CACHE_MAX = 10")
	}
	if !strings.Contains(src, "if (k !== state.activeChatId) {") {
		t.Fatal("setPreviewCacheEntry must never evict state.activeChatId")
	}
}
