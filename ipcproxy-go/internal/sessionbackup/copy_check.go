package sessionbackup

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
)

// errMessageLost says that a saved copy doesn't hold every message of the original.
var errMessageLost = errors.New("the saved copy doesn't hold every message")

// copySummary describes the lines written to a copy, taken while they are written: the original can go on
// growing without making the check wrong.
type copySummary struct {
	bytes int64
	turns int
	sum   hash.Hash
}

func newCopySummary() copySummary { return copySummary{sum: sha256.New()} }

func (c *copySummary) addTurn(t ConversationTurn) {
	c.turns++
	fmt.Fprintf(c.sum, "%d:%s%d:%s", len(t.Role), t.Role, len(t.Text), t.Text)
}

// add notes one line. A message that hiding secrets has made unreadable is an error.
func (c *copySummary) add(original, written []byte) error {
	t, ok := parseFullTurnLine(strings.TrimSpace(string(written)))
	if ok {
		c.addTurn(t)
		return nil
	}
	if string(original) != string(written) {
		if _, was := parseFullTurnLine(strings.TrimSpace(string(original))); was {
			return errMessageLost
		}
	}
	return nil
}

// check reads the copy at path back and compares every message.
func (c *copySummary) check(path string) error {
	f, err := openSafeRegularRead(path)
	if err != nil {
		return err
	}
	defer f.Close()
	got := newCopySummary()
	br := bufio.NewReaderSize(f, 1<<20)
	for {
		line, readErr := br.ReadBytes('\n')
		if t, ok := parseFullTurnLine(strings.TrimSpace(string(line))); ok {
			got.addTurn(t)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if got.turns != c.turns || string(got.sum.Sum(nil)) != string(c.sum.Sum(nil)) {
		return errMessageLost
	}
	return nil
}
