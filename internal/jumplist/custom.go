package jumplist

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
)

// lnkSignature is a shell link's first twenty bytes: the fixed header length
// 0x4C followed by the link class identifier. Nothing in a custom destinations
// file records how long an embedded LNK is, so the only way
// to find them is to look for this.
var lnkSignature = []byte{
	0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
}

// footerSignature ends each category.
var footerSignature = []byte{0xAB, 0xFB, 0xBF, 0xBA}

// customHeaderSize is the file header: a version, the category count and a reserved
// zero. It is written once, ahead of the first category.
const customHeaderSize = 12

// Category kinds, as stored.
const (
	categoryCustom = 0 // an application's own section: a name, a count, links
	categoryKnown  = 1 // one Windows fills in itself: an identifier and no links
	categoryTasks  = 2 // the task list: a count and links
)

// Custom is a parsed customDestinations-ms jump list: the pinned and
// application-defined entries, as opposed to the recently-used ones.
type Custom struct {
	AppID      string
	Categories []Category
	Warnings   []string
}

// Category is one jump list section, holding one LNK per item.
type Category struct {
	// Offset is where the category begins in the file, so a finding can be pointed
	// back at the bytes it came from.
	Offset int

	// Kind says what the section is. It is empty when the bytes at Offset are not a
	// category header and the links were only carved.
	Kind string
	// Name is what the application called the section. Only a Custom one has a name.
	Name string
	Lnks [][]byte

	// Terminated reports whether the category ended at a footer. One that did not
	// is the tail of a file still being written.
	Terminated bool
}

// LnkCount totals the embedded links.
func (c *Custom) LnkCount() int {
	n := 0
	for _, category := range c.Categories {
		n += len(category.Lnks)
	}
	return n
}

// OpenCustom reads and parses a customDestinations-ms file.
func OpenCustom(path string) (*Custom, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseCustom(data, AppIDFromFileName(path))
}

// ParseCustom parses a customDestinations-ms file already in memory.
//
// Categories are read in sequence, each at the offset the one before it ended. This
// used to split the file at footers and read every piece as if it opened with the file
// header, which put each category after the first twelve bytes out: 76 of 275 links on
// one host lost their section's name. Read this way, all 28 finished files there parse
// to their last byte with the category count the header declares.
//
// A missing footer is a warning, not a rejection, and that is a deliberate departure
// from JLECmd, which throws "Invalid signature (footer missing)". Windows writes these
// files by way of a .temp beside them, and on that same host the 27 leftover .temp
// files held 155 embedded links against 120 in the 28 finished files.
func ParseCustom(data []byte, appID string) (*Custom, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("file is empty")
	}
	if len(data) < customHeaderSize {
		return nil, fmt.Errorf("file is %d bytes, shorter than its %d byte header", len(data), customHeaderSize)
	}
	version, declared := binary.LittleEndian.Uint32(data), binary.LittleEndian.Uint32(data[4:])
	if version == 0 {
		return nil, fmt.Errorf("no custom destinations header in %d bytes (all zero: %t)", len(data), len(bytes.Trim(data, "\x00")) == 0)
	}

	custom := &Custom{AppID: appID}
	at := customHeaderSize
	for at < len(data) {
		category, links, next := readCategory(data, at)
		if category.Kind == "" && len(category.Lnks) == 0 {
			custom.Warnings = append(custom.Warnings, fmt.Sprintf("%d bytes at %d are not a category", len(data)-at, at))
			break
		}
		if category.Kind == "" {
			custom.Warnings = append(custom.Warnings, fmt.Sprintf("no category header at %d; its links were carved", at))
		} else if links != len(category.Lnks) {
			custom.Warnings = append(custom.Warnings,
				fmt.Sprintf("category %d declares %d link(s), %d found", len(custom.Categories), links, len(category.Lnks)))
		}
		if !category.Terminated {
			custom.Warnings = append(custom.Warnings,
				fmt.Sprintf("category %d has no footer; the file was still being written", len(custom.Categories)))
		}
		custom.Categories = append(custom.Categories, category)
		at = next
	}
	if uint32(len(custom.Categories)) != declared {
		custom.Warnings = append(custom.Warnings,
			fmt.Sprintf("the header declares %d categories, %d found", declared, len(custom.Categories)))
	}
	return custom, nil
}

// readCategory reads the category at start, returning it, the number of links it
// declares and where the next one begins.
func readCategory(data []byte, start int) (Category, int, int) {
	category := Category{Offset: start}
	at, declared := start, 0

	u32 := func() (uint32, bool) {
		if at+4 > len(data) {
			return 0, false
		}
		value := binary.LittleEndian.Uint32(data[at:])
		at += 4
		return value, true
	}
	if kind, ok := u32(); ok {
		switch kind {
		case categoryCustom:
			if at+2 > len(data) {
				break
			}
			end := at + 2 + int(binary.LittleEndian.Uint16(data[at:]))*2
			if end > len(data) {
				break
			}
			category.Name = utf16String(data[at+2 : end])
			at = end
			if count, ok := u32(); ok {
				category.Kind, declared = "Custom", int(count)
			}
		case categoryKnown:
			if id, ok := u32(); ok {
				category.Kind = knownCategory(id)
			}
		case categoryTasks:
			if count, ok := u32(); ok {
				category.Kind, declared = "Tasks", int(count)
			}
		}
	}
	if category.Kind == "" {
		category.Name = ""
		at = start
	}

	limit := len(data)
	next := limit
	if i := bytes.Index(data[at:], footerSignature); i >= 0 {
		limit = at + i
		next = limit + len(footerSignature)
		category.Terminated = true
	}
	category.Lnks = carveLnks(data[at:limit])
	return category, declared, next
}

// knownCategory names a KNOWNDESTCATEGORY.
func knownCategory(id uint32) string {
	switch id {
	case 1:
		return "Frequent"
	case 2:
		return "Recent"
	}
	return fmt.Sprintf("Known(%d)", id)
}

// carveLnks cuts body into links. Each is preceded by its class identifier, which is
// the same sixteen bytes the link header carries at offset four, so a link ends where
// the next one's identifier starts.
func carveLnks(body []byte) [][]byte {
	classID := lnkSignature[4:]
	var starts []int
	for at := 0; at < len(body); {
		i := bytes.Index(body[at:], lnkSignature)
		if i < 0 {
			break
		}
		starts = append(starts, at+i)
		at += i + 1
	}

	lnks := make([][]byte, 0, len(starts))
	for i, start := range starts {
		end := len(body)
		if i+1 < len(starts) {
			end = starts[i+1]
			if bytes.HasSuffix(body[start:end], classID) {
				end -= len(classID)
			}
		}
		lnks = append(lnks, body[start:end])
	}
	return lnks
}
