package analyzers

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Liuchijang/Tyto/internal/acquisition"
	"github.com/Liuchijang/Tyto/internal/module"
)

func init() { module.RegisterAnalyzer(&secureSDSParser{}) }

type secureSDSParser struct{ offlineCapable }

func (c *secureSDSParser) Name() string     { return "secure_sds_parser" }
func (c *secureSDSParser) Category() string { return "ntfs" }
func (c *secureSDSParser) Description() string {
	return "Parse Secure SDS"
}

func (c *secureSDSParser) Analyze(ctx context.Context, req module.AnalyzeRequest) module.AnalyzeResult {
	outDir, err := req.EnsureOutputDir(c.Name())
	if err != nil {
		return analyzerError(outDir, fmt.Errorf("create secure_sds parser output dir: %w", err))
	}

	sources, sourceErrs, err := readSecureSDSSources(req)
	if err != nil {
		return skippedNoSource(outDir, "collected $Secure:$SDS")
	}

	var rows [][]string
	parseErrs := sourceErrs
	for _, src := range sources {
		if err := ctx.Err(); err != nil {
			return analyzerError(outDir, err)
		}

		driveRows, damaged := parseSecureSDSRows(src.data)
		if damaged > 0 {
			parseErrs = append(parseErrs, fmt.Sprintf("%s: %d descriptor(s) damaged in both copies were not written", src.drive, damaged))
		}
		for _, row := range driveRows {
			rows = append(rows, append([]string{src.drive}, row...))
		}
	}
	if len(rows) == 0 {
		return module.AnalyzeResult{OutputPath: outDir, Error: fmt.Sprintf("no SDS entries parsed: %s", strings.Join(parseErrs, "; "))}
	}

	result := csvResult(outDir, "secure_sds_entries.csv", []string{
		"Drive",
		"StreamOffset",
		"HeaderOffsetValue",
		"EntryLength",
		"SecurityId",
		"Hash",
		"DescriptorBytes",
		"ControlFlags",
		"OwnerSID",
		"GroupSID",
		"DACLPresent",
		"DACLSize",
		"DACLEntryCount",
		"SACLPresent",
		"SACLSize",
		"SACLEntryCount",
	}, rows)
	if result.Error == "" {
		result.Error = strings.Join(parseErrs, "; ")
	}
	return result
}

type secureSDSSource struct {
	drive string
	data  []byte
}

// readSecureSDSSources loads $Secure:$SDS for every drive it can: the collected
// $Secure_SDS_<drive> files, the legacy single-drive filename beside them, or a
// live read across every fixed drive — whichever resolveArtifactSource picked.
func readSecureSDSSources(req module.AnalyzeRequest) (sources []secureSDSSource, errs []string, err error) {
	dir, live, err := resolveArtifactSource(req, "secure_sds")
	if err != nil {
		return nil, nil, err
	}

	if live {
		drives, listErr := acquisition.ListFixedDrives()
		if listErr != nil || len(drives) == 0 {
			drives = []string{"C"}
		}
		for _, drive := range drives {
			data, readErr := readLiveSecureSDS(drive)
			if readErr != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", drive, readErr))
				continue
			}
			sources = append(sources, secureSDSSource{drive: drive, data: data})
		}
		return sources, errs, nil
	}

	for _, drive := range collectedSecureSDSDrives(dir) {
		path := filepath.Join(dir, "$Secure_SDS_"+drive)
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", drive, readErr))
			continue
		}
		sources = append(sources, secureSDSSource{drive: drive, data: data})
	}
	if len(sources) == 0 {
		if legacyPath := filepath.Join(dir, "$Secure_SDS"); fileExists(legacyPath) {
			data, readErr := os.ReadFile(legacyPath)
			if readErr != nil {
				errs = append(errs, fmt.Sprintf("C: %v", readErr))
			} else {
				sources = append(sources, secureSDSSource{drive: "C", data: data})
			}
		}
	}
	return sources, errs, nil
}

func collectedSecureSDSDrives(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var drives []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if drive, ok := strings.CutPrefix(entry.Name(), "$Secure_SDS_"); ok && drive != "" {
			drives = append(drives, drive)
		}
	}
	sort.Strings(drives)
	return drives
}

func readLiveSecureSDS(drive string) ([]byte, error) {
	vol, err := acquisition.OpenRawVolume(drive)
	if err != nil {
		return nil, fmt.Errorf("open raw volume for live SDS parse: %w", err)
	}
	defer vol.Close()

	volData, err := vol.GetNTFSVolumeData()
	if err != nil {
		return nil, fmt.Errorf("get NTFS volume data for live SDS parse: %w", err)
	}

	data, err := acquisition.ReadNamedDataStreamFromMFTRecord(vol, volData, 9, "$SDS")
	if err != nil {
		return nil, fmt.Errorf("read live $Secure:$SDS: %w", err)
	}
	return data, nil
}

// sdsBlock is the unit $SDS is mirrored in: each 256 KiB of entries is followed by a
// 256 KiB copy of the same entries.
const sdsBlock = 0x40000

// parseSecureSDSRows emits one row per descriptor and counts those neither copy holds
// intact.
//
// An entry is accepted only when it names its own offset and its hash checks out.
// Blocks are not cleared before use, so the slack after the last entry holds
// fragments that look like headers: on one host 13 of them became rows, and the
// length one declared skipped 86 real entries.
func parseSecureSDSRows(data []byte) ([][]string, int) {
	rows := make([][]string, 0, 1024)
	damaged := 0

	for block := 0; block < len(data); block += 2 * sdsBlock {
		end := min(block+sdsBlock, len(data))
		for offset := block; offset+20 <= end; {
			at := offset
			entry, ok := sdsEntry(data, at, offset, end-offset)
			if !ok {
				at = offset + sdsBlock
				entry, ok = sdsEntry(data, at, offset, end-offset)
			}
			if !ok {
				if binary.LittleEndian.Uint64(data[offset+8:]) == uint64(offset) && binary.LittleEndian.Uint32(data[offset+4:]) != 0 {
					damaged++
				}
				offset += 16
				continue
			}
			rows = append(rows, sdsRow(entry, at))
			offset += align16(len(entry))
		}
	}
	return rows, damaged
}

// sdsEntry returns the entry stored at position at if it is the one that belongs at
// offset. The two differ for a mirror copy, which keeps the primary's offset.
func sdsEntry(data []byte, at, offset, limit int) ([]byte, bool) {
	if at+20 > len(data) || binary.LittleEndian.Uint64(data[at+8:]) != uint64(offset) {
		return nil, false
	}
	length := int(binary.LittleEndian.Uint32(data[at+16:]))
	// 20 bytes of entry header and at least the descriptor's own.
	if length < 40 || length > limit || at+length > len(data) {
		return nil, false
	}
	entry := data[at : at+length]
	return entry, sdsHash(entry[20:]) == binary.LittleEndian.Uint32(entry)
}

// sdsHash is the checksum NTFS indexes descriptors by.
func sdsHash(descriptor []byte) uint32 {
	var hash uint32
	for ; len(descriptor) >= 4; descriptor = descriptor[4:] {
		hash = binary.LittleEndian.Uint32(descriptor) + bits.RotateLeft32(hash, 3)
	}
	return hash
}

func sdsRow(entry []byte, at int) []string {
	info, _ := parseSecurityDescriptorInfo(entry[20:])
	return []string{
		fmt.Sprintf("%d", at),
		fmt.Sprintf("%d", binary.LittleEndian.Uint64(entry[8:])),
		fmt.Sprintf("%d", len(entry)),
		fmt.Sprintf("%d", binary.LittleEndian.Uint32(entry[4:])),
		fmt.Sprintf("0x%08X", binary.LittleEndian.Uint32(entry)),
		fmt.Sprintf("%d", len(entry)-20),
		info.controlFlags,
		info.ownerSID,
		info.groupSID,
		fmt.Sprintf("%t", info.daclPresent),
		fmt.Sprintf("%d", info.daclSize),
		fmt.Sprintf("%d", info.daclAceCount),
		fmt.Sprintf("%t", info.saclPresent),
		fmt.Sprintf("%d", info.saclSize),
		fmt.Sprintf("%d", info.saclAceCount),
	}
}

type securityDescriptorInfo struct {
	controlFlags string
	ownerSID     string
	groupSID     string
	daclPresent  bool
	daclSize     int
	daclAceCount int
	saclPresent  bool
	saclSize     int
	saclAceCount int
}

func parseSecurityDescriptorInfo(data []byte) (securityDescriptorInfo, bool) {
	if len(data) < 20 {
		return securityDescriptorInfo{}, false
	}

	control := binary.LittleEndian.Uint16(data[2:4])
	ownerOff := binary.LittleEndian.Uint32(data[4:8])
	groupOff := binary.LittleEndian.Uint32(data[8:12])
	saclOff := binary.LittleEndian.Uint32(data[12:16])
	daclOff := binary.LittleEndian.Uint32(data[16:20])

	info := securityDescriptorInfo{
		controlFlags: securityDescriptorControlString(control),
		ownerSID:     sidFromOffset(data, ownerOff),
		groupSID:     sidFromOffset(data, groupOff),
		daclPresent:  control&0x0004 != 0 && daclOff != 0,
		saclPresent:  control&0x0010 != 0 && saclOff != 0,
	}

	if info.daclPresent {
		size, aceCount, ok := parseACLInfo(data, daclOff)
		if ok {
			info.daclSize = size
			info.daclAceCount = aceCount
		}
	}
	if info.saclPresent {
		size, aceCount, ok := parseACLInfo(data, saclOff)
		if ok {
			info.saclSize = size
			info.saclAceCount = aceCount
		}
	}
	return info, true
}

var securityDescriptorControlFlags = []maskFlag[uint16]{
	{0x0001, "OWNER_DEFAULTED"},
	{0x0002, "GROUP_DEFAULTED"},
	{0x0004, "DACL_PRESENT"},
	{0x0008, "DACL_DEFAULTED"},
	{0x0010, "SACL_PRESENT"},
	{0x0020, "SACL_DEFAULTED"},
	{0x0100, "DACL_AUTO_INHERIT_REQ"},
	{0x0200, "SACL_AUTO_INHERIT_REQ"},
	{0x0400, "DACL_AUTO_INHERITED"},
	{0x0800, "SACL_AUTO_INHERITED"},
	{0x1000, "DACL_PROTECTED"},
	{0x2000, "SACL_PROTECTED"},
	{0x4000, "RM_CONTROL_VALID"},
	{0x8000, "SELF_RELATIVE"},
}

func securityDescriptorControlString(control uint16) string {
	return maskString(control, securityDescriptorControlFlags)
}

func sidFromOffset(data []byte, offset uint32) string {
	if offset == 0 || int(offset) >= len(data) {
		return ""
	}
	sid, ok := parseSID(data[offset:])
	if !ok {
		return ""
	}
	return sid
}

func parseSID(data []byte) (string, bool) {
	if len(data) < 8 {
		return "", false
	}

	revision := data[0]
	subAuthorityCount := int(data[1])
	expectedLen := 8 + subAuthorityCount*4
	if expectedLen > len(data) {
		return "", false
	}

	identifierAuthority := uint64(0)
	for _, value := range data[2:8] {
		identifierAuthority = (identifierAuthority << 8) | uint64(value)
	}

	parts := []string{fmt.Sprintf("S-%d-%d", revision, identifierAuthority)}
	for i := 0; i < subAuthorityCount; i++ {
		start := 8 + i*4
		subAuthority := binary.LittleEndian.Uint32(data[start : start+4])
		parts = append(parts, fmt.Sprintf("%d", subAuthority))
	}
	return strings.Join(parts, "-"), true
}

func parseACLInfo(data []byte, offset uint32) (int, int, bool) {
	if offset == 0 || int(offset)+8 > len(data) {
		return 0, 0, false
	}
	acl := data[offset:]
	size := int(binary.LittleEndian.Uint16(acl[2:4]))
	aceCount := int(binary.LittleEndian.Uint16(acl[4:6]))
	if size <= 0 || int(offset)+size > len(data) {
		return 0, 0, false
	}
	return size, aceCount, true
}

func align16(value int) int {
	if value%16 == 0 {
		return value
	}
	return value + (16 - value%16)
}
