package analyzers

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Liuchijang/Tyto/internal/acquisition"
	"github.com/Liuchijang/Tyto/internal/module"
	"github.com/Liuchijang/Tyto/internal/ntfs"
)

const mftRecordSize = 1024

// collectedRecordSize reads the record size out of the first record. It is 1024 on
// nearly every volume and 4096 on one formatted with 4 KiB sectors, where a stride of
// 1024 finds a quarter of the records and gives them all the wrong number.
func collectedRecordSize(file io.ReaderAt) int {
	var head [32]byte
	if _, err := file.ReadAt(head[:], 0); err == nil && string(head[:4]) == "FILE" &&
		binary.LittleEndian.Uint32(head[28:]) == 4096 {
		return 4096
	}
	return mftRecordSize
}

const (
	attrTypeStandardInformation = 0x10
	attrTypeFileName            = 0x30
	attrTypeData                = 0x80
)

func init() { module.RegisterAnalyzer(&mftParser{}) }

type mftParser struct{ offlineCapable }

type mftRecordRow struct {
	Drive             string
	RecordNumber      uint64
	Sequence          uint16
	HardLinkCount     uint16
	InUse             bool
	IsDirectory       bool
	ParentRef         uint64
	ParentSequence    uint16
	Name              string
	ShortName         string
	NameNamespace     string
	Extension         string
	FullPath          string
	SICreated         string
	SIModified        string
	SIMFTModified     string
	SIAccessed        string
	FNCreated         string
	FNModified        string
	FNMFTModified     string
	FNAccessed        string
	Allocated         int64
	RealSize          int64
	ResidentData      bool
	HasAlternateData  bool
	UnnamedDataStream bool
	// SecurityID indexes $Secure:$SDS. Zero when the entry predates the field.
	SecurityID uint32
	// BaseRecord and BaseSequence are set on an extension record: the entry whose
	// attributes overflowed into this one.
	BaseRecord   uint64
	BaseSequence uint16
	// ParseError says why the entry is incomplete.
	ParseError string

	// What folding an extension record needs to compare against its base.
	nameRank    int
	fnAllocated int64
	fnRealSize  int64
}

func (r mftRecordRow) isExtension() bool { return r.BaseRecord != 0 }

// mftReferenceMatches reports whether an entry is still the one a file reference
// named. The number alone does not say: entries are reused, and the sequence is
// what tells the tenants apart. NTFS bumps it when the entry is freed, so a deleted
// file sits one past the reference that was taken while it lived.
func mftReferenceMatches(wanted, sequence uint16, inUse bool) bool {
	if wanted == sequence {
		return true
	}
	next := wanted + 1
	if next == 0 {
		next = 1
	}
	return !inUse && sequence == next
}

type fileNameAttribute struct {
	ParentRef      uint64
	ParentSequence uint16
	Name           string
	Namespace      byte
	Created        string
	Modified       string
	MFTModified    string
	Accessed       string
	Allocated      int64
	RealSize       int64
	Directory      bool
}

func (c *mftParser) Name() string     { return "mft_parser" }
func (c *mftParser) Category() string { return "ntfs" }
func (c *mftParser) Description() string {
	return "Parse $MFT to full CSV"
}

func (c *mftParser) Analyze(ctx context.Context, req module.AnalyzeRequest) module.AnalyzeResult {
	outDir, err := req.EnsureOutputDir(c.Name())
	if err != nil {
		return analyzerError(outDir, fmt.Errorf("create MFT parser output dir: %w", err))
	}

	rows, parseErrs, err := loadMFTRows(ctx, req)
	if err != nil {
		if errors.Is(err, errNoCollectedSource) {
			return skippedNoSource(outDir, "collected $MFT")
		}
		return analyzerError(outDir, err)
	}
	if len(rows) == 0 {
		return module.AnalyzeResult{OutputPath: outDir, Error: fmt.Sprintf("no MFT records parsed: %s", strings.Join(parseErrs, "; "))}
	}

	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Drive != rows[j].Drive {
			return rows[i].Drive < rows[j].Drive
		}
		return rows[i].RecordNumber < rows[j].RecordNumber
	})
	// Only name and parent are needed to resolve paths, so the index is built
	// from those two fields rather than from whole rows.
	links := make(mftLinkIndex, len(rows))
	for _, row := range rows {
		links[mftKey{Drive: row.Drive, Record: row.RecordNumber}] = mftParentLink{
			Name:           row.Name,
			ParentRef:      row.ParentRef,
			ParentSequence: row.ParentSequence,
			Sequence:       row.Sequence,
			InUse:          row.InUse,
		}
	}

	// Rows go out as they are resolved. Collecting them into a [][]string first
	// meant a third full-size copy of the volume's file table, on top of the
	// records themselves and the index.
	stream, err := newCSVStream(filepath.Join(outDir, "mft_records.csv"), mftCSVHeader)
	if err != nil {
		return analyzerError(outDir, err)
	}
	pathCache := make(map[mftKey]string, len(rows))
	damaged := 0
	for i := range rows {
		if err := ctx.Err(); err != nil {
			stream.Abort()
			return analyzerError(outDir, err)
		}
		if rows[i].ParseError != "" {
			damaged++
		}
		rows[i].FullPath = resolveMFTPath(links, pathCache, rows[i].Drive, rows[i].RecordNumber)
		if err := stream.Write(mftCSVRow(rows[i])); err != nil {
			stream.Abort()
			return analyzerError(outDir, err)
		}
	}

	fi, err := stream.Close()
	if err != nil {
		return analyzerError(outDir, err)
	}
	if damaged > 0 {
		parseErrs = append(parseErrs, fmt.Sprintf("%d damaged MFT record(s), see ParseError", damaged))
	}
	return module.AnalyzeResult{Files: []module.FileInfo{fi}, OutputPath: outDir, Error: strings.Join(parseErrs, "; ")}
}

var mftCSVHeader = []string{
	"Drive",
	"RecordNumber",
	"SequenceNumber",
	"HardLinkCount",
	"IsInUse",
	"IsDirectory",
	"ParentRecordNumber",
	"ParentSequenceNumber",
	"FileName",
	"ShortFileName",
	"NameNamespace",
	"Extension",
	"FullPath",
	"SI_CreatedUTC",
	"SI_ModifiedUTC",
	"SI_MFTModifiedUTC",
	"SI_AccessedUTC",
	"FN_CreatedUTC",
	"FN_ModifiedUTC",
	"FN_MFTModifiedUTC",
	"FN_AccessedUTC",
	"AllocatedSize",
	"RealSize",
	"ResidentData",
	"HasUnnamedData",
	"HasAlternateDataStreams",
	"SecurityId",
	"BaseRecordNumber",
	"ParseError",
}

func mftCSVRow(row mftRecordRow) []string {
	securityID, baseRecord := "", ""
	if row.SecurityID != 0 {
		securityID = strconv.FormatUint(uint64(row.SecurityID), 10)
	}
	if row.isExtension() {
		baseRecord = strconv.FormatUint(row.BaseRecord, 10)
	}
	return []string{
		row.Drive,
		strconv.FormatUint(row.RecordNumber, 10),
		strconv.FormatUint(uint64(row.Sequence), 10),
		strconv.FormatUint(uint64(row.HardLinkCount), 10),
		strconv.FormatBool(row.InUse),
		strconv.FormatBool(row.IsDirectory),
		strconv.FormatUint(row.ParentRef, 10),
		strconv.FormatUint(uint64(row.ParentSequence), 10),
		row.Name,
		row.ShortName,
		row.NameNamespace,
		row.Extension,
		row.FullPath,
		row.SICreated,
		row.SIModified,
		row.SIMFTModified,
		row.SIAccessed,
		row.FNCreated,
		row.FNModified,
		row.FNMFTModified,
		row.FNAccessed,
		strconv.FormatInt(row.Allocated, 10),
		strconv.FormatInt(row.RealSize, 10),
		strconv.FormatBool(row.ResidentData),
		strconv.FormatBool(row.UnnamedDataStream),
		strconv.FormatBool(row.HasAlternateData),
		securityID,
		baseRecord,
		row.ParseError,
	}
}

// loadMFTRows parses the $MFT this run is working from — one per collected
// drive, or the live volumes when the collector is not part of the run. Which of
// the two is resolveArtifactSource's decision, not this function's.
//
// Both mft_parser and usnjrnl_parser need exactly this — the USN parser for the
// name/path/timestamp enrichment it joins onto each journal record — and each
// used to carry its own copy of the chain. The two copies are what decides which
// artifact a run's output was actually derived from, so they have to agree.
//
// The returned errors are per-drive parse failures, not a reason to stop: a
// second volume's $MFT is still worth parsing when the first one is corrupt.
// Only a live-parse failure comes back as an error, plus errNoCollectedSource
// when the run should hold a $MFT and does not.
func loadMFTRows(ctx context.Context, req module.AnalyzeRequest) ([]mftRecordRow, []string, error) {
	var rows []mftRecordRow
	var parseErrs []string

	appendDrive := func(path, drive string) {
		driveRows, err := parseCollectedMFT(ctx, path)
		if err != nil {
			parseErrs = append(parseErrs, fmt.Sprintf("%s: %v", drive, err))
			return
		}
		for i := range driveRows {
			driveRows[i].Drive = drive
		}
		rows = append(rows, driveRows...)
	}

	dir, live, err := resolveArtifactSource(req, "mft")
	if err != nil {
		return nil, nil, err
	}
	if live {
		return parseLiveMFT(ctx)
	}

	for _, drive := range collectedMFTDrives(dir) {
		appendDrive(filepath.Join(dir, "$MFT_"+drive), drive)
	}
	// The legacy single-drive filename, for output written by older versions.
	if len(rows) == 0 {
		if legacyPath := filepath.Join(dir, "$MFT"); fileExists(legacyPath) {
			appendDrive(legacyPath, "C")
		}
	}
	// No live retry when the collected artifact would not parse: this run is
	// built on that artifact, and parseErrs is what says why it produced nothing.
	return rows, parseErrs, nil
}

// parseCollectedMFT reads the artifact in fixed batches instead of slurping it
// whole. A $MFT is routinely several gigabytes, and os.ReadFile made the file
// the single largest allocation in a run — larger than the parsed records it
// was there to produce.
func parseCollectedMFT(ctx context.Context, path string) ([]mftRecordRow, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("read collected $MFT: %w", err)
	}
	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat collected $MFT: %w", err)
	}

	recordSize := collectedRecordSize(file)
	totalRecords := int(info.Size() / int64(recordSize))
	rows := make([]mftRecordRow, 0, totalRecords)

	const batchRecords = 1024
	batch := make([]byte, batchRecords*recordSize)

	for i := 0; i < totalRecords; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		count := min(batchRecords, totalRecords-i)
		if _, err := io.ReadFull(file, batch[:count*recordSize]); err != nil {
			return nil, fmt.Errorf("read collected $MFT: %w", err)
		}

		for j := 0; j < count; j++ {
			record := batch[j*recordSize : (j+1)*recordSize]
			if !isMFTRecord(record) {
				continue
			}
			// ntfs.ApplyFixup rewrites the record in place and the parsed row can
			// alias what it is handed, so each record is copied out of the
			// batch buffer before it is reused by the next read.
			record = append([]byte(nil), record...)
			if err := ntfs.ApplyFixup(record, 0); err != nil {
				rows = append(rows, damagedMFTRow(record, uint64(i+j), err))
				continue
			}
			if row, ok := parseMFTRecord(record, uint64(i+j)); ok {
				rows = append(rows, row)
			}
		}
		i += count
	}

	return foldMFTExtensions(rows), nil
}

func parseLiveMFT(ctx context.Context) ([]mftRecordRow, []string, error) {
	drives, err := acquisition.ListFixedDrives()
	if err != nil || len(drives) == 0 {
		drives = []string{"C"}
	}

	var rows []mftRecordRow
	var errs []string
	for _, drive := range drives {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}

		driveRows, unread, err := parseLiveMFTForDrive(ctx, drive)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", drive, err))
			continue
		}
		if unread > 0 {
			errs = append(errs, fmt.Sprintf("%s: %d MFT record(s) could not be read", drive, unread))
		}
		rows = append(rows, driveRows...)
	}

	if len(rows) == 0 && len(errs) > 0 {
		return nil, errs, fmt.Errorf("live MFT parse failed for all drives: %s", strings.Join(errs, "; "))
	}
	return rows, errs, nil
}

// parseLiveMFTForDrive also reports how many entries the volume would not give up.
func parseLiveMFTForDrive(ctx context.Context, drive string) ([]mftRecordRow, int, error) {
	vol, err := acquisition.OpenRawVolume(drive)
	if err != nil {
		return nil, 0, fmt.Errorf("open raw volume for live MFT parse: %w", err)
	}
	defer vol.Close()

	volData, err := vol.GetNTFSVolumeData()
	if err != nil {
		return nil, 0, fmt.Errorf("get NTFS volume data: %w", err)
	}

	const liveMFTBatchRecords = 8192
	totalRecords := int(volData.MFTValidDataLength / uint64(volData.BytesPerFileRecordSegment))
	rows := make([]mftRecordRow, 0, totalRecords)

	unread := 0
	appendRow := func(record []byte, recordNumber uint64) {
		if row, ok := parseMFTRecord(record, recordNumber); ok {
			row.Drive = drive
			rows = append(rows, row)
		}
	}

	for start := 0; start < totalRecords; start += liveMFTBatchRecords {
		if err := ctx.Err(); err != nil {
			return nil, 0, err
		}

		count := liveMFTBatchRecords
		if start+count > totalRecords {
			count = totalRecords - start
		}

		records, damaged, err := vol.ReadMFTRecordsBatch(volData, uint64(start), count)
		if err != nil {
			// Fall back to one-at-a-time reads for this batch rather than
			// aborting the whole live parse.
			for i := 0; i < count; i++ {
				recordNumber := uint64(start + i)
				record, err := vol.ReadMFTRecord(volData, recordNumber)
				if err != nil {
					unread++
					continue
				}
				appendRow(record, recordNumber)
			}
			continue
		}

		for i, record := range records {
			if !isMFTRecord(record) {
				continue
			}
			if fixupErr := damaged[i]; fixupErr != nil {
				row := damagedMFTRow(record, uint64(start+i), fixupErr)
				row.Drive = drive
				rows = append(rows, row)
				continue
			}
			appendRow(record, uint64(start+i))
		}
	}

	return foldMFTExtensions(rows), unread, nil
}

// foldMFTExtensions merges each extension record into the entry it belongs to.
//
// An entry whose attributes outgrow 1024 bytes continues in further records, and
// what moves out is often its long name or its data. Read alone, the base then has
// only its 8.3 name or a size of zero, and the extension looks like a nameless file.
// Measured on two C: volumes: 23,090 and 55,987 in-use extension records, with
// 75,721 and 46,569 wrong paths as the result.
//
// An extension whose base is gone keeps its row, marked by BaseRecordNumber. rows is
// one volume in ascending record order.
func foldMFTExtensions(rows []mftRecordRow) []mftRecordRow {
	find := func(record uint64) *mftRecordRow {
		i := sort.Search(len(rows), func(i int) bool { return rows[i].RecordNumber >= record })
		if i == len(rows) || rows[i].RecordNumber != record {
			return nil
		}
		return &rows[i]
	}

	folded := make(map[uint64]bool)
	for i := range rows {
		ext := &rows[i]
		if !ext.isExtension() {
			continue
		}
		base := find(ext.BaseRecord)
		if base == nil || base.isExtension() || !mftReferenceMatches(ext.BaseSequence, base.Sequence, base.InUse) {
			continue
		}
		base.absorb(*ext)
		folded[ext.RecordNumber] = true
	}

	kept := rows[:0]
	for _, row := range rows {
		if folded[row.RecordNumber] {
			continue
		}
		row.settle()
		kept = append(kept, row)
	}
	return kept
}

// absorb takes over what an extension record holds. The base wins a tie, so the
// name reported for a hard-linked file does not depend on where the others landed.
func (r *mftRecordRow) absorb(ext mftRecordRow) {
	if ext.nameRank > r.nameRank {
		r.nameRank = ext.nameRank
		r.ParentRef, r.ParentSequence = ext.ParentRef, ext.ParentSequence
		r.Name, r.NameNamespace = ext.Name, ext.NameNamespace
		r.FNCreated, r.FNModified = ext.FNCreated, ext.FNModified
		r.FNMFTModified, r.FNAccessed = ext.FNMFTModified, ext.FNAccessed
		r.fnAllocated, r.fnRealSize = ext.fnAllocated, ext.fnRealSize
	}
	if r.ShortName == "" {
		r.ShortName = ext.ShortName
	}
	if r.SICreated == "" && r.SIModified == "" {
		r.SICreated, r.SIModified = ext.SICreated, ext.SIModified
		r.SIMFTModified, r.SIAccessed = ext.SIMFTModified, ext.SIAccessed
		r.SecurityID = ext.SecurityID
	}
	if ext.UnnamedDataStream {
		// Only the extent that starts the stream carries its size; the others hold 0.
		r.Allocated = max(r.Allocated, ext.Allocated)
		r.RealSize = max(r.RealSize, ext.RealSize)
		r.ResidentData = r.ResidentData || ext.ResidentData
		r.UnnamedDataStream = true
	}
	r.HasAlternateData = r.HasAlternateData || ext.HasAlternateData
	r.IsDirectory = r.IsDirectory || ext.IsDirectory
	if r.ParseError == "" {
		r.ParseError = ext.ParseError
	}
}

// settle fills in what can only be decided once every record of a file is in.
func (r *mftRecordRow) settle() {
	// A size of zero is a real answer for a file that has data; $FILE_NAME's copy is
	// stale by design and stands in only when there is no stream to ask.
	if !r.UnnamedDataStream {
		r.Allocated, r.RealSize = r.fnAllocated, r.fnRealSize
	}
	if r.Name == "" {
		r.Name = fmt.Sprintf("record_%d", r.RecordNumber)
	}
	if r.ShortName == r.Name {
		r.ShortName = ""
	}
	r.Extension = fileExtension(r.Name, r.IsDirectory)
}

// isMFTRecord accepts BAAD as well: the mark NTFS leaves on a record it found torn.
func isMFTRecord(record []byte) bool {
	return len(record) >= 48 && (string(record[:4]) == "FILE" || string(record[:4]) == "BAAD")
}

// damagedMFTRow keeps a record that cannot be decoded in the output by number.
func damagedMFTRow(record []byte, recordNumber uint64, err error) mftRecordRow {
	return mftRecordRow{
		RecordNumber: recordNumber,
		Sequence:     binary.LittleEndian.Uint16(record[16:18]),
		InUse:        binary.LittleEndian.Uint16(record[22:24])&0x0001 != 0,
		ParseError:   err.Error(),
	}
}

func collectedMFTDrives(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var drives []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if drive, ok := strings.CutPrefix(name, "$MFT_"); ok && drive != "" {
			drives = append(drives, drive)
		}
	}
	sort.Strings(drives)
	return drives
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// parseMFTRecord decodes one record. The row is complete only after
// foldMFTExtensions has merged in whatever overflowed into other records.
func parseMFTRecord(record []byte, recordNumber uint64) (mftRecordRow, bool) {
	if !isMFTRecord(record) {
		return mftRecordRow{}, false
	}
	if string(record[:4]) == "BAAD" {
		return damagedMFTRow(record, recordNumber, errors.New("record marked BAAD by NTFS")), true
	}

	row := mftRecordRow{
		RecordNumber:  recordNumber,
		Sequence:      binary.LittleEndian.Uint16(record[16:18]),
		HardLinkCount: binary.LittleEndian.Uint16(record[18:20]),
		InUse:         binary.LittleEndian.Uint16(record[22:24])&0x0001 != 0,
		IsDirectory:   binary.LittleEndian.Uint16(record[22:24])&0x0002 != 0,
	}
	row.BaseRecord, row.BaseSequence = parseReference(binary.LittleEndian.Uint64(record[32:40]))

	attrOff := int(binary.LittleEndian.Uint16(record[20:22]))
	fileNames := make([]fileNameAttribute, 0, 2)

	for attrOff+16 <= len(record) {
		attrType := binary.LittleEndian.Uint32(record[attrOff : attrOff+4])
		if attrType == 0xFFFFFFFF {
			break
		}
		attrLen := int(binary.LittleEndian.Uint32(record[attrOff+4 : attrOff+8]))
		if attrLen < 16 || attrOff+attrLen > len(record) {
			// What came before is sound; what comes after cannot be located.
			row.ParseError = fmt.Sprintf("invalid attribute length %d at offset %d", attrLen, attrOff)
			break
		}

		attr := record[attrOff : attrOff+attrLen]
		nonResident := attr[8] != 0
		attrName := ntfs.AttributeName(attr)

		switch attrType {
		case attrTypeStandardInformation:
			content, ok := residentContent(attr)
			if ok && len(content) >= 32 {
				row.SICreated = formatFiletime(binary.LittleEndian.Uint64(content[0:8]), "")
				row.SIModified = formatFiletime(binary.LittleEndian.Uint64(content[8:16]), "")
				row.SIMFTModified = formatFiletime(binary.LittleEndian.Uint64(content[16:24]), "")
				row.SIAccessed = formatFiletime(binary.LittleEndian.Uint64(content[24:32]), "")
				if len(content) >= 56 {
					row.SecurityID = binary.LittleEndian.Uint32(content[52:56])
				}
			}

		case attrTypeFileName:
			content, ok := residentContent(attr)
			if ok {
				fn, parsed := parseFileNameAttribute(content)
				if parsed {
					fileNames = append(fileNames, fn)
				}
			}

		case attrTypeData:
			if attrName != "" {
				row.HasAlternateData = true
			}
			if attrName == "" {
				row.UnnamedDataStream = true
				if nonResident {
					// A stream split over several extents repeats this header with a
					// starting VCN other than zero, and no sizes in it.
					if len(attr) >= 56 && binary.LittleEndian.Uint64(attr[16:24]) == 0 {
						row.Allocated = int64(binary.LittleEndian.Uint64(attr[40:48]))
						row.RealSize = int64(binary.LittleEndian.Uint64(attr[48:56]))
					}
				} else {
					content, ok := residentContent(attr)
					if ok {
						row.ResidentData = true
						row.RealSize = int64(len(content))
						row.Allocated = int64(len(content))
					}
				}
			}
		}

		attrOff += attrLen
	}

	bestFN, shortFN, ok := selectBestFileNames(fileNames)
	if ok {
		row.ParentRef = bestFN.ParentRef
		row.ParentSequence = bestFN.ParentSequence
		row.Name = bestFN.Name
		row.NameNamespace = namespaceLabel(bestFN.Namespace)
		row.FNCreated = bestFN.Created
		row.FNModified = bestFN.Modified
		row.FNMFTModified = bestFN.MFTModified
		row.FNAccessed = bestFN.Accessed
		row.IsDirectory = row.IsDirectory || bestFN.Directory
		row.nameRank = namespaceRank(bestFN.Namespace)
		row.fnAllocated, row.fnRealSize = bestFN.Allocated, bestFN.RealSize
		row.ShortName = shortFN.Name
	}
	return row, true
}

func residentContent(attr []byte) ([]byte, bool) {
	if len(attr) < 24 || attr[8] != 0 {
		return nil, false
	}

	contentLen := int(binary.LittleEndian.Uint32(attr[16:20]))
	contentOff := int(binary.LittleEndian.Uint16(attr[20:22]))
	if contentOff <= 0 || contentOff+contentLen > len(attr) {
		return nil, false
	}
	return attr[contentOff : contentOff+contentLen], true
}

func parseFileNameAttribute(content []byte) (fileNameAttribute, bool) {
	if len(content) < 66 {
		return fileNameAttribute{}, false
	}

	parentRef, parentSeq := parseReference(binary.LittleEndian.Uint64(content[0:8]))
	nameLen := int(content[64])
	if 66+nameLen*2 > len(content) {
		return fileNameAttribute{}, false
	}

	flags := binary.LittleEndian.Uint32(content[56:60])
	return fileNameAttribute{
		ParentRef:      parentRef,
		ParentSequence: parentSeq,
		Name:           ntfs.UTF16String(content[66 : 66+nameLen*2]),
		Namespace:      content[65],
		Created:        formatFiletime(binary.LittleEndian.Uint64(content[8:16]), ""),
		Modified:       formatFiletime(binary.LittleEndian.Uint64(content[16:24]), ""),
		MFTModified:    formatFiletime(binary.LittleEndian.Uint64(content[24:32]), ""),
		Accessed:       formatFiletime(binary.LittleEndian.Uint64(content[32:40]), ""),
		Allocated:      int64(binary.LittleEndian.Uint64(content[40:48])),
		RealSize:       int64(binary.LittleEndian.Uint64(content[48:56])),
		Directory:      flags&0x10000000 != 0,
	}, true
}

func parseReference(raw uint64) (uint64, uint16) {
	return raw & 0x0000FFFFFFFFFFFF, uint16(raw >> 48)
}

func selectBestFileNames(fileNames []fileNameAttribute) (fileNameAttribute, fileNameAttribute, bool) {
	if len(fileNames) == 0 {
		return fileNameAttribute{}, fileNameAttribute{}, false
	}

	sort.SliceStable(fileNames, func(i, j int) bool {
		return namespaceRank(fileNames[i].Namespace) > namespaceRank(fileNames[j].Namespace)
	})

	best := fileNames[0]
	short := fileNameAttribute{}
	for _, fn := range fileNames {
		if fn.Namespace == 2 {
			short = fn
			break
		}
	}
	return best, short, true
}

func namespaceRank(ns byte) int {
	switch ns {
	case 3:
		return 4
	case 1:
		return 3
	case 0:
		return 2
	case 2:
		return 1
	default:
		return 0
	}
}

func namespaceLabel(ns byte) string {
	switch ns {
	case 0:
		return "POSIX"
	case 1:
		return "Win32"
	case 2:
		return "DOS"
	case 3:
		return "Win32+DOS"
	default:
		return fmt.Sprintf("Unknown(%d)", ns)
	}
}

func fileExtension(name string, isDirectory bool) string {
	if isDirectory {
		return ""
	}
	ext := filepath.Ext(name)
	if ext == "." {
		return ""
	}
	return strings.ToLower(ext)
}

// mftKey uniquely identifies an MFT record across drives: record numbers are
// only unique within a single volume, so resolving paths across multiple
// collected drives requires scoping every lookup by drive letter as well.
type mftKey struct {
	Drive  string
	Record uint64
}

// mftPathSource supplies the few fields path resolution needs. It exists
// so each caller can keep the record representation it already has: mft_parser
// holds a compact name/parent index, while usnjrnl_parser needs whole rows for
// enrichment and would otherwise have to carry a second copy of them.
type mftPathSource interface {
	parentLink(key mftKey) (link mftParentLink, ok bool)
}

// mftParentLink is the compact form. A full mftRecordRow is 27 fields wide, and
// indexing several million of them by value doubled the parser's peak memory
// for the sake of a few of those fields.
type mftParentLink struct {
	Name           string
	ParentRef      uint64
	ParentSequence uint16
	Sequence       uint16
	InUse          bool
}

type mftLinkIndex map[mftKey]mftParentLink

func (m mftLinkIndex) parentLink(key mftKey) (mftParentLink, bool) {
	link, ok := m[key]
	return link, ok
}

type mftRowIndex map[mftKey]mftRecordRow

func (m mftRowIndex) parentLink(key mftKey) (mftParentLink, bool) {
	row, ok := m[key]
	return mftParentLink{
		Name:           row.Name,
		ParentRef:      row.ParentRef,
		ParentSequence: row.ParentSequence,
		Sequence:       row.Sequence,
		InUse:          row.InUse,
	}, ok
}

// referenced returns the row a file reference names, or false when the entry has
// since been given to another file.
func (m mftRowIndex) referenced(drive string, record uint64, sequence uint16) (mftRecordRow, bool) {
	row, ok := m[mftKey{Drive: drive, Record: record}]
	if !ok || !mftReferenceMatches(sequence, row.Sequence, row.InUse) {
		return mftRecordRow{}, false
	}
	return row, true
}

// resolveMFTPath walks parent references to the root. An ancestor that is missing, or
// whose entry now belongs to something else, appears as \record_<number>: naming the
// current tenant would place a deleted file under a directory it was never in.
func resolveMFTPath(records mftPathSource, cache map[mftKey]string, drive string, recordNumber uint64) string {
	key := mftKey{Drive: drive, Record: recordNumber}
	if cached, ok := cache[key]; ok {
		return cached
	}

	link, ok := records.parentLink(key)
	if !ok {
		return fmt.Sprintf(`\record_%d`, recordNumber)
	}
	// Seed the cache before descending so a cyclic parent chain in a corrupt $MFT
	// terminates instead of recursing until the stack overflows. The real path
	// overwrites this below.
	cache[key] = fmt.Sprintf(`\record_%d`, recordNumber)
	if recordNumber == 5 {
		cache[key] = `\`
		return `\`
	}
	name, parentRef := link.Name, link.ParentRef
	if parentRef == 0 || parentRef == recordNumber {
		path := `\` + name
		cache[key] = path
		return path
	}

	parent := fmt.Sprintf(`\record_%d`, parentRef)
	if above, ok := records.parentLink(mftKey{Drive: drive, Record: parentRef}); ok &&
		mftReferenceMatches(link.ParentSequence, above.Sequence, above.InUse) {
		parent = resolveMFTPath(records, cache, drive, parentRef)
	}
	if parent == `\` {
		cache[key] = parent + name
		return parent + name
	}
	path := strings.TrimRight(parent, `\`) + `\` + name
	cache[key] = path
	return path
}
