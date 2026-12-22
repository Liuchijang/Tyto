// Package esedb reads tables out of an Extensible Storage Engine database, the
// format of SRUDB.dat.
//
// It replaces www.velocidex.com/golang/go-ese, whose last release predates the
// page format Windows 11 writes. Four of its behaviours were wrong on real
// databases, and only the first one was loud:
//
//   - The page's tag count was read as 16 bits. From format revision 0x12C the top
//     four are the number of reserved tags, so most pages of a Windows 11 database
//     appeared to hold 4096 extra records and the walk panicked on the garbage.
//   - The record's NULL bit array was ignored, so an unset column came back as the
//     fill bytes in its slot.
//   - DateTime was truncated to the second rather than rounded. The stored double
//     lands a fraction of a microsecond either side of the whole second, so about
//     one timestamp in ten came out a second early.
//   - Eight-byte tagged columns were read from the start of the record.
//
// Only what a triage needs is here: the catalog, a table's leaf records, and
// column decoding. Transaction logs are never replayed and values stored in a
// separate long-value tree are left absent. Stdlib-only, like internal/registryfile
// and internal/olecf.
package esedb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"time"
	"unicode/utf16"
)

const (
	fileMagic   = 0x89ABCDEF
	catalogPage = 4

	smallHeader = 40
	largeHeader = 80
	// Above this page size the format widens tag offsets to 15 bits and moves the
	// tag flags into the record itself.
	maxSmallPage = 8192

	pageLeaf      = 0x02
	pageEmpty     = 0x08
	pageSpaceTree = 0x20
	pageIndex     = 0x40
	pageLongValue = 0x80

	tagDeleted    = 0x2
	tagCompressed = 0x4

	catalogTable  = 1
	catalogColumn = 2

	firstVariable = 128
	firstTagged   = 256
)

// Column types as the catalog stores them (JET_coltyp).
const (
	typeBit = iota + 1
	typeUint8
	typeInt16
	typeInt32
	typeCurrency
	typeFloat32
	typeFloat64
	typeDateTime
	typeBinary
	typeText
	typeLongBinary
	typeLongText
	_
	typeUint32
	typeInt64
	typeGUID
	typeUint16
)

const codePageUnicode = 1200

var (
	errBadRecord = errors.New("malformed record")
	// errErased is a deleted record whose content the engine already cleared.
	errErased = errors.New("erased record")
)

// Row holds the columns a record actually sets. A NULL column is absent.
type Row map[string]any

// Get returns a column's value and whether the record sets it.
func (r Row) Get(name string) (any, bool) {
	value, ok := r[name]
	return value, ok
}

// Damage counts what a table walk could not read. A walk that skipped something
// still returns every other row, so the caller has to report this.
type Damage struct {
	Pages   int
	Records int
}

// Any reports whether anything was skipped.
func (d Damage) Any() bool { return d.Pages > 0 || d.Records > 0 }

type column struct {
	name     string
	id       int
	kind     uint32
	size     int
	codePage uint32
	// offset is where a fixed column sits, from the start of the record.
	offset int
}

type table struct {
	name    string
	root    uint32
	columns []column
}

// DB is an open database.
type DB struct {
	reader   io.ReaderAt
	pageSize int
	tables   map[string]*table
}

// Open reads the header and the catalog.
func Open(reader io.ReaderAt) (*DB, error) {
	header := make([]byte, 240)
	if _, err := reader.ReadAt(header, 0); err != nil {
		return nil, fmt.Errorf("read database header: %w", err)
	}
	if magic := binary.LittleEndian.Uint32(header[4:]); magic != fileMagic {
		return nil, fmt.Errorf("not an ESE database: signature %#x", magic)
	}
	pageSize := int(binary.LittleEndian.Uint32(header[236:]))
	switch pageSize {
	case 4096, 8192, 16384, 32768:
	default:
		return nil, fmt.Errorf("unsupported ESE page size %d", pageSize)
	}

	db := &DB{reader: reader, pageSize: pageSize, tables: map[string]*table{}}
	if err := db.readCatalog(); err != nil {
		return nil, fmt.Errorf("read catalog: %w", err)
	}
	return db, nil
}

// Tables lists the tables in name order.
func (db *DB) Tables() []string {
	names := make([]string, 0, len(db.tables))
	for name := range db.tables {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Columns lists a table's columns in the order the catalog declares them.
func (db *DB) Columns(name string) ([]string, error) {
	t, ok := db.tables[name]
	if !ok {
		return nil, fmt.Errorf("table %s not present in catalog", name)
	}
	names := make([]string, 0, len(t.columns))
	for _, col := range t.columns {
		names = append(names, col.name)
	}
	return names, nil
}

// Walk calls fn for every record of a table, in key order. Records marked deleted
// but not yet cleared are included: they are evidence the table still holds. An error from fn stops
// the walk and is returned.
func (db *DB) Walk(name string, fn func(Row) error) (Damage, error) {
	t, ok := db.tables[name]
	if !ok {
		return Damage{}, fmt.Errorf("table %s not present in catalog", name)
	}
	var badRecords int
	damage, err := db.walkRecords(t.root, func(record []byte) error {
		row, err := t.decode(record, db.pageSize > maxSmallPage)
		if err != nil {
			badRecords++
			return nil
		}
		return fn(row)
	})
	damage.Records += badRecords
	return damage, err
}

// page is one database page with its tag array still encoded.
type page struct {
	data   []byte
	header int
	object uint32
	next   uint32
	flags  uint32
	first  int
	tags   int
}

func (db *DB) page(number uint32) (page, error) {
	data := make([]byte, db.pageSize)
	// The file starts with the header and its shadow copy, so page 1 is third.
	if _, err := db.reader.ReadAt(data, (int64(number)+1)*int64(db.pageSize)); err != nil {
		return page{}, fmt.Errorf("read page %d: %w", number, err)
	}
	p := page{
		data:   data,
		header: smallHeader,
		next:   binary.LittleEndian.Uint32(data[20:]),
		object: binary.LittleEndian.Uint32(data[24:]),
		flags:  binary.LittleEndian.Uint32(data[36:]),
	}
	if db.pageSize > maxSmallPage {
		p.header = largeHeader
	}
	// Low 12 bits count the tags; the high four count the reserved ones, and are
	// zero in the older format, which reserves exactly the first.
	count := binary.LittleEndian.Uint16(data[34:])
	p.tags = int(count & 0x0FFF)
	p.first = max(1, int(count>>12))
	if p.header+4*p.tags > len(data) {
		return page{}, fmt.Errorf("page %d declares %d tags", number, p.tags)
	}
	return p, nil
}

// value returns one tag's bytes with the key prefix stripped.
func (p page) value(index int) ([]byte, error) {
	at := len(p.data) - 4*(index+1)
	size := int(binary.LittleEndian.Uint16(p.data[at:]))
	offset := int(binary.LittleEndian.Uint16(p.data[at+2:]))

	large := p.header == largeHeader
	mask, flags := 0x1FFF, offset>>13
	if large {
		mask = 0x7FFF
	}
	size, offset = size&mask, offset&mask

	start, end := p.header+offset, p.header+offset+size
	if end > len(p.data)-4*p.tags || size < 2 {
		return nil, errBadRecord
	}
	value := p.data[start:end]
	if large {
		flags = int(binary.LittleEndian.Uint16(value) >> 13)
	}
	// A compressed key keeps only its suffix here, behind the length of the part
	// it shares with the page's common key.
	if flags&tagCompressed != 0 {
		value = value[2:]
	}
	if len(value) < 2 {
		return nil, errBadRecord
	}
	key := 2 + int(binary.LittleEndian.Uint16(value)&0x1FFF)
	if key > len(value) {
		return nil, errBadRecord
	}
	if flags&tagDeleted != 0 && len(value)-key < 4 {
		return nil, errErased
	}
	return value[key:], nil
}

// walkRecords visits the leaf records of the tree rooted at root.
//
// Every page has to carry the root's object id. A database copied while the engine
// was writing can hold a link to a page since handed to another table, and those
// records would otherwise be decoded with this table's columns.
func (db *DB) walkRecords(root uint32, fn func([]byte) error) (Damage, error) {
	var damage Damage
	first, err := db.page(root)
	if err != nil {
		return damage, err
	}
	object := first.object
	seen := map[uint32]bool{}

	var visit func(number uint32) error
	visit = func(number uint32) error {
		// The leaves are linked as well as parented. Following both recovers a leaf
		// whose parent entry had not been written yet.
		for number != 0 && !seen[number] {
			seen[number] = true
			p, err := db.page(number)
			if err != nil || p.object != object {
				damage.Pages++
				return nil
			}
			if p.flags&(pageSpaceTree|pageIndex|pageLongValue) != 0 {
				damage.Pages++
				return nil
			}
			if p.flags&pageEmpty == 0 {
				for i := p.first; i < p.tags; i++ {
					value, err := p.value(i)
					if err == errErased {
						continue
					}
					if err != nil {
						damage.Records++
						continue
					}
					if p.flags&pageLeaf != 0 {
						if err := fn(value); err != nil {
							return err
						}
						continue
					}
					if len(value) < 4 {
						damage.Records++
						continue
					}
					if err := visit(binary.LittleEndian.Uint32(value)); err != nil {
						return err
					}
				}
			}
			number = p.next
		}
		return nil
	}
	err = visit(root)
	return damage, err
}

// readCatalog builds the table list from MSysObjects, whose own layout is fixed.
func (db *DB) readCatalog() error {
	byID := map[uint32]*table{}
	columns := map[uint32][]column{}

	damage, err := db.walkRecords(catalogPage, func(record []byte) error {
		if len(record) < 33 {
			return nil
		}
		variable, _, err := variableColumns(record)
		if err != nil || len(variable) == 0 {
			return nil
		}
		owner := binary.LittleEndian.Uint32(record[4:])
		id := binary.LittleEndian.Uint32(record[10:])
		kindOrRoot := binary.LittleEndian.Uint32(record[14:])
		name := string(variable[0])

		switch binary.LittleEndian.Uint16(record[8:]) {
		case catalogTable:
			byID[owner] = &table{name: name, root: kindOrRoot}
		case catalogColumn:
			columns[owner] = append(columns[owner], column{
				name:     name,
				id:       int(id),
				kind:     kindOrRoot,
				size:     int(binary.LittleEndian.Uint32(record[18:])),
				codePage: binary.LittleEndian.Uint32(record[26:]),
				offset:   int(binary.LittleEndian.Uint16(record[31:])),
			})
		}
		return nil
	})
	if err != nil {
		return err
	}
	for owner, t := range byID {
		t.columns = columns[owner]
		sort.SliceStable(t.columns, func(i, j int) bool { return t.columns[i].id < t.columns[j].id })
		db.tables[t.name] = t
	}
	if len(db.tables) == 0 {
		return fmt.Errorf("no tables found (%d unreadable page(s))", damage.Pages)
	}
	return nil
}

// variableColumns splits out the variable section and reports where the tagged
// section starts. A NULL entry is a nil slice.
func variableColumns(record []byte) ([][]byte, int, error) {
	if len(record) < 4 {
		return nil, 0, errBadRecord
	}
	count := max(0, int(record[1])-(firstVariable-1))
	sizes := int(binary.LittleEndian.Uint16(record[2:]))
	data := sizes + 2*count
	if sizes < 4 || data > len(record) {
		return nil, 0, errBadRecord
	}

	values := make([][]byte, count)
	previous := 0
	for i := range values {
		// Each entry is where the value ends, with the top bit marking NULL.
		entry := int(binary.LittleEndian.Uint16(record[sizes+2*i:]))
		end := entry & 0x7FFF
		if end < previous || data+end > len(record) {
			return nil, 0, errBadRecord
		}
		if entry&0x8000 == 0 {
			values[i] = record[data+previous : data+end : data+end]
		}
		previous = end
	}
	return values, data + previous, nil
}

func (t *table) decode(record []byte, large bool) (Row, error) {
	variable, tagStart, err := variableColumns(record)
	if err != nil {
		return nil, err
	}
	lastFixed := int(record[0])
	fixedEnd := int(binary.LittleEndian.Uint16(record[2:]))
	// The NULL bit array closes the fixed section, one bit per fixed column.
	nulls := fixedEnd - (lastFixed+7)/8
	if nulls < 4 {
		return nil, errBadRecord
	}
	tagged, err := taggedColumns(record[tagStart:], large)
	if err != nil {
		return nil, err
	}

	row := make(Row, len(t.columns))
	for _, col := range t.columns {
		var raw []byte
		switch {
		case col.id < firstVariable:
			bit := col.id - 1
			if col.id < 1 || col.id > lastFixed || record[nulls+bit/8]>>(bit%8)&1 == 1 {
				continue
			}
			if col.offset < 4 || col.offset+col.size > nulls {
				return nil, errBadRecord
			}
			raw = record[col.offset : col.offset+col.size]
		case col.id < firstTagged:
			if index := col.id - firstVariable; index < len(variable) {
				raw = variable[index]
			}
		default:
			raw = tagged[col.id]
		}
		if raw == nil {
			continue
		}
		if value, ok := col.value(raw); ok {
			row[col.name] = value
		}
	}
	return row, nil
}

// Tagged-column header bits. The first three sit in the offset word of a small
// page; the rest in the byte ahead of the value.
const (
	taggedNull     = 0x2000
	taggedExtended = 0x4000

	extendedCompressed = 0x02
	extendedSeparated  = 0x04
	extendedMultiple   = 0x08 | 0x10
	extendedNull       = 0x20
	extendedEncrypted  = 0x40
)

// taggedColumns indexes the sparse columns a record carries.
//
// A value kept in another tree, compressed, encrypted or multi-valued is left out:
// absent is honest, and the bytes in the record are not the value.
func taggedColumns(section []byte, large bool) (map[int][]byte, error) {
	if len(section) < 4 {
		return nil, nil
	}
	mask := 0x1FFF
	if large {
		mask = 0x7FFF
	}
	first := int(binary.LittleEndian.Uint16(section[2:])) & mask
	if first < 4 || first%4 != 0 || first > len(section) {
		return nil, errBadRecord
	}

	values := make(map[int][]byte, first/4)
	for at := 0; at < first; at += 4 {
		word := int(binary.LittleEndian.Uint16(section[at+2:]))
		start, end := word&mask, len(section)
		if at+4 < first {
			end = int(binary.LittleEndian.Uint16(section[at+6:])) & mask
		}
		if start < first || end < start || end > len(section) {
			return nil, errBadRecord
		}
		if !large && word&taggedNull != 0 {
			continue
		}
		value := section[start:end:end]
		if large || word&taggedExtended != 0 {
			if len(value) == 0 {
				continue
			}
			if value[0]&(extendedCompressed|extendedSeparated|extendedMultiple|extendedNull|extendedEncrypted) != 0 {
				continue
			}
			value = value[1:]
		}
		values[int(binary.LittleEndian.Uint16(section[at:]))] = value
	}
	return values, nil
}

// value decodes a column. It reports false when the bytes do not fit the type.
func (c column) value(raw []byte) (any, bool) {
	width := map[uint32]int{
		typeBit: 1, typeUint8: 1, typeInt16: 2, typeUint16: 2, typeInt32: 4, typeUint32: 4,
		typeFloat32: 4, typeFloat64: 8, typeCurrency: 8, typeInt64: 8, typeDateTime: 8, typeGUID: 16,
	}[c.kind]
	if len(raw) < width {
		return nil, false
	}

	switch c.kind {
	case typeBit:
		return raw[0] != 0, true
	case typeUint8:
		return raw[0], true
	case typeInt16:
		return int16(binary.LittleEndian.Uint16(raw)), true
	case typeUint16:
		return binary.LittleEndian.Uint16(raw), true
	case typeInt32:
		return int32(binary.LittleEndian.Uint32(raw)), true
	case typeUint32:
		return binary.LittleEndian.Uint32(raw), true
	case typeCurrency, typeInt64:
		// Unsigned on purpose: SRUM keeps FILETIMEs and cycle counts here.
		return binary.LittleEndian.Uint64(raw), true
	case typeFloat32:
		return math.Float32frombits(binary.LittleEndian.Uint32(raw)), true
	case typeFloat64:
		return math.Float64frombits(binary.LittleEndian.Uint64(raw)), true
	case typeDateTime:
		return oleTime(math.Float64frombits(binary.LittleEndian.Uint64(raw)))
	case typeGUID:
		return fmt.Sprintf("{%08X-%04X-%04X-%04X-%012X}",
			binary.LittleEndian.Uint32(raw), binary.LittleEndian.Uint16(raw[4:]),
			binary.LittleEndian.Uint16(raw[6:]), raw[8:10], raw[10:16]), true
	case typeBinary, typeLongBinary:
		return raw, true
	case typeText, typeLongText:
		return c.text(raw), true
	}
	return nil, false
}

func (c column) text(raw []byte) string {
	if c.codePage != codePageUnicode {
		return string(raw)
	}
	units := make([]uint16, 0, len(raw)/2)
	for i := 0; i+1 < len(raw); i += 2 {
		unit := binary.LittleEndian.Uint16(raw[i:])
		if unit == 0 {
			break
		}
		units = append(units, unit)
	}
	return string(utf16.Decode(units))
}

// oleEpoch is day zero of the OLE automation date ESE stores a DateTime as.
var oleEpoch = time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC)

// oleTime converts days since the epoch, rounded to the millisecond.
//
// A double cannot hold most seconds of a day exactly; the error measured on two
// real databases is under half a microsecond, in either direction. Truncating
// turned that into a timestamp one second early.
func oleTime(days float64) (any, bool) {
	// Year 100 to year 9999, the range the type is defined over.
	if math.IsNaN(days) || days < -657434 || days >= 2958466 {
		return nil, false
	}
	whole := math.Floor(days)
	millis := math.Round((days - whole) * 24 * 60 * 60 * 1000)
	return oleEpoch.AddDate(0, 0, int(whole)).Add(time.Duration(millis) * time.Millisecond), true
}
