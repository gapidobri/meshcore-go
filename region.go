package meshcore

import (
	"encoding/binary"
	"errors"
)

// Region sizes and flags, from helpers/RegionMap.h.
const (
	MaxRegionEntries = 32
	RegionNameSize   = 31 // including the NUL terminator, so names are at most 30 bytes

	RegionDenyFlood  = 0x01
	RegionDenyDirect = 0x02 // reserved for future
)

// RegionEntry is one region in a RegionMap. ID 0 is the wildcard (root)
// region "*", which matches unscoped packets.
//
// Region names are hashtag names ("europe" and "#europe" are the same public
// region, keyed by HashtagKey("#europe")), or private names starting with
// '$', whose keys come from RegionMap.PrivateKeys.
type RegionEntry struct {
	ID     uint16
	Parent uint16
	Flags  uint8

	name [RegionNameSize]byte

	key    TransportKey // cached hashtag key
	hasKey bool
}

// IsWildcard reports whether this is the wildcard region.
func (e *RegionEntry) IsWildcard() bool { return e.ID == 0 }

// NameBytes returns the stored name (which may start with '#' or '$').
func (e *RegionEntry) NameBytes() []byte { return e.name[:cstrLen(e.name[:])] }

// Name returns the stored name (which may start with '#' or '$').
func (e *RegionEntry) Name() string { return string(e.NameBytes()) }

func (e *RegionEntry) setName(name string) {
	e.name = [RegionNameSize]byte{}
	copy(e.name[:RegionNameSize-1], name) // truncates if needed
	e.hasKey = false
}

// RegionMap is a tree of regions (flood scopes), the Go counterpart of
// helpers/RegionMap. Initialise it with Init or NewRegionMap.
//
// Pointers returned by its methods point into the map and are invalidated by
// RemoveRegion, Clear and UnmarshalBinary.
type RegionMap struct {
	// PrivateKeys, if set, stores in dst the transport keys of the private
	// ('$'-prefixed) region id and returns how many it stored. Without it
	// private regions have no keys, as in the C++ (whose key store is not
	// implemented yet).
	PrivateKeys func(id uint16, dst []TransportKey) int

	nextID, homeID, defaultID uint16
	n                         int
	regions                   [MaxRegionEntries]RegionEntry
	wildcard                  RegionEntry
	keys                      [4]TransportKey // FindMatch scratch, so it does not escape
}

// NewRegionMap returns an empty RegionMap.
func NewRegionMap() *RegionMap {
	r := &RegionMap{}
	r.Init()
	return r
}

// Init empties the map, including the home and default regions. The
// wildcard allows flood and direct packets.
func (r *RegionMap) Init() {
	r.nextID = 1
	r.n = 0
	r.homeID, r.defaultID = 0, 0
	r.wildcard = RegionEntry{}
	r.wildcard.setName("*")
}

// IsRegionNameChar reports whether c may appear in a region name: letters
// and digits (including all non-ASCII bytes), '-', '$' and '#'.
func IsRegionNameChar(c byte) bool {
	return c == '-' || c == '$' || c == '#' || (c >= '0' && c <= '9') || c >= 'A'
}

func skipHash(name []byte) []byte {
	if len(name) > 0 && name[0] == '#' {
		return name[1:]
	}
	return name
}

func skipHashStr(name string) string {
	if len(name) > 0 && name[0] == '#' {
		return name[1:]
	}
	return name
}

// PutRegion adds a region named name under parentID, or moves an existing
// region with that name under parentID. A new region gets id, or the next
// free ID if id is 0, and is created with RegionDenyFlood set. It returns
// nil if the name is invalid, the map is full, or the region would become
// its own parent.
func (r *RegionMap) PutRegion(name string, parentID, id uint16) *RegionEntry {
	for i := 0; i < len(name); i++ {
		if !IsRegionNameChar(name[i]) {
			return nil
		}
	}
	if e := r.FindByName(name); e != nil {
		if e.ID == parentID {
			return nil // invalid parent
		}
		e.Parent = parentID // re-parent / move this region in the hierarchy
		return e
	}
	if r.n >= MaxRegionEntries {
		return nil // full
	}
	e := &r.regions[r.n]
	r.n++
	*e = RegionEntry{Flags: RegionDenyFlood, Parent: parentID} // deny by default
	if id == 0 {
		e.ID = r.nextID
		r.nextID++
	} else {
		e.ID = id
	}
	e.setName(name)
	return e
}

// TransportKeysFor stores the transport keys of region e in dst and returns
// how many it stored.
func (r *RegionMap) TransportKeysFor(e *RegionEntry, dst []TransportKey) int {
	if len(dst) == 0 {
		return 0
	}
	name := e.NameBytes()
	if len(name) > 0 && name[0] == '$' { // private region
		if r.PrivateKeys == nil {
			return 0
		}
		return r.PrivateKeys(e.ID, dst)
	}
	if !e.hasKey { // '#' hashtag region, or an implicit one without the '#'
		e.key = hashtagKeyFor(name)
		e.hasKey = true
	}
	dst[0] = e.key
	return 1
}

// FindMatch returns the region whose key produced p.TransportCodes[0],
// considering only regions with none of the mask flags set. A code of 0
// (scope 0) matches the wildcard, under the same mask. It returns nil if no
// region matches.
func (r *RegionMap) FindMatch(p *Packet, mask uint8) *RegionEntry {
	if p.TransportCodes[0] == 0 {
		if r.wildcard.Flags&mask != 0 {
			return nil
		}
		return &r.wildcard
	}
	for i := 0; i < r.n; i++ {
		e := &r.regions[i]
		if e.Flags&mask != 0 {
			continue // region does not allow this
		}
		n := r.TransportKeysFor(e, r.keys[:])
		for j := 0; j < n; j++ {
			if r.keys[j].TransportCode(p) == p.TransportCodes[0] {
				return e
			}
		}
	}
	return nil
}

// RecvRegion classifies a received packet the way the C++ repeater does: a
// transport flood packet maps to the region matching its code, a plain flood
// packet to the wildcard (unless the wildcard denies flooding), and anything
// else to nil. Call it from Handler.OnRecvPacket; a flood packet with a nil
// region should not be forwarded.
func (r *RegionMap) RecvRegion(p *Packet) *RegionEntry {
	switch p.RouteType() {
	case RouteTypeTransportFlood:
		return r.FindMatch(p, RegionDenyFlood)
	case RouteTypeFlood:
		if r.wildcard.Flags&RegionDenyFlood != 0 {
			return nil
		}
		return &r.wildcard
	}
	return nil
}

// Wildcard returns the wildcard (root) region.
func (r *RegionMap) Wildcard() *RegionEntry { return &r.wildcard }

// FindByName returns the region named name, ignoring a leading '#' on
// either side. "*" returns the wildcard.
func (r *RegionMap) FindByName(name string) *RegionEntry {
	if name == "*" {
		return &r.wildcard
	}
	name = skipHashStr(name)
	for i := 0; i < r.n; i++ {
		if string(skipHash(r.regions[i].NameBytes())) == name {
			return &r.regions[i]
		}
	}
	return nil
}

// FindByNamePrefix is FindByName, but if there is no exact match it returns
// the last region whose name starts with prefix.
func (r *RegionMap) FindByNamePrefix(prefix string) *RegionEntry {
	if prefix == "*" {
		return &r.wildcard
	}
	prefix = skipHashStr(prefix)
	var partial *RegionEntry
	for i := 0; i < r.n; i++ {
		name := skipHash(r.regions[i].NameBytes())
		if string(name) == prefix {
			return &r.regions[i] // a complete match is preferred
		}
		if len(name) >= len(prefix) && string(name[:len(prefix)]) == prefix {
			partial = &r.regions[i]
		}
	}
	return partial
}

// FindByID returns the region with the given ID; 0 is the wildcard.
func (r *RegionMap) FindByID(id uint16) *RegionEntry {
	if id == 0 {
		return &r.wildcard
	}
	for i := 0; i < r.n; i++ {
		if r.regions[i].ID == id {
			return &r.regions[i]
		}
	}
	return nil
}

// HomeRegion returns this node's home region (the wildcard if unset), or
// nil if it no longer exists.
func (r *RegionMap) HomeRegion() *RegionEntry { return r.FindByID(r.homeID) }

// SetHomeRegion sets the home region; nil resets it to the wildcard.
func (r *RegionMap) SetHomeRegion(e *RegionEntry) { r.homeID = idOf(e) }

// DefaultRegion returns the region this node scopes its own floods to, or
// nil if unset.
func (r *RegionMap) DefaultRegion() *RegionEntry {
	if r.defaultID == 0 {
		return nil
	}
	return r.FindByID(r.defaultID)
}

// SetDefaultRegion sets the default region; nil unsets it.
func (r *RegionMap) SetDefaultRegion(e *RegionEntry) { r.defaultID = idOf(e) }

func idOf(e *RegionEntry) uint16 {
	if e == nil {
		return 0
	}
	return e.ID
}

// RemoveRegion removes the region with e's ID. It fails for the wildcard, for
// regions that still have children, and for unknown regions.
func (r *RegionMap) RemoveRegion(e *RegionEntry) bool {
	id := e.ID
	if id == 0 {
		return false // cannot remove the wildcard
	}
	for i := 0; i < r.n; i++ {
		if r.regions[i].Parent == id {
			return false // must remove child regions first
		}
	}
	for i := 0; i < r.n; i++ {
		if r.regions[i].ID == id {
			copy(r.regions[i:r.n], r.regions[i+1:r.n])
			r.n--
			r.regions[r.n] = RegionEntry{}
			return true
		}
	}
	return false // not found
}

// Clear removes all regions, keeping the IDs, the home and default regions
// and the wildcard flags.
func (r *RegionMap) Clear() { r.n = 0 }

// ResetFrom empties the map and continues the ID sequence of src, for
// building a replacement map.
func (r *RegionMap) ResetFrom(src *RegionMap) {
	r.n = 0
	r.nextID = src.nextID
}

// Count returns the number of regions, not counting the wildcard.
func (r *RegionMap) Count() int { return r.n }

// ByIndex returns region i, for 0 <= i < Count().
func (r *RegionMap) ByIndex(i int) *RegionEntry { return &r.regions[i] }

// ExportNames writes the comma-separated names (without '#') of the regions
// that have none of the mask flags set (all of them if invert is set) to
// dst, wildcard first, and returns the length. Like the C++, a name is
// written only if it fits in len(dst) with room for a separator and a NUL
// terminator, so replies are byte-identical; no terminator is written.
func (r *RegionMap) ExportNames(dst []byte, mask uint8, invert bool) int {
	matches := func(flags uint8) bool {
		if invert {
			return flags&mask != 0
		}
		return flags&mask == 0
	}
	n := 0
	if matches(r.wildcard.Flags) && len(dst) >= 2 {
		dst[0], dst[1] = '*', ','
		n = 2
	}
	for i := 0; i < r.n; i++ {
		e := &r.regions[i]
		if !matches(e.Flags) {
			continue
		}
		name := skipHash(e.NameBytes())
		if n+len(name)+2 < len(dst) { // only append if the name will fit
			n += copy(dst[n:], name)
			dst[n] = ','
			n++
		}
	}
	if n > 0 {
		n-- // no trailing comma
	}
	return n
}

// AppendTree appends the region hierarchy as indented text, one region per
// line, to dst: the name (without '#'), '^' for the home region, and " F"
// if flooding is allowed.
func (r *RegionMap) AppendTree(dst []byte) []byte {
	return r.appendTree(dst, 0, &r.wildcard)
}

func (r *RegionMap) appendTree(dst []byte, indent int, e *RegionEntry) []byte {
	if indent > MaxRegionEntries {
		return dst // a parent cycle (only possible via UnmarshalBinary)
	}
	for i := 0; i < indent; i++ {
		dst = append(dst, ' ')
	}
	dst = append(dst, skipHash(e.NameBytes())...)
	if e.ID == r.homeID {
		dst = append(dst, '^')
	}
	if e.Flags&RegionDenyFlood == 0 {
		dst = append(dst, " F"...)
	}
	dst = append(dst, '\n')
	for i := 0; i < r.n; i++ {
		if r.regions[i].Parent == e.ID && r.regions[i].ID != e.ID {
			dst = r.appendTree(dst, indent+1, &r.regions[i])
		}
	}
	return dst
}

// Persistence uses the C++ "/regions2" file layout, so region files move
// between implementations unchanged.
const (
	regionHeaderSize = 10
	regionRecordSize = 2 + 2 + RegionNameSize + 1 + 128
)

// AppendBinary appends the map in the C++ "/regions2" file format to b.
func (r *RegionMap) AppendBinary(b []byte) ([]byte, error) {
	b = append(b, 0, 0, 0) // reserved header
	b = binary.LittleEndian.AppendUint16(b, r.defaultID)
	b = binary.LittleEndian.AppendUint16(b, r.homeID)
	b = append(b, r.wildcard.Flags)
	b = binary.LittleEndian.AppendUint16(b, r.nextID)
	var pad [128]byte
	for i := 0; i < r.n; i++ {
		e := &r.regions[i]
		b = binary.LittleEndian.AppendUint16(b, e.ID)
		b = binary.LittleEndian.AppendUint16(b, e.Parent)
		b = append(b, e.name[:]...)
		b = append(b, e.Flags)
		b = append(b, pad[:]...)
	}
	return b, nil
}

// MarshalBinary returns the map in the C++ "/regions2" file format.
func (r *RegionMap) MarshalBinary() ([]byte, error) {
	return r.AppendBinary(make([]byte, 0, regionHeaderSize+r.n*regionRecordSize))
}

var errRegionData = errors.New("meshcore: truncated region data")

// UnmarshalBinary replaces the map's regions with those in b (C++
// "/regions2" format). PrivateKeys is kept. Like the C++, on truncated data
// it keeps the regions read so far and returns an error; at most
// MaxRegionEntries regions are read.
func (r *RegionMap) UnmarshalBinary(b []byte) error {
	r.n = 0
	r.nextID = 1
	r.homeID, r.defaultID = 0, 0
	if len(b) < regionHeaderSize {
		return errRegionData
	}
	r.defaultID = binary.LittleEndian.Uint16(b[3:])
	r.homeID = binary.LittleEndian.Uint16(b[5:])
	r.wildcard.Flags = b[7]
	r.nextID = binary.LittleEndian.Uint16(b[8:])
	b = b[regionHeaderSize:]
	for r.n < MaxRegionEntries && len(b) > 0 {
		if len(b) < regionRecordSize {
			return errRegionData // partial read or corruption
		}
		e := &r.regions[r.n]
		*e = RegionEntry{
			ID:     binary.LittleEndian.Uint16(b[0:]),
			Parent: binary.LittleEndian.Uint16(b[2:]),
			Flags:  b[4+RegionNameSize],
		}
		copy(e.name[:], b[4:4+RegionNameSize])
		if e.ID >= r.nextID { // make sure nextID is valid
			r.nextID = e.ID + 1
		}
		r.n++
		b = b[regionRecordSize:]
	}
	return nil
}

func cstrLen(b []byte) int {
	for i, c := range b {
		if c == 0 {
			return i
		}
	}
	return len(b)
}
