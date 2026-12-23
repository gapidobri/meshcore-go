package meshcore

import (
	"fmt"
	"testing"
)

func regionPacket(typ uint8, payload []byte) *Packet {
	p := &Packet{Header: typ<<PHTypeShift | RouteTypeTransportFlood}
	p.PayloadLen = copy(p.Payload[:], payload)
	return p
}

func TestGoldenTransport(t *testing.T) {
	g := loadGolden(t)
	if len(g.Transport) == 0 {
		t.Fatal("no transport vectors")
	}
	for i, c := range g.Transport {
		k := HashtagKey(c.Name)
		p := regionPacket(c.Type, unhex(t, c.Payload))
		if got := k.TransportCode(p); h(k[:]) != c.Key || got != c.Code {
			t.Errorf("transport %d (%s): key %s code %d, want %s %d", i, c.Name, h(k[:]), got, c.Key, c.Code)
		}
	}
}

func rid(e *RegionEntry) string {
	if e == nil {
		return "null"
	}
	return fmt.Sprint(e.ID)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// regionOps mirrors emitRegions in tools/golden/harness.cpp.
func regionOps(t *testing.T) []string {
	var log []string
	L := func(s string) { log = append(log, s) }
	m := NewRegionMap()

	eu := m.PutRegion("europe", 0, 0)
	L("put europe " + rid(eu))
	uk := m.PutRegion("#uk", eu.ID, 0)
	L("put #uk " + rid(uk))
	L("put $secret " + rid(m.PutRegion("$secret", 0, 0)))
	L("put bad.name " + rid(m.PutRegion("bad.name", 0, 0)))
	L("put bad_space " + rid(m.PutRegion("bad name", 0, 0)))
	L("put uk self " + rid(m.PutRegion("uk", uk.ID, 0)))
	L("put long " + rid(m.PutRegion("très-long-name-that-exceeds-thirty-bytes", 0, 0)))
	L("put fixed " + rid(m.PutRegion("fixed", 0, 77)))
	L("put next " + rid(m.PutRegion("next", 77, 0)))
	L("put berlin " + rid(m.PutRegion("berlin", eu.ID, 0)))
	L("reparent uk " + rid(m.PutRegion("uk", 77, 0)) + fmt.Sprintf(" parent=%d", m.FindByName("uk").Parent))
	m.FindByName("europe").Flags = 0
	m.FindByName("uk").Flags = RegionDenyDirect
	m.Wildcard().Flags = RegionDenyFlood
	m.SetHomeRegion(m.FindByName("uk"))
	m.SetDefaultRegion(m.FindByName("europe"))
	L("home " + rid(m.HomeRegion()) + " default " + rid(m.DefaultRegion()))

	for _, n := range []string{"#europe", "uk", "*", "nope", "#", ""} {
		L(fmt.Sprintf("byname '%s' ", n) + rid(m.FindByName(n)))
	}
	for _, n := range []string{"eu", "u", "fix", "ne", "zzz", "*", "#b"} {
		L(fmt.Sprintf("byprefix '%s' ", n) + rid(m.FindByNamePrefix(n)))
	}
	for _, id := range []uint16{77, 0, 999, 1} {
		L(fmt.Sprintf("byid %d ", id) + rid(m.FindByID(id)))
	}

	L("tree " + string(m.AppendTree(nil)))
	for _, max := range []int{64, 12, 3} {
		for inv := 0; inv < 2; inv++ {
			buf := make([]byte, max)
			n := m.ExportNames(buf, RegionDenyFlood, inv == 1)
			L(fmt.Sprintf("names max=%d inv=%d len=%d '%s'", max, inv, n, buf[:n]))
		}
	}

	payload := pattern(20, 3, 5)
	for _, s := range []string{"#europe", "#uk", "#fixed", "#next", "#berlin", "#nope"} {
		k := HashtagKey(s)
		p := regionPacket(PayloadTypeGrpTxt, payload)
		p.TransportCodes[0] = k.TransportCode(p)
		L(fmt.Sprintf("match %s code=%d deny_flood=", s, p.TransportCodes[0]) + rid(m.FindMatch(p, RegionDenyFlood)) +
			" any=" + rid(m.FindMatch(p, 0)) + " deny_direct=" + rid(m.FindMatch(p, RegionDenyDirect)))
	}
	L("match code0 " + rid(m.FindMatch(regionPacket(PayloadTypeGrpTxt, payload), RegionDenyFlood)))

	saved, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	L("saved " + h(saved))

	L(fmt.Sprintf("remove europe %d", b2i(m.RemoveRegion(m.FindByName("europe")))))
	L(fmt.Sprintf("remove wildcard %d", b2i(m.RemoveRegion(m.Wildcard()))))
	L(fmt.Sprintf("remove berlin %d", b2i(m.RemoveRegion(m.FindByName("berlin")))))
	gone := *m.FindByID(1)
	L(fmt.Sprintf("remove europe again %d", b2i(m.RemoveRegion(&gone))))
	L(fmt.Sprintf("remove europe gone %d", b2i(m.RemoveRegion(&gone))))
	L(fmt.Sprintf("count %d", m.Count()))
	L("tree " + string(m.AppendTree(nil)))

	m2 := NewRegionMap()
	err = m2.UnmarshalBinary(saved)
	L(fmt.Sprintf("load %d count=%d", b2i(err == nil), m2.Count()) + " home " + rid(m2.HomeRegion()) + " default " +
		rid(m2.DefaultRegion()) + fmt.Sprintf(" wildflags=%d", m2.Wildcard().Flags))
	L("tree " + string(m2.AppendTree(nil)))
	L("load put " + rid(m2.PutRegion("after", 0, 0)))

	for _, cut := range []int{len(saved) - 5, 10, 4} {
		err := m2.UnmarshalBinary(saved[:cut])
		L(fmt.Sprintf("load cut=%d %d count=%d", cut, b2i(err == nil), m2.Count()))
	}
	return log
}

func TestGoldenRegions(t *testing.T) {
	g := loadGolden(t)
	got := regionOps(t)
	if len(got) != len(g.Regions) {
		t.Errorf("%d log lines, want %d", len(got), len(g.Regions))
	}
	for i := 0; i < len(got) && i < len(g.Regions); i++ {
		if got[i] != g.Regions[i] {
			t.Errorf("line %d:\n got %q\nwant %q", i, got[i], g.Regions[i])
		}
	}
}

func TestPrivateRegionKeys(t *testing.T) {
	m := NewRegionMap()
	priv := m.PutRegion("$club", 0, 0)
	priv.Flags = 0
	p := regionPacket(PayloadTypeGrpTxt, []byte("hi"))
	key := TransportKey{1, 2, 3}
	p.TransportCodes[0] = key.TransportCode(p)

	if m.FindMatch(p, RegionDenyFlood) != nil {
		t.Fatal("private region matched without PrivateKeys")
	}
	m.PrivateKeys = func(id uint16, dst []TransportKey) int {
		if id != priv.ID {
			return 0
		}
		dst[0] = TransportKey{9}
		dst[1] = key
		return 2
	}
	if m.FindMatch(p, RegionDenyFlood) != priv {
		t.Fatal("private region not matched by its second key")
	}
}

func TestRecvRegionAndReplyKey(t *testing.T) {
	m := NewRegionMap()
	eu := m.PutRegion("europe", 0, 0)
	eu.Flags = 0
	m.PutRegion("denied", 0, 0)
	euKey := HashtagKey("#europe")
	def := HashtagKey("#default")

	p := regionPacket(PayloadTypeGrpTxt, []byte("x"))
	p.TransportCodes[0] = euKey.TransportCode(p)
	if m.RecvRegion(p) != eu {
		t.Fatal("scoped flood not matched")
	}
	var scratch TransportKey
	if k := m.FloodReplyKey(eu, &def, &scratch); k == nil || *k != euKey {
		t.Fatal("reply should reuse the request scope")
	}

	deniedKey := HashtagKey("#denied")
	p.TransportCodes[0] = deniedKey.TransportCode(p)
	if m.RecvRegion(p) != nil {
		t.Fatal("denied region matched")
	}
	if k := m.FloodReplyKey(nil, &def, &scratch); k != &def {
		t.Fatal("unknown scope should reply with the default scope")
	}
	if k := m.FloodReplyKey(nil, nil, &scratch); k != nil {
		t.Fatal("no default: reply unscoped")
	}

	p.Header = PayloadTypeGrpTxt<<PHTypeShift | RouteTypeFlood
	if r := m.RecvRegion(p); r != m.Wildcard() {
		t.Fatal("unscoped flood should map to the wildcard")
	}
	if k := m.FloodReplyKey(m.Wildcard(), &def, &scratch); k != nil {
		t.Fatal("unscoped request: reply unscoped")
	}
	m.Wildcard().Flags = RegionDenyFlood
	if m.RecvRegion(p) != nil {
		t.Fatal("wildcard denies flooding")
	}
	p.Header = PayloadTypeGrpTxt<<PHTypeShift | RouteTypeDirect
	if m.RecvRegion(p) != nil {
		t.Fatal("direct packets have no region")
	}
}

func TestFindMatchScopeZero(t *testing.T) {
	m := NewRegionMap()
	p := &Packet{Header: PayloadTypeGrpTxt<<PHTypeShift | RouteTypeTransportFlood}
	if m.RecvRegion(p) != m.Wildcard() {
		t.Error("scope 0 did not match an allowed wildcard")
	}
	m.Wildcard().Flags = RegionDenyFlood
	if m.RecvRegion(p) != nil {
		t.Error("scope 0 matched a wildcard that denies floods")
	}
	if m.FindMatch(p, RegionDenyDirect) != m.Wildcard() {
		t.Error("mask not respected")
	}
}

func TestFloodHopLimit(t *testing.T) {
	p := &Packet{Header: PayloadTypeGrpTxt<<PHTypeShift | RouteTypeTransportFlood}
	p.TransportCodes[0] = 0x1234
	p.SetPathHashSizeAndCount(2, 3)
	if IsFloodHopLimitExceeded(p, 64, 0, 64) {
		t.Error("scoped packet limited by the unscoped limit")
	}
	if !IsFloodHopLimitExceeded(p, 3, 64, 64) {
		t.Error("flood max not applied")
	}
	p.TransportCodes[0] = 0
	if !IsFloodHopLimitExceeded(p, 64, 3, 64) {
		t.Error("unscoped max not applied to scope 0")
	}
	if IsFloodHopLimitExceeded(p, 64, 4, 64) {
		t.Error("scope 0 packet limited below the unscoped max")
	}
	p.Header = PayloadTypeGrpTxt<<PHTypeShift | RouteTypeFlood
	if !IsFloodHopLimitExceeded(p, 64, 3, 64) {
		t.Error("unscoped max not applied")
	}
	p.Header = PayloadTypeAdvert<<PHTypeShift | RouteTypeTransportFlood
	if !IsFloodHopLimitExceeded(p, 64, 64, 2) {
		t.Error("advert max not applied")
	}
}

// TestScopedForwardDoesNotAllocate checks the region match on the forward
// path stays allocation free.
func TestScopedForwardDoesNotAllocate(t *testing.T) {
	m := NewRegionMap()
	for _, n := range []string{"a", "b", "c", "europe"} {
		m.PutRegion(n, 0, 0).Flags = 0
	}
	key := HashtagKey("#europe")
	p := regionPacket(PayloadTypeGrpTxt, pattern(60, 1, 1))
	p.TransportCodes[0] = key.TransportCode(p)
	m.RecvRegion(p) // warm the key cache
	allocs := testing.AllocsPerRun(100, func() {
		if m.RecvRegion(p) == nil {
			t.Fatal("no match")
		}
	})
	if allocs != 0 {
		t.Errorf("%v allocs per match", allocs)
	}
}
