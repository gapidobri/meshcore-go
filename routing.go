package meshcore

// Routing policy helpers, from RoutingPolicy.h.

// IsFloodHopLimitExceeded tests an inbound flood packet against hop limits:
// floodMax for any flood packet, floodMaxUnscoped for RouteTypeFlood (i.e.
// unscoped) packets and floodMaxAdvert for adverts. It reports true if the
// packet must not be forwarded.
func IsFloodHopLimitExceeded(p *Packet, floodMax, floodMaxUnscoped, floodMaxAdvert uint8) bool {
	hops := uint8(p.PathHashCount())
	// a scoped flood with code 0 (scope 0) counts as unscoped
	unscoped := p.RouteType() == RouteTypeFlood ||
		(p.RouteType() == RouteTypeTransportFlood && p.TransportCodes[0] == 0)
	return hops >= floodMax ||
		(unscoped && hops >= floodMaxUnscoped) ||
		(p.PayloadType() == PayloadTypeAdvert && hops >= floodMaxAdvert)
}

// ReplyRoute is how a server routes a reply back to the requesting client.
type ReplyRoute uint8

const (
	ReplyRoutePathReturn     ReplyRoute = iota // request arrived by flood: reply with a PATH return, flooded back
	ReplyRouteDirectSupplied                   // reply direct, along the return path supplied in the request
	ReplyRouteDirectOutPath                    // reply direct, along the stored out path for this client
	ReplyRouteFlood                            // no return path known: flood the reply
)

// ChooseReplyRoute picks the ReplyRoute for a request.
func ChooseReplyRoute(inboundIsFlood, haveSuppliedPath, haveOutPath bool) ReplyRoute {
	switch {
	case inboundIsFlood:
		return ReplyRoutePathReturn
	case haveSuppliedPath:
		return ReplyRouteDirectSupplied
	case haveOutPath:
		return ReplyRouteDirectOutPath
	}
	return ReplyRouteFlood
}

// ReplyScope is which transport scope a flooded reply is sent with.
type ReplyScope uint8

const (
	ReplyScopeRequest ReplyScope = iota // re-use the scope the request arrived on
	ReplyScopeDefault                   // fall back to this node's default region
	ReplyScopeNone                      // send unscoped (RouteTypeFlood)
)

// ChooseReplyScope picks the ReplyScope for a flooded reply.
// requestScopeKnown: the request arrived scoped and its region's key is
// known. requestWasUnscopedFlood: it arrived as an unscoped flood.
// defaultScopeKnown: this node has a default region with a usable key.
func ChooseReplyScope(requestScopeKnown, requestWasUnscopedFlood, defaultScopeKnown bool) ReplyScope {
	switch {
	case requestScopeKnown:
		return ReplyScopeRequest
	case requestWasUnscopedFlood:
		return ReplyScopeNone // requester chose unscoped, so mirror it
	case defaultScopeKnown:
		return ReplyScopeDefault // scope unknowable: direct, or unresolved region
	}
	return ReplyScopeNone
}

// FloodReplyKey returns the key to flood a reply with (for
// Mesh.SendFloodScoped), following the C++ repeater's sendFloodReply:
// recvRegion is what RegionMap.RecvRegion returned for the request and
// defaultKey this node's default scope (may be nil). It returns nil for an
// unscoped reply. reqKey receives the request region's key.
func (r *RegionMap) FloodReplyKey(recvRegion *RegionEntry, defaultKey, reqKey *TransportKey) *TransportKey {
	isWildcard := recvRegion != nil && recvRegion.IsWildcard()
	reqKnown := false
	if recvRegion != nil && !isWildcard {
		var k [1]TransportKey
		reqKnown = r.TransportKeysFor(recvRegion, k[:]) > 0
		*reqKey = k[0]
	}
	switch ChooseReplyScope(reqKnown, isWildcard, defaultKey != nil && !defaultKey.IsNull()) {
	case ReplyScopeRequest:
		return reqKey
	case ReplyScopeDefault:
		return defaultKey
	}
	return nil
}
