package meshcore

import "encoding/binary"

// TransportKeySize is the size of a TransportKey.
const TransportKeySize = 16

// TransportKey is the key of a region (flood scope). Packets sent with
// RouteTypeTransportFlood or RouteTypeTransportDirect carry
// TransportCode(packet) in TransportCodes[0], and repeaters forward only the
// scopes they know. An all-zero key means "no scope" (see IsNull).
type TransportKey [TransportKeySize]byte

// HashtagKey returns the key of a public (hashtag) region: the first 16 bytes
// of SHA256(name). By convention name starts with '#', e.g. "#europe".
func HashtagKey(name string) TransportKey {
	var d sha256d
	d.reset()
	for i := 0; i < len(name); i++ {
		d.writeByte(name[i])
	}
	return keyFromDigest(&d)
}

// hashtagKeyFor is HashtagKey for a region name, adding the '#' if missing.
func hashtagKeyFor(name []byte) TransportKey {
	var d sha256d
	d.reset()
	if len(name) == 0 || name[0] != '#' {
		d.writeByte('#')
	}
	d.write(name)
	return keyFromDigest(&d)
}

func keyFromDigest(d *sha256d) TransportKey {
	var sum [32]byte
	d.sum(&sum)
	var k TransportKey
	copy(k[:], sum[:])
	return k
}

// IsNull reports whether the key is all zeroes.
func (k *TransportKey) IsNull() bool { return *k == TransportKey{} }

// TransportCode computes the transport code of p under this key:
// HMAC-SHA256(key, payload type || payload), truncated to 16 bits. The
// values 0x0000 and 0xFFFF are reserved and never returned.
func (k *TransportKey) TransportCode(p *Packet) uint16 {
	var hm hmacSHA256d
	hm.reset(k[:])
	hm.d.writeByte(p.PayloadType())
	hm.d.write(p.Payload[:p.PayloadLen])
	var mac [2]byte
	hm.sum(mac[:])
	code := binary.LittleEndian.Uint16(mac[:])
	switch code {
	case 0:
		code++
	case 0xFFFF:
		code--
	}
	return code
}

// SendFloodScoped floods pkt within the region of key, or unscoped (plain
// SendFlood) if key is nil or null. TransportCodes[1] is sent as 0.
func (m *Mesh) SendFloodScoped(key *TransportKey, pkt *Packet, delayMillis uint32, pathHashSize int) {
	if key == nil || key.IsNull() {
		m.SendFlood(pkt, delayMillis, pathHashSize)
		return
	}
	m.SendFloodTransport(pkt, [2]uint16{key.TransportCode(pkt), 0}, delayMillis, pathHashSize)
}
