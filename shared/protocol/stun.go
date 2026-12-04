package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
)

// STUN mínimo (RFC 5389): Binding Request/Response com XOR-MAPPED-ADDRESS.

const (
	stunMagicCookie   = 0x2112A442
	stunBindingReq    = 0x0001
	stunBindingResp   = 0x0101
	stunAttrXORMapped = 0x0020
	stunAttrMapped    = 0x0001
	stunAttrSoftware  = 0x8022
	stunHeaderLen     = 20
)

type STUNTxID [12]byte

var ErrSTUN = errors.New("mensagem STUN inválida")

func IsSTUNPacket(b []byte) bool {
	return len(b) >= stunHeaderLen && b[0]&0xC0 == 0 &&
		binary.BigEndian.Uint32(b[4:8]) == stunMagicCookie
}

func NewSTUNTxID() STUNTxID {
	var t STUNTxID
	_, _ = rand.Read(t[:])
	return t
}

func STUNBindingRequest(tx STUNTxID) []byte {
	b := make([]byte, stunHeaderLen)
	binary.BigEndian.PutUint16(b[0:2], stunBindingReq)
	binary.BigEndian.PutUint16(b[2:4], 0)
	binary.BigEndian.PutUint32(b[4:8], stunMagicCookie)
	copy(b[8:20], tx[:])
	return b
}

// ParseSTUNRequest valida uma Binding Request e devolve o txid.
func ParseSTUNRequest(b []byte) (STUNTxID, error) {
	var tx STUNTxID
	if !IsSTUNPacket(b) || binary.BigEndian.Uint16(b[0:2]) != stunBindingReq {
		return tx, ErrSTUN
	}
	if int(binary.BigEndian.Uint16(b[2:4]))+stunHeaderLen != len(b) {
		return tx, ErrSTUN
	}
	copy(tx[:], b[8:20])
	return tx, nil
}

func STUNBindingResponse(tx STUNTxID, addr netip.AddrPort) []byte {
	ip := addr.Addr().Unmap()
	var attr []byte
	xport := addr.Port() ^ uint16(stunMagicCookie>>16)
	if ip.Is4() {
		a := ip.As4()
		attr = make([]byte, 8)
		attr[1] = 0x01
		binary.BigEndian.PutUint16(attr[2:4], xport)
		x := binary.BigEndian.Uint32(a[:]) ^ stunMagicCookie
		binary.BigEndian.PutUint32(attr[4:8], x)
	} else {
		a := ip.As16()
		attr = make([]byte, 20)
		attr[1] = 0x02
		binary.BigEndian.PutUint16(attr[2:4], xport)
		var key [16]byte
		binary.BigEndian.PutUint32(key[0:4], stunMagicCookie)
		copy(key[4:], tx[:])
		for i := 0; i < 16; i++ {
			attr[4+i] = a[i] ^ key[i]
		}
	}
	b := make([]byte, stunHeaderLen, stunHeaderLen+4+len(attr))
	binary.BigEndian.PutUint16(b[0:2], stunBindingResp)
	binary.BigEndian.PutUint16(b[2:4], uint16(4+len(attr)))
	binary.BigEndian.PutUint32(b[4:8], stunMagicCookie)
	copy(b[8:20], tx[:])
	b = binary.BigEndian.AppendUint16(b, stunAttrXORMapped)
	b = binary.BigEndian.AppendUint16(b, uint16(len(attr)))
	return append(b, attr...)
}

// ParseSTUNResponse extrai txid e endereço refletido.
func ParseSTUNResponse(b []byte) (STUNTxID, netip.AddrPort, error) {
	var tx STUNTxID
	if !IsSTUNPacket(b) || binary.BigEndian.Uint16(b[0:2]) != stunBindingResp {
		return tx, netip.AddrPort{}, ErrSTUN
	}
	copy(tx[:], b[8:20])
	n := int(binary.BigEndian.Uint16(b[2:4]))
	if stunHeaderLen+n > len(b) {
		return tx, netip.AddrPort{}, ErrSTUN
	}
	attrs := b[stunHeaderLen : stunHeaderLen+n]
	var fallback netip.AddrPort
	for len(attrs) >= 4 {
		typ := binary.BigEndian.Uint16(attrs[0:2])
		l := int(binary.BigEndian.Uint16(attrs[2:4]))
		if 4+l > len(attrs) {
			break
		}
		v := attrs[4 : 4+l]
		switch typ {
		case stunAttrXORMapped:
			if ap, ok := decodeAddr(v, true, tx); ok {
				return tx, ap, nil
			}
		case stunAttrMapped:
			if ap, ok := decodeAddr(v, false, tx); ok {
				fallback = ap
			}
		}
		attrs = attrs[4+((l+3)&^3):]
	}
	if fallback.IsValid() {
		return tx, fallback, nil
	}
	return tx, netip.AddrPort{}, ErrSTUN
}

func decodeAddr(v []byte, xor bool, tx STUNTxID) (netip.AddrPort, bool) {
	if len(v) < 8 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(v[2:4])
	if xor {
		port ^= uint16(stunMagicCookie >> 16)
	}
	switch v[1] {
	case 0x01:
		ipv := binary.BigEndian.Uint32(v[4:8])
		if xor {
			ipv ^= stunMagicCookie
		}
		var a [4]byte
		binary.BigEndian.PutUint32(a[:], ipv)
		return netip.AddrPortFrom(netip.AddrFrom4(a), port), true
	case 0x02:
		if len(v) < 20 {
			return netip.AddrPort{}, false
		}
		var a [16]byte
		copy(a[:], v[4:20])
		if xor {
			var key [16]byte
			binary.BigEndian.PutUint32(key[0:4], stunMagicCookie)
			copy(key[4:], tx[:])
			for i := range a {
				a[i] ^= key[i]
			}
		}
		return netip.AddrPortFrom(netip.AddrFrom16(a), port), true
	}
	return netip.AddrPort{}, false
}
