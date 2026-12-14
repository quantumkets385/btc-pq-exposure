package addr

import (
	"crypto/sha256"
	"errors"
)

const b58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var b58Index [128]int8

func init() {
	for i := range b58Index {
		b58Index[i] = -1
	}
	for i := 0; i < len(b58Alphabet); i++ {
		b58Index[b58Alphabet[i]] = int8(i)
	}
}

var (
	ErrInvalidBase58   = errors.New("invalid base58 character")
	ErrInvalidChecksum = errors.New("invalid checksum")
)

func decodeBase58Check(s string) (byte, []byte, error) {
	if len(s) == 0 || len(s) > 64 {
		return 0, nil, ErrInvalidBase58
	}

	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}

	// log(58) / log(256) ~ 0.733; +1 handles rounding.
	buf := make([]byte, len(s)*733/1000+1)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 128 || b58Index[c] < 0 {
			return 0, nil, ErrInvalidBase58
		}
		carry := int(b58Index[c])
		for j := len(buf) - 1; j >= 0; j-- {
			carry += 58 * int(buf[j])
			buf[j] = byte(carry & 0xff)
			carry >>= 8
		}
		if carry != 0 {
			return 0, nil, ErrInvalidBase58
		}
	}

	off := 0
	for off < len(buf) && buf[off] == 0 {
		off++
	}

	raw := make([]byte, zeros+len(buf)-off)
	copy(raw[zeros:], buf[off:])
	if len(raw) < 5 {
		return 0, nil, ErrInvalidChecksum
	}

	payload := raw[:len(raw)-4]
	got := raw[len(raw)-4:]
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	for i := 0; i < 4; i++ {
		if got[i] != h2[i] {
			return 0, nil, ErrInvalidChecksum
		}
	}

	return payload[0], payload[1:], nil
}
