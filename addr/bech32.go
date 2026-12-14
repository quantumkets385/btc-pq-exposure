package addr

import (
	"errors"
	"strings"
)

const (
	bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	bech32Const   = 1
	bech32mConst  = 0x2bc830a3
)

var (
	ErrInvalidBech32  = errors.New("invalid bech32 encoding")
	ErrMixedCase      = errors.New("mixed case in bech32 string")
	ErrWitnessVersion = errors.New("invalid witness version or program")
	bech32Index       [128]int8
	bech32Gen         = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
)

func init() {
	for i := range bech32Index {
		bech32Index[i] = -1
	}
	for i := 0; i < len(bech32Charset); i++ {
		bech32Index[bech32Charset[i]] = int8(i)
	}
}

func polymod(vals []byte) uint32 {
	chk := uint32(1)
	for _, v := range vals {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= bech32Gen[i]
			}
		}
	}
	return chk
}

func hrpExpand(hrp string) []byte {
	out := make([]byte, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out[i] = hrp[i] >> 5
		out[len(hrp)+1+i] = hrp[i] & 0x1f
	}
	return out
}

func decodeBech32(s string) (string, []byte, uint32, error) {
	if len(s) < 8 || len(s) > 90 {
		return "", nil, 0, ErrInvalidBech32
	}

	var hasLower, hasUpper bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 33 || c > 126 {
			return "", nil, 0, ErrInvalidBech32
		}
		if c >= 'a' && c <= 'z' {
			hasLower = true
		} else if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if hasLower && hasUpper {
		return "", nil, 0, ErrMixedCase
	}

	low := strings.ToLower(s)
	sep := strings.LastIndexByte(low, '1')
	if sep < 1 || sep+7 > len(low) {
		return "", nil, 0, ErrInvalidBech32
	}

	hrp := low[:sep]
	dataStr := low[sep+1:]
	data := make([]byte, len(dataStr))
	for i := 0; i < len(dataStr); i++ {
		c := dataStr[i]
		if c >= 128 || bech32Index[c] < 0 {
			return "", nil, 0, ErrInvalidBech32
		}
		data[i] = byte(bech32Index[c])
	}

	exp := hrpExpand(hrp)
	chk := polymod(append(exp, data...))
	if chk != bech32Const && chk != bech32mConst {
		return "", nil, 0, ErrInvalidChecksum
	}

	return hrp, data[:len(data)-6], chk, nil
}

func convert5to8(in []byte) ([]byte, error) {
	acc := 0
	bits := 0
	out := make([]byte, 0, len(in)*5/8)
	for _, v := range in {
		if v >= 32 {
			return nil, ErrInvalidBech32
		}
		acc = (acc << 5) | int(v)
		bits += 5
		for bits >= 8 {
			bits -= 8
			out = append(out, byte((acc>>uint(bits))&0xff))
		}
	}
	// bip173: non-zero padding bits or >= 5 leftover bits are invalid.
	if bits >= 5 || (acc&((1<<uint(bits))-1)) != 0 {
		return nil, ErrInvalidBech32
	}
	return out, nil
}

func decodeSegwit(s string) (string, byte, []byte, error) {
	hrp, data, spec, err := decodeBech32(s)
	if err != nil {
		return "", 0, nil, err
	}
	if len(data) < 1 {
		return "", 0, nil, ErrWitnessVersion
	}
	ver := data[0]
	if ver > 16 {
		return "", 0, nil, ErrWitnessVersion
	}
	// bip350: witness v0 uses bech32 (1); v1..v16 use bech32m (0x2bc830a3).
	if ver == 0 && spec != bech32Const {
		return "", 0, nil, ErrInvalidChecksum
	}
	if ver > 0 && spec != bech32mConst {
		return "", 0, nil, ErrInvalidChecksum
	}

	prog, err := convert5to8(data[1:])
	if err != nil {
		return "", 0, nil, err
	}
	if len(prog) < 2 || len(prog) > 40 {
		return "", 0, nil, ErrWitnessVersion
	}
	if ver == 0 && len(prog) != 20 && len(prog) != 32 {
		return "", 0, nil, ErrWitnessVersion
	}
	if ver == 1 && len(prog) != 32 {
		return "", 0, nil, ErrWitnessVersion
	}
	return hrp, ver, prog, nil
}
