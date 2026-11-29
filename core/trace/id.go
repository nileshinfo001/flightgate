package trace

import (
	"crypto/rand"
	"time"
)

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewID returns a 26-character ULID.
func NewID() string {
	var b [16]byte
	ms := uint64(time.Now().UnixMilli())
	b[0] = byte(ms >> 40)
	b[1] = byte(ms >> 32)
	b[2] = byte(ms >> 24)
	b[3] = byte(ms >> 16)
	b[4] = byte(ms >> 8)
	b[5] = byte(ms)
	if _, err := rand.Read(b[6:]); err != nil {
		panic(err)
	}
	return encodeULID(b)
}

func encodeULID(id [16]byte) string {
	dst := make([]byte, 26)
	dst[0] = crockford[id[0]>>3]
	dst[1] = crockford[(id[0]&7)<<2|id[1]>>6]
	dst[2] = crockford[(id[1]>>1)&31]
	dst[3] = crockford[(id[1]&1)<<4|id[2]>>4]
	dst[4] = crockford[(id[2]&15)<<1|id[3]>>7]
	dst[5] = crockford[(id[3]>>2)&31]
	dst[6] = crockford[(id[3]&3)<<3|id[4]>>5]
	dst[7] = crockford[id[4]&31]
	dst[8] = crockford[id[5]>>3]
	dst[9] = crockford[(id[5]&7)<<2|id[6]>>6]
	dst[10] = crockford[(id[6]>>1)&31]
	dst[11] = crockford[(id[6]&1)<<4|id[7]>>4]
	dst[12] = crockford[(id[7]&15)<<1|id[8]>>7]
	dst[13] = crockford[(id[8]>>2)&31]
	dst[14] = crockford[(id[8]&3)<<3|id[9]>>5]
	dst[15] = crockford[id[9]&31]
	dst[16] = crockford[id[10]>>3]
	dst[17] = crockford[(id[10]&7)<<2|id[11]>>6]
	dst[18] = crockford[(id[11]>>1)&31]
	dst[19] = crockford[(id[11]&1)<<4|id[12]>>4]
	dst[20] = crockford[(id[12]&15)<<1|id[13]>>7]
	dst[21] = crockford[(id[13]>>2)&31]
	dst[22] = crockford[(id[13]&3)<<3|id[14]>>5]
	dst[23] = crockford[id[14]&31]
	dst[24] = crockford[id[15]>>3]
	dst[25] = crockford[(id[15]&7)<<2]
	return string(dst)
}
